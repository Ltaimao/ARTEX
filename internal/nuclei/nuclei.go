// Package nuclei is the single controlled call chain for ProjectDiscovery
// nuclei inside ARTEX (P0-1): template-directory convention, argument
// validation, JSONL parsing and guarded execution.
//
// Rules enforced here (never in prompts alone):
//   - templates only come from TemplatesDir(); a scan never runs while a
//     template update holds TemplatesMu (update takes the write lock,
//     scans take the read lock).
//   - the command line is built from validated pieces only and executed
//     with exec.Command (no shell), under internal/toolguard resource limits.
//   - raw JSONL is never returned to the model; only a capped summary is.
package nuclei

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/internal/toolguard"
)

const (
	// DefaultTemplatesDir is the nuclei template directory inside the
	// container. docker-compose mounts the nuclei-templates named volume
	// here, so templates survive container rebuilds. Templates are NOT
	// baked into the image: they change almost daily.
	DefaultTemplatesDir = "/root/nuclei-templates"

	// EnvTemplatesDir overrides DefaultTemplatesDir (tests / non-Docker runs).
	EnvTemplatesDir = "ARTEX_NUCLEI_TEMPLATES_DIR"

	// Scan timeout ladder (milliseconds). The toolguard default is 120s,
	// which a full-template nuclei scan routinely exceeds, so run_nuclei
	// carries its own tier — capped at the toolguard per-call ceiling
	// (DefaultMaxToolTimeoutS = 600s). The global default is NOT raised.
	DefaultScanTimeoutMS = 600000
	MinScanTimeoutMS     = 60000
	MaxScanTimeoutMS     = 600000

	// DefaultRateLimit mirrors nuclei's own default (requests/second).
	DefaultRateLimit = 150
	MaxRateLimit     = 150

	// MaxMatchesInSummary caps how many individual hits go back to the
	// model. Totals and per-severity counts always cover the full run;
	// the raw JSONL stays in the task workspace file.
	MaxMatchesInSummary = 100

	// maxJSONLLineBytes bounds one nuclei output line while parsing
	// (extracted results can be long).
	maxJSONLLineBytes = 10 << 20
)

// TemplatesMu guards the shared template directory: template updates take
// the write lock, scans take the read lock, so a scan never reads templates
// while they are being replaced underneath it.
var TemplatesMu sync.RWMutex

// TemplatesDir returns the active nuclei template directory.
func TemplatesDir() string {
	if v := strings.TrimSpace(os.Getenv(EnvTemplatesDir)); v != "" {
		return v
	}
	return DefaultTemplatesDir
}

// ---------------------------------------------------------------------------
// Target validation
// ---------------------------------------------------------------------------

// NormalizeTarget parses a model-supplied target (full URL or bare
// host[:port][/path]) into a nuclei -u URL and its lowercase hostname.
// It rejects non-http(s) schemes, embedded credentials, fragments and
// empty hosts — the URL that reaches nuclei is always built here, never
// pasted from model text.
func NormalizeTarget(raw string) (targetURL, host string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", fmt.Errorf("target 不能为空")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", fmt.Errorf("target 不是合法 URL: %v", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", "", fmt.Errorf("target 只支持 http/https，收到 %q", u.Scheme)
	}
	if u.User != nil {
		return "", "", fmt.Errorf("target 不得携带用户名/密码")
	}
	// Hostnames are case-insensitive: canonicalize to lowercase so the
	// URL handed to nuclei and the host used for the asset check agree.
	u.Host = strings.ToLower(u.Host)
	host = strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return "", "", fmt.Errorf("target 缺少 host")
	}
	if port := u.Port(); port != "" {
		if p, perr := strconv.Atoi(port); perr != nil || p < 1 || p > 65535 {
			return "", "", fmt.Errorf("target 端口不合法: %q", port)
		}
	}
	u.Fragment = ""
	return u.String(), host, nil
}

// HostAllowed reports whether host belongs to the task's asset hosts
// (exact match, or a subdomain of an asset domain; IP assets match
// exactly only). allowed is the lowercase host list from
// AssetStore.HostsByTask.
func HostAllowed(host string, allowed []string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	isIP := net.ParseIP(host) != nil
	for _, a := range allowed {
		a = strings.ToLower(strings.TrimSpace(a))
		if a == "" {
			continue
		}
		if host == a {
			return true
		}
		if !isIP && net.ParseIP(a) == nil && strings.HasSuffix(host, "."+a) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Template / filter validation
// ---------------------------------------------------------------------------

// ValidSeverities is the nuclei severity vocabulary (-s).
var ValidSeverities = map[string]bool{
	"info": true, "low": true, "medium": true,
	"high": true, "critical": true, "unknown": true,
}

// ValidateSeverity normalizes a severity filter ("" = no filter).
func ValidateSeverity(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "", nil
	}
	if !ValidSeverities[s] {
		return "", fmt.Errorf("severity 只能是 info/low/medium/high/critical/unknown，收到 %q", s)
	}
	return s, nil
}

// ValidateTags checks nuclei -tags values (lowercase alphanumerics,
// hyphen, underscore, dot).
func ValidateTags(tags []string) ([]string, error) {
	out := make([]string, 0, len(tags))
	for _, t := range tags {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" {
			continue
		}
		for _, r := range t {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
				return nil, fmt.Errorf("tag %q 含非法字符（只允许小写字母、数字、-、_、.）", t)
			}
		}
		out = append(out, t)
	}
	return out, nil
}

// ValidateTemplateRef resolves a model-supplied template reference
// (template file/dir relative to the template directory, e.g.
// "http/technologies/nginx-detect.yaml" or "http/missing-security-headers")
// to an absolute path inside TemplatesDir. It rejects absolute paths,
// ".." escapes, shell metacharacters and references that do not exist on
// disk, so nuclei never reads outside the template directory.
func ValidateTemplateRef(ref string) (string, error) {
	return ValidateTemplateRefIn(ref, TemplatesDir())
}

// ValidateTemplateRefIn is ValidateTemplateRef against an explicit base
// directory (used by tests).
func ValidateTemplateRefIn(ref, base string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", fmt.Errorf("模板引用不能为空")
	}
	if filepath.IsAbs(ref) {
		return "", fmt.Errorf("模板引用必须是相对路径（相对模板目录），不接受绝对路径 %q", ref)
	}
	if strings.Contains(ref, "\x00") {
		return "", fmt.Errorf("模板引用含非法字符")
	}
	for _, r := range ref {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '/' || r == '.' || r == '-' || r == '_' || r == ':') {
			return "", fmt.Errorf("模板引用 %q 含非法字符（只允许字母、数字、/ . - _ :）", ref)
		}
	}
	cleanBase := filepath.Clean(base)
	joined := filepath.Join(cleanBase, ref)
	if joined != cleanBase && !strings.HasPrefix(joined, cleanBase+string(os.PathSeparator)) {
		return "", fmt.Errorf("模板引用 %q 超出模板目录", ref)
	}
	info, err := os.Stat(joined)
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("模板不存在：%q（相对模板目录 %s）", ref, cleanBase)
		}
		return "", fmt.Errorf("模板不可读：%q: %v", ref, err)
	}
	if !info.IsDir() && !strings.HasSuffix(strings.ToLower(joined), ".yaml") && !strings.HasSuffix(strings.ToLower(joined), ".yml") {
		return "", fmt.Errorf("模板必须是 .yaml/.yml 文件或目录：%q", ref)
	}
	return joined, nil
}

// ResolveTimeoutMS clamps a caller-supplied scan timeout into the
// run_nuclei tier (default 600s, floor 60s, ceiling 600s = toolguard max).
// A non-positive value means "use the default".
func ResolveTimeoutMS(requestedMS int) int {
	if requestedMS <= 0 {
		return DefaultScanTimeoutMS
	}
	if requestedMS < MinScanTimeoutMS {
		return MinScanTimeoutMS
	}
	if requestedMS > MaxScanTimeoutMS {
		return MaxScanTimeoutMS
	}
	return requestedMS
}

// ResolveRateLimit clamps the -rl value (1..150, nuclei default 150).
// A non-positive value means "nuclei default".
func ResolveRateLimit(rate int) int {
	if rate <= 0 {
		return DefaultRateLimit
	}
	if rate > MaxRateLimit {
		return MaxRateLimit
	}
	return rate
}

// ---------------------------------------------------------------------------
// Command construction
// ---------------------------------------------------------------------------

// ScanOptions is the fully validated input for one nuclei scan.
type ScanOptions struct {
	TargetURL string   // normalized by NormalizeTarget
	Templates []string // absolute paths from ValidateTemplateRef; empty = whole template dir
	Severity  string   // validated by ValidateSeverity; "" = no filter
	Tags      []string // validated by ValidateTags
	RateLimit int      // 0 = nuclei default
	TimeoutMS int      // resolved by ResolveTimeoutMS
	Output    string   // absolute -jsonl output path in the task workspace
}

// BuildScanArgs renders the nuclei argv from validated options only.
// No model text reaches the command line except through the validators
// above, and the process is spawned with exec.Command (no shell).
func BuildScanArgs(o ScanOptions) ([]string, error) {
	if o.TargetURL == "" {
		return nil, fmt.Errorf("target 不能为空")
	}
	if o.Output == "" {
		return nil, fmt.Errorf("输出文件路径不能为空")
	}
	args := []string{"-u", o.TargetURL}
	if len(o.Templates) == 0 {
		args = append(args, "-t", TemplatesDir())
	} else {
		for _, t := range o.Templates {
			args = append(args, "-t", t)
		}
	}
	if o.Severity != "" {
		args = append(args, "-s", o.Severity)
	}
	if len(o.Tags) > 0 {
		args = append(args, "-tags", strings.Join(o.Tags, ","))
	}
	if o.RateLimit > 0 {
		args = append(args, "-rl", strconv.Itoa(ResolveRateLimit(o.RateLimit)))
	}
	args = append(args,
		"-silent",
		"-jsonl",
		"-o", o.Output,
	)
	return args, nil
}

// ---------------------------------------------------------------------------
// Guarded execution
// ---------------------------------------------------------------------------

// RunScan executes nuclei with the given argv under toolguard resource
// limits (memory/PID/output caps + the caller-resolved timeout). The
// caller must hold TemplatesMu.RLock for the whole call.
func RunScan(ctx context.Context, args []string, workDir string, timeoutMS int) toolguard.RunResult {
	cfg := toolguard.FromEnv()
	timeout := cfg.ResolveTimeout(ResolveTimeoutMS(timeoutMS))
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.Command("nuclei", args...)
	cmd.Dir = workDir
	cmd.Env = append(os.Environ(), "HOME="+homeDir())
	return toolguard.Run(cctx, cfg, cmd)
}

func homeDir() string {
	if h := os.Getenv("HOME"); h != "" {
		return h
	}
	return "/root"
}

// UpdateTemplates downloads the latest nuclei template release into dir
// (nuclei -update-templates -update-template-dir <dir>). It takes the
// write lock on TemplatesMu so no scan runs against templates being
// replaced. Returns the number of template files present afterwards.
func UpdateTemplates(ctx context.Context, dir string) (int, error) {
	TemplatesMu.Lock()
	defer TemplatesMu.Unlock()
	cmd := exec.Command("nuclei", "-update-templates", "-update-template-dir", dir)
	cmd.Env = append(os.Environ(), "HOME="+homeDir())
	res := toolguard.Run(ctx, toolguard.FromEnv(), cmd)
	if res.TimedOut {
		return 0, fmt.Errorf("nuclei -update-templates 超时")
	}
	if res.Err != nil || res.ExitCode != 0 {
		out := strings.TrimSpace(res.Output)
		if len(out) > 2000 {
			out = out[len(out)-2000:]
		}
		return 0, fmt.Errorf("nuclei -update-templates 失败（exit %d）: %v\n%s", res.ExitCode, res.Err, out)
	}
	return CountTemplates(dir)
}

// CountTemplates counts .yaml/.yml files under dir (0 when missing).
func CountTemplates(dir string) (int, error) {
	n := 0
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		lower := strings.ToLower(d.Name())
		if strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") {
			n++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// ---------------------------------------------------------------------------
// JSONL parsing
// ---------------------------------------------------------------------------

// Match is one nuclei JSONL hit, reduced to the fields the model needs.
type Match struct {
	TemplateID string `json:"template_id"`
	Name       string `json:"name"`
	Severity   string `json:"severity"`
	MatchedAt  string `json:"matched_at"`
	Host       string `json:"host"`
	IP         string `json:"ip"`
	Type       string `json:"type"`
	Timestamp  string `json:"timestamp"`
}

// Summary is the parsed result of one scan: full totals, per-severity
// counts, and at most MaxMatchesInSummary individual hits.
type Summary struct {
	Total        int            `json:"total"`
	BySeverity   map[string]int `json:"by_severity"`
	Matches      []Match        `json:"matches"`
	Truncated    bool           `json:"truncated"`     // true when Matches was capped
	SkippedLines int            `json:"skipped_lines"` // unparseable lines
}

type nucleiJSONLLine struct {
	TemplateID string `json:"template-id"`
	MatchedAt  string `json:"matched-at"`
	Host       string `json:"host"`
	IP         string `json:"ip"`
	Type       string `json:"type"`
	Timestamp  string `json:"timestamp"`
	Info       struct {
		Name     string `json:"name"`
		Severity string `json:"severity"`
	} `json:"info"`
}

// ParseJSONL parses nuclei -jsonl output. Malformed lines are counted in
// SkippedLines instead of failing the whole parse; hits beyond
// MaxMatchesInSummary are still counted in Total/BySeverity.
func ParseJSONL(r io.Reader) (*Summary, error) {
	sum := &Summary{BySeverity: map[string]int{}, Matches: []Match{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), maxJSONLLineBytes)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var l nucleiJSONLLine
		if err := json.Unmarshal([]byte(line), &l); err != nil || l.TemplateID == "" {
			sum.SkippedLines++
			continue
		}
		sev := strings.ToLower(strings.TrimSpace(l.Info.Severity))
		if sev == "" {
			sev = "unknown"
		}
		sum.Total++
		sum.BySeverity[sev]++
		if len(sum.Matches) < MaxMatchesInSummary {
			sum.Matches = append(sum.Matches, Match{
				TemplateID: l.TemplateID,
				Name:       l.Info.Name,
				Severity:   sev,
				MatchedAt:  l.MatchedAt,
				Host:       l.Host,
				IP:         l.IP,
				Type:       l.Type,
				Timestamp:  l.Timestamp,
			})
		} else {
			sum.Truncated = true
		}
	}
	if err := sc.Err(); err != nil {
		return sum, fmt.Errorf("读取 nuclei 输出失败: %v", err)
	}
	return sum, nil
}

// ParseJSONLFile parses a nuclei -jsonl output file.
func ParseJSONLFile(path string) (*Summary, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseJSONL(f)
}
