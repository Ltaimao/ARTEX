package nuclei

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNormalizeTarget(t *testing.T) {
	cases := []struct {
		in       string
		wantURL  string
		wantHost string
		wantErr  bool
	}{
		{"http://127.0.0.1:8080/", "http://127.0.0.1:8080/", "127.0.0.1", false},
		{"127.0.0.1:8080", "http://127.0.0.1:8080", "127.0.0.1", false},
		{"https://example.com/path?q=1", "https://example.com/path?q=1", "example.com", false},
		{"HTTP://EXAMPLE.COM/", "http://example.com/", "example.com", false},
		{"http://example.com/page#frag", "http://example.com/page", "example.com", false},
		{"", "", "", true},
		{"ftp://example.com/", "", "", true},
		{"http://user:pass@example.com/", "", "", true},
		{"http://", "", "", true},
		{"http://example.com:99999/", "", "", true},
		{"javascript:alert(1)", "", "", true},
	}
	for _, c := range cases {
		gotURL, gotHost, err := NormalizeTarget(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("NormalizeTarget(%q): expected error, got url=%q host=%q", c.in, gotURL, gotHost)
			}
			continue
		}
		if err != nil {
			t.Errorf("NormalizeTarget(%q): unexpected error: %v", c.in, err)
			continue
		}
		if gotURL != c.wantURL || gotHost != c.wantHost {
			t.Errorf("NormalizeTarget(%q): got (%q,%q), want (%q,%q)", c.in, gotURL, gotHost, c.wantURL, c.wantHost)
		}
	}
}

func TestHostAllowed(t *testing.T) {
	allowed := []string{"127.0.0.1", "example.com", "10.0.0.5"}
	cases := []struct {
		host string
		want bool
	}{
		{"127.0.0.1", true},
		{"127.0.0.2", false},
		{"example.com", true},
		{"www.example.com", true}, // subdomain of an asset domain is in scope
		{"sub.www.example.com", true},
		{"notexample.com", false},
		{"evilexample.com", false},
		{"10.0.0.5", true},
		{"10.0.0.6", false},
		{"10.0.0.50", false}, // IP assets match exactly only
		{"EXAMPLE.COM", true},
		{"", false},
	}
	for _, c := range cases {
		if got := HostAllowed(c.host, allowed); got != c.want {
			t.Errorf("HostAllowed(%q): got %v, want %v", c.host, got, c.want)
		}
	}
}

func TestValidateSeverity(t *testing.T) {
	if s, err := ValidateSeverity("HIGH"); err != nil || s != "high" {
		t.Errorf("ValidateSeverity(HIGH): got (%q,%v)", s, err)
	}
	if s, err := ValidateSeverity(""); err != nil || s != "" {
		t.Errorf("ValidateSeverity(\"\"): got (%q,%v)", s, err)
	}
	if _, err := ValidateSeverity("fatal"); err == nil {
		t.Errorf("ValidateSeverity(fatal): expected error")
	}
}

func TestValidateTags(t *testing.T) {
	tags, err := ValidateTags([]string{"cve", " RCE ", "", "oast"})
	if err != nil || len(tags) != 3 || tags[1] != "rce" {
		t.Errorf("ValidateTags: got %v, %v", tags, err)
	}
	if _, err := ValidateTags([]string{"a;b"}); err == nil {
		t.Errorf("ValidateTags(a;b): expected error")
	}
	if _, err := ValidateTags([]string{"a b"}); err == nil {
		t.Errorf("ValidateTags('a b'): expected error")
	}
}

func TestValidateTemplateRefIn(t *testing.T) {
	base := t.TempDir()
	if err := os.MkdirAll(filepath.Join(base, "http", "technologies"), 0o755); err != nil {
		t.Fatal(err)
	}
	tpl := filepath.Join(base, "http", "technologies", "nginx-detect.yaml")
	if err := os.WriteFile(tpl, []byte("id: nginx-detect\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := ValidateTemplateRefIn("http/technologies/nginx-detect.yaml", base)
	if err != nil || got != tpl {
		t.Errorf("valid file ref: got (%q,%v), want %q", got, err, tpl)
	}
	got, err = ValidateTemplateRefIn("http/technologies", base)
	if err != nil || got != filepath.Join(base, "http", "technologies") {
		t.Errorf("valid dir ref: got (%q,%v)", got, err)
	}
	for _, bad := range []string{
		"/etc/passwd",             // absolute path
		"../escape.yaml",          // directory escape
		"http/../../escape.yaml",  // escape via subdir
		"http/missing.yaml",       // does not exist
		"http/$(whoami).yaml",     // shell metacharacters
		"http/a b.yaml",           // space
		"http/technologies/x.txt", // not yaml/dir (missing anyway)
	} {
		if _, err := ValidateTemplateRefIn(bad, base); err == nil {
			t.Errorf("ValidateTemplateRefIn(%q): expected error", bad)
		}
	}
}

func TestResolveTimeoutMS(t *testing.T) {
	cases := []struct {
		in, want int
	}{
		{0, DefaultScanTimeoutMS},
		{-5, DefaultScanTimeoutMS},
		{1000, MinScanTimeoutMS}, // floored to 60s
		{60000, 60000},
		{300000, 300000},
		{600000, 600000},
		{9999999, MaxScanTimeoutMS}, // capped at toolguard max 600s
	}
	for _, c := range cases {
		if got := ResolveTimeoutMS(c.in); got != c.want {
			t.Errorf("ResolveTimeoutMS(%d): got %d, want %d", c.in, got, c.want)
		}
	}
	if DefaultScanTimeoutMS > MaxScanTimeoutMS {
		t.Errorf("default timeout %d exceeds toolguard max %d", DefaultScanTimeoutMS, MaxScanTimeoutMS)
	}
}

func TestBuildScanArgs(t *testing.T) {
	args, err := BuildScanArgs(ScanOptions{
		TargetURL: "http://127.0.0.1:8080/",
		Templates: []string{"/root/nuclei-templates/http/a.yaml", "/root/nuclei-templates/http/b.yaml"},
		Severity:  "high",
		Tags:      []string{"cve"},
		RateLimit: 50,
		Output:    "/tmp/x/nuclei-1.jsonl",
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"-u http://127.0.0.1:8080/",
		"-t /root/nuclei-templates/http/a.yaml",
		"-t /root/nuclei-templates/http/b.yaml",
		"-s high", "-tags cve", "-rl 50",
		"-silent", "-jsonl", "-o /tmp/x/nuclei-1.jsonl",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("args %q missing %q", joined, want)
		}
	}
	// No shell metacharacters / no shell joining: argv is a slice.
	for _, a := range args {
		if strings.ContainsAny(a, ";|&$`") {
			t.Errorf("arg %q contains shell metacharacters", a)
		}
	}
	// Empty templates => whole template dir.
	args, err = BuildScanArgs(ScanOptions{TargetURL: "http://127.0.0.1:8080/", Output: "/tmp/x/n.jsonl"})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(args, " "); !strings.Contains(got, "-t "+TemplatesDir()) {
		t.Errorf("empty templates should scan whole dir, got %q", got)
	}
	// Missing target/output rejected.
	if _, err := BuildScanArgs(ScanOptions{Output: "/tmp/x/n.jsonl"}); err == nil {
		t.Errorf("missing target: expected error")
	}
	if _, err := BuildScanArgs(ScanOptions{TargetURL: "http://127.0.0.1:8080/"}); err == nil {
		t.Errorf("missing output: expected error")
	}
}

func TestParseJSONL(t *testing.T) {
	in := strings.Join([]string{
		`{"template-id":"http/missing-hsts","info":{"name":"Missing HSTS","severity":"low"},"matched-at":"http://127.0.0.1:8080/","host":"http://127.0.0.1:8080","ip":"127.0.0.1","type":"http","timestamp":"2026-12-04T00:00:00Z"}`,
		`{"template-id":"http/xss","info":{"name":"XSS","severity":"high"},"matched-at":"http://127.0.0.1:8080/?q=1","host":"http://127.0.0.1:8080","type":"http"}`,
		`not json at all`,
		``,
		`{"template-id":"","info":{"name":"empty","severity":"low"}}`,
		`{"template-id":"ssl/expired","info":{"name":"Expired SSL","severity":"critical"},"matched-at":"https://127.0.0.1:443/","host":"https://127.0.0.1:443","type":"ssl"}`,
	}, "\n")
	sum, err := ParseJSONL(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if sum.Total != 3 {
		t.Errorf("Total: got %d, want 3", sum.Total)
	}
	if sum.BySeverity["low"] != 1 || sum.BySeverity["high"] != 1 || sum.BySeverity["critical"] != 1 {
		t.Errorf("BySeverity: got %v", sum.BySeverity)
	}
	if sum.SkippedLines != 2 {
		t.Errorf("SkippedLines: got %d, want 2", sum.SkippedLines)
	}
	if len(sum.Matches) != 3 || sum.Matches[0].TemplateID != "http/missing-hsts" || sum.Matches[0].Severity != "low" || sum.Matches[0].MatchedAt != "http://127.0.0.1:8080/" {
		t.Errorf("Matches: got %+v", sum.Matches)
	}
	if sum.Truncated {
		t.Errorf("Truncated should be false for 3 matches")
	}
}

func TestParseJSONLTruncation(t *testing.T) {
	var sb strings.Builder
	for i := 0; i < MaxMatchesInSummary+50; i++ {
		sb.WriteString(`{"template-id":"t/` + strings.Repeat("x", 3) + `","info":{"name":"n","severity":"info"},"matched-at":"http://h/","host":"http://h","type":"http"}` + "\n")
	}
	sum, err := ParseJSONL(strings.NewReader(sb.String()))
	if err != nil {
		t.Fatal(err)
	}
	if sum.Total != MaxMatchesInSummary+50 {
		t.Errorf("Total: got %d, want %d", sum.Total, MaxMatchesInSummary+50)
	}
	if len(sum.Matches) != MaxMatchesInSummary || !sum.Truncated {
		t.Errorf("Matches capped: len=%d truncated=%v", len(sum.Matches), sum.Truncated)
	}
	if sum.BySeverity["info"] != MaxMatchesInSummary+50 {
		t.Errorf("BySeverity counts full run: got %v", sum.BySeverity)
	}
}

func TestCountTemplates(t *testing.T) {
	base := t.TempDir()
	for _, p := range []string{"a.yaml", "sub/b.yml", "sub/c.txt", "d.YAML"} {
		fp := filepath.Join(base, p)
		if err := os.MkdirAll(filepath.Dir(fp), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fp, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	n, err := CountTemplates(base)
	if err != nil || n != 3 {
		t.Errorf("CountTemplates: got (%d,%v), want 3", n, err)
	}
	n, err = CountTemplates(filepath.Join(base, "nope"))
	if err != nil || n != 0 {
		t.Errorf("CountTemplates missing dir: got (%d,%v), want 0", n, err)
	}
}
