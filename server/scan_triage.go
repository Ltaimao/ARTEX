// Efficiency item 2 (§3.1 triage-first): deterministic pre-LLM scan gate.
//
// Design decision — the gate sits in startTaskEngine, BEFORE createGoals,
// which is the first LLM call in the task bootstrap path:
//
//	launchTask → admitTask → startAdmittedTask (bootstrap) → startTaskEngine
//	  → [SCAN TRIAGE GATE] → createGoals (LLM) → engine.Run → plannerLoop (LLM)
//
// The gate is deterministic, not a prompt: it runs nuclei-fp-scan (the item-1
// fingerprint-first script) inside the task's own worker container through
// the sandbox Exec API, with no LLM call anywhere on the path. That is the
// only way to meet the spec's "clean target = 0 LLM tokens": by the time
// the planner or any worker runs, the goal-decomposition LLM call has
// already happened, so a gate inside the LLM loop can only reduce tokens,
// never reach zero.
//
// Verdicts (shortlist = severity >= low; see scanTriageActionable):
//   - shortlist non-empty → record a scan_triage fact (shortlist + the
//     triage.jsonl path in /workspace) and continue to the normal LLM flow.
//     The item-1 prompt block already tells the worker "if a teammate
//     already recorded nuclei results for this target, do not re-run the
//     scan", so the fact node is the handoff; no prompt change is needed.
//   - shortlist empty after a scan that ran to completion (filtered or
//     full, truncated=none) → record the fact, close any open seed intents,
//     settle the task to done, and return without ever calling the LLM.
//     Lesson extraction on the terminal transition is pure SQL (db/lessons.go),
//     so the clean path genuinely costs 0 LLM tokens. Info-only hits do
//     not block this verdict: they are counted in the fact, not treated
//     as findings worth LLM time.
//   - anything else (scan error, truncated scan, no fingerprint with the
//     full-scan fallback switched off, no parseable target, sandbox
//     unavailable, gate disabled, or the scan never reached the target)
//     → fail open to the normal LLM flow. A truncated scan cannot prove
//     a target clean, so it never completes a task.
//
// Two hard lessons from the first live run (task 13, clean1):
//   - Scope race: the gate runs ~1s after task creation, but scope rows
//     are added by the operator right AFTER creation. Scanning before
//     the rows land builds the egress proxy with EMPTY scope, so every
//     request is denied. The gate therefore waits (up to 120s) for
//     non-empty scope before scanning.
//   - Bogus clean: with every request denied, the scan still "matched"
//     the proxy's 403 page (http-missing-security-headers, info) 9 times
//     — a scan that never touched the target looked clean. The gate
//     therefore verifies reachability against the egress audit
//     (dataDir/egress-audit/<id>/egress.jsonl): a task completes clean
//     only when the audit shows at least one ALLOWED request to the
//     target host. No allow → fail open, never complete.
//
// The full-scan fallback is the item-1 script's own behaviour (no
// fingerprint → full scan). It is on by default; setting
// ARTEX_TRIAGE_FULL_FALLBACK=0 passes NUCLEI_FP_NO_FULL_FALLBACK=1 to the
// script, which then reports mode=skipped and the gate fails open to the
// LLM flow. The whole gate can be switched off with ARTEX_SCAN_TRIAGE=0.
//
// Template constraint (from the item-1a fix): the script uses only the
// root-owned read-only baked copy at /opt/nuclei-templates-baked and fails
// fast (exit 2) when fewer than 10,000 templates are present. $HOME copies
// are invisible in task workers (sandbox/docker.go mounts a 128MB tmpfs
// over /home/exec), so the gate never depends on them.

package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

const (
	// scanTriageFactSubtype tags kind=fact nodes written by this gate.
	scanTriageFactSubtype = "scan_triage"

	// scanTriageOutputFile is the nuclei JSONL the scan writes into the
	// task workspace (/workspace in the worker = dataDir/tasks/<id> on the
	// panel host). The LLM loop ingests it from there when the task
	// proceeds; the fact node carries the same path.
	scanTriageOutputFile = "triage.jsonl"
	// scanTriageSummaryFile / scanTriageReportFile are written next to it
	// by the panel (best effort; the fact node is the durable record).
	scanTriageSummaryFile = "triage-summary.json"
	scanTriageReportFile  = "triage-report.md"

	// scanTriageExecTimeoutMS bounds one Exec call. Worst case through the
	// egress proxy: fingerprint (httpx 90s + whatweb 120s) + template
	// counts + run1 900s + run2 120s ≈ 20 min; 25 min leaves headroom.
	// A filtered run via the proxy measures ~300s for ~2,500 templates
	// (task 12: 358s total), and six concurrent triage scans pushed run1
	// past the old 300s bound, so every clean task failed open to the LLM
	// loop (tasks 14-18). A timeout here fails the gate open, it never
	// completes a task.
	scanTriageExecTimeoutMS = 1500000

	// scanTriageMaxShortlist caps how many hits the fact node carries.
	// The full list stays in triage.jsonl in the workspace.
	scanTriageMaxShortlist = 100
)

// scanTriageHit is one nuclei finding, reduced to what the LLM loop needs
// to decide whether the target is worth its time.
type scanTriageHit struct {
	TemplateID string `json:"template_id"`
	Name       string `json:"name,omitempty"`
	Severity   string `json:"severity,omitempty"`
	Matched    string `json:"matched,omitempty"`
}

// scanTriageResult is the parsed outcome of one triage scan. Hits is the
// script's total hit count; Shortlist is the actionable subset handed to
// the LLM loop (severity >= low — see scanTriageActionable); InfoHits is
// the info-only count seen in the output file.
type scanTriageResult struct {
	Mode      string `json:"mode"`
	Tags      string `json:"tags,omitempty"`
	Techs     string `json:"techs,omitempty"`
	Templates int    `json:"templates"`
	DurationS int    `json:"duration_s"`
	ScanS     int    `json:"scan_s"`
	Hits      int    `json:"hits"`
	InfoHits  int    `json:"info_hits,omitempty"`
	// ReachedTarget is true when the egress audit shows at least one
	// ALLOWED request to the target host during the scan. False means
	// the scan never touched the target (e.g. empty scope at scan time)
	// and the result must never complete a task.
	ReachedTarget bool            `json:"reached_target"`
	Truncated     string          `json:"truncated,omitempty"`
	Output        string          `json:"output,omitempty"`
	Error         string          `json:"error,omitempty"`
	Target        string          `json:"target"`
	Shortlist     []scanTriageHit `json:"shortlist,omitempty"`
}

// scanTriageVerdict is what the gate decides from a parsed scan result.
type scanTriageVerdict string

const (
	// scanTriageProceed continues to goal decomposition / the LLM loop.
	scanTriageProceed scanTriageVerdict = "proceed"
	// scanTriageCompleteClean settles the task to done with 0 LLM tokens.
	scanTriageCompleteClean scanTriageVerdict = "complete_clean"
)

// nucleiFPScanSummaryRe parses the one NUCLEI_FP_SCAN summary line the
// script prints (stdout on success, stderr on error/skipped). scan_s is
// optional: the pre-item-2 error summaries omit it.
var nucleiFPScanSummaryRe = regexp.MustCompile(
	`NUCLEI_FP_SCAN mode=(\S+) tags=(\S+) techs=(\S+) templates=(\d+) duration_s=(\d+)(?: scan_s=(\d+))? hits=(\d+) truncated=(\S+) output=(\S+)(?: error=(\S+))?`)

func parseNucleiFPScanSummary(out string) (scanTriageResult, bool) {
	m := nucleiFPScanSummaryRe.FindStringSubmatch(out)
	if m == nil {
		return scanTriageResult{}, false
	}
	atoi := func(s string) int {
		n, _ := strconv.Atoi(s)
		return n
	}
	return scanTriageResult{
		Mode:      m[1],
		Tags:      m[2],
		Techs:     m[3],
		Templates: atoi(m[4]),
		DurationS: atoi(m[5]),
		ScanS:     atoi(m[6]),
		Hits:      atoi(m[7]),
		Truncated: m[8],
		Output:    m[9],
		Error:     m[10],
	}, true
}

// scanTriageActionable reports whether a hit is worth LLM time.
// Severity "info" is a hardening note, not a vulnerability: the
// http-missing-security-headers template alone fires one finding per
// missing header (12 matchers), so counting info would send every ordinary
// site — any target missing a single header — to the full LLM loop and
// the gate would never complete anything. Unknown severity counts as
// actionable (fail open: an unclassified hit is not proven noise).
// DVWA still proceeds under this floor: its filtered scan carries
// high-severity hits (dvwa-default-login, dvwa-setup).
func scanTriageActionable(severity string) bool {
	return !strings.EqualFold(strings.TrimSpace(severity), "info")
}

// decideScanTriage maps a parsed scan result to a verdict. Only a scan
// that ran to completion with zero ACTIONABLE hits proves a target clean;
// info-only hits do not send a target to the LLM loop.
func decideScanTriage(r scanTriageResult) scanTriageVerdict {
	if r.Mode == "" || r.Mode == "error" || r.Mode == "skipped" || r.Error != "" {
		return scanTriageProceed
	}
	if len(r.Shortlist) > 0 {
		return scanTriageProceed
	}
	if r.Hits > len(r.Shortlist)+r.InfoHits {
		// The output file was truncated (head cap) or never read: hits
		// exist whose severity is unknown. Fail open.
		return scanTriageProceed
	}
	if !r.ReachedTarget {
		// The scan never touched the target (empty scope, proxy deny):
		// its hits are the proxy's own error pages, not target signal.
		return scanTriageProceed
	}
	if r.Truncated != "" && r.Truncated != "none" {
		// A scan cut short by its time bound may have missed hits.
		return scanTriageProceed
	}
	if r.Mode == "filtered" || r.Mode == "full" {
		return scanTriageCompleteClean
	}
	return scanTriageProceed
}

// scanTriageEnabled reports whether the gate is on. Default on; the
// ARTEX_SCAN_TRIAGE=0 kill-switch restores the pre-triage bootstrap flow.
func scanTriageEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_SCAN_TRIAGE"))) {
	case "0", "false", "off", "no":
		return false
	}
	return true
}

// scanTriageFullFallbackOn reports whether a target with no fingerprint
// gets the full nuclei scan as a fallback. Default on (the item-1 script
// behaviour); off passes NUCLEI_FP_NO_FULL_FALLBACK=1 to the script, which
// reports mode=skipped and the gate fails open to the LLM flow.
func scanTriageFullFallbackOn() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_TRIAGE_FULL_FALLBACK"))) {
	case "0", "false", "off", "no":
		return false
	}
	return true
}

// scanTriageTarget extracts the scan target from the task goal/description
// (same extraction the seed + lightweight fingerprint use). Empty means
// "no web target to triage": fail open.
func scanTriageTarget(t *Task) string {
	return firstGoalURL(t.Goal + " " + t.Description)
}

// scanTriageAlreadyRan reports whether this task already has a triage fact
// (resume-safety: the gate must never scan the same task twice).
func (s *Server) scanTriageAlreadyRan(t *Task) bool {
	if t == nil || t.Store == nil {
		return false
	}
	existing, err := t.Store.ListByKind(db.KindFact, 100)
	if err != nil {
		return false
	}
	for _, n := range existing {
		if strings.Contains(string(n.Payload), `"`+scanTriageFactSubtype+`"`) {
			return true
		}
	}
	return false
}

// runScanTriageGate runs the pre-LLM triage scan for a bootstrap task.
// It returns true when startTaskEngine must stop: the task was completed
// clean (0 LLM tokens spent), or the task is paused/deleted/cancelled.
// It returns false to continue to goal decomposition (normal LLM flow) —
// including every triage failure, which fails open by design.
func (s *Server) runScanTriageGate(ctx context.Context, t *Task) bool {
	if !scanTriageEnabled() {
		return false
	}
	if s == nil || t == nil || t.Store == nil {
		return false
	}
	if s.sandboxMode != sandbox.ModeRequired || s.sandboxClient == nil {
		log.Printf("[scan-triage] task %s: sandbox unavailable (mode=%q); proceeding to LLM flow", t.ID, s.sandboxMode)
		return false
	}
	target := scanTriageTarget(t)
	if target == "" {
		return false
	}
	if s.scanTriageAlreadyRan(t) {
		return false
	}
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return true
	}
	s.waitScanTriageScope(ctx, t)
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return true
	}
	res, err := s.execScanTriage(ctx, t, target)
	if err != nil {
		log.Printf("[scan-triage] task %s: scan failed (%v); proceeding to LLM flow", t.ID, err)
		s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", IsError: true,
			Summary: "Pre-LLM triage scan failed (" + err.Error() + "); continuing with the normal LLM flow"})
		return false
	}
	verdict := decideScanTriage(res)
	s.recordScanTriage(t, res, verdict)
	if verdict != scanTriageCompleteClean {
		return false
	}
	return s.completeScanTriageClean(t)
}

// waitScanTriageScope polls until the task has egress scope (domains or
// CIDRs) or the deadline passes. Scope rows are added by the operator
// right after task creation, but the gate runs ~1s after creation —
// scanning before the rows land builds the egress proxy with EMPTY scope
// and every request is denied (seen live on task 13: 16,229 denies, 0
// allows; the scan then "matched" the proxy's 403 page). The wait is
// bounded (120s); a task that genuinely has no scope proceeds anyway and
// the reachability check fails the gate open.
func (s *Server) waitScanTriageScope(ctx context.Context, t *Task) {
	const waitTimeout = 120 * time.Second
	deadline := time.Now().Add(waitTimeout)
	for {
		info := taskSandboxRunInfo(s.m.PG(), s.engine.sandboxDataDir, t.ID)
		if len(info.ScopeDomains) > 0 || len(info.ScopeCIDRs) > 0 {
			return
		}
		if time.Now().After(deadline) {
			log.Printf("[scan-triage] task %s: no egress scope after %s; proceeding anyway (reachability check will fail the gate open if the target is unreachable)", t.ID, waitTimeout)
			return
		}
		select {
		case <-time.After(2 * time.Second):
		case <-ctx.Done():
			return
		}
	}
}

// scanTriageReachedTarget reports whether the egress audit shows at least
// one ALLOWED request to the target host. It is the ground truth that the
// scan actually touched the target: with empty scope every request is
// denied, yet nuclei still "matches" the proxy's 403 error page, so a
// hit count alone cannot prove the target was reached. A missing or
// unreadable audit fails closed (false → gate fails open).
func (s *Server) scanTriageReachedTarget(t *Task, targetHost string) bool {
	if s == nil || s.engine == nil || s.engine.sandboxDataDir == "" || targetHost == "" {
		return false
	}
	path := filepath.Join(s.engine.sandboxDataDir, "egress-audit", t.ID, "egress.jsonl")
	f, err := os.Open(path)
	if err != nil {
		log.Printf("[scan-triage] task %s: cannot read egress audit %s: %v", t.ID, path, err)
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var rec struct {
			Host     string `json:"host"`
			Decision string `json:"decision"`
		}
		if json.Unmarshal(sc.Bytes(), &rec) != nil {
			continue
		}
		if rec.Decision == "allow" && strings.EqualFold(rec.Host, targetHost) {
			return true
		}
	}
	return false
}

// execScanTriage runs nuclei-fp-scan once in the task worker and parses
// the result. The Exec call itself creates the task worker container
// (with its per-task egress proxy) on first use, so no LLM, prompt, or
// worker loop is involved: this is the deterministic trigger.
func (s *Server) execScanTriage(ctx context.Context, t *Task, target string) (scanTriageResult, error) {
	info := taskSandboxRunInfo(s.m.PG(), s.engine.sandboxDataDir, t.ID)
	env := map[string]string{}
	if !scanTriageFullFallbackOn() {
		env["NUCLEI_FP_NO_FULL_FALLBACK"] = "1"
	}
	scanCtx, cancel := context.WithTimeout(ctx, (scanTriageExecTimeoutMS+60_000)*time.Millisecond)
	defer cancel()
	resp, err := s.sandboxClient.Exec(scanCtx, t.ID, sandbox.ExecRequest{
		Argv:         []string{"nuclei-fp-scan", target, scanTriageOutputFile},
		Workdir:      "/workspace",
		TimeoutMS:    scanTriageExecTimeoutMS,
		Env:          env,
		ScopeDomains: info.ScopeDomains,
		ScopeCIDRs:   info.ScopeCIDRs,
	})
	if err != nil {
		return scanTriageResult{}, err
	}
	res, ok := parseNucleiFPScanSummary(resp.Stdout + "\n" + resp.Stderr)
	if !ok {
		return scanTriageResult{}, fmt.Errorf("no NUCLEI_FP_SCAN summary in scan output (exit=%d, stdout=%d bytes, stderr=%d bytes)",
			resp.ExitCode, len(resp.Stdout), len(resp.Stderr))
	}
	if resp.ExitCode != 0 && res.Error == "" {
		// Non-zero exit without an error summary: not a verdict, a failure.
		return scanTriageResult{}, fmt.Errorf("nuclei-fp-scan exited %d without an error summary", resp.ExitCode)
	}
	res.Target = target
	if u, uerr := url.Parse(target); uerr == nil && u.Hostname() != "" {
		res.ReachedTarget = s.scanTriageReachedTarget(t, u.Hostname())
	}
	if res.Hits > 0 {
		if hits, infoHits, herr := s.fetchScanTriageShortlist(scanCtx, t); herr != nil {
			log.Printf("[scan-triage] task %s: shortlist fetch failed (%v); fact carries the count only", t.ID, herr)
		} else {
			// The fact node's shortlist carries only actionable hits;
			// info-only hits are counted, not handed to the LLM loop.
			res.Shortlist, res.InfoHits = hits, infoHits
		}
	}
	return res, nil
}

// fetchScanTriageShortlist reads the scan output back out of the worker
// (one cheap exec; the container is already warm) and splits it into the
// actionable shortlist (severity >= low) and the info-only count. The full
// file stays in /workspace.
func (s *Server) fetchScanTriageShortlist(ctx context.Context, t *Task) (actionable []scanTriageHit, infoHits int, err error) {
	resp, err := s.sandboxClient.Exec(ctx, t.ID, sandbox.ExecRequest{
		Argv:      []string{"head", "-n", strconv.Itoa(scanTriageMaxShortlist), scanTriageOutputFile},
		Workdir:   "/workspace",
		TimeoutMS: 30000,
	})
	if err != nil {
		return nil, 0, err
	}
	if resp.ExitCode != 0 {
		return nil, 0, fmt.Errorf("head %s exited %d: %s", scanTriageOutputFile, resp.ExitCode, strings.TrimSpace(resp.Stderr))
	}
	for _, line := range strings.Split(resp.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var raw struct {
			TemplateID string `json:"template-id"`
			Matched    string `json:"matched"`
			Host       string `json:"host"`
			Info       struct {
				Name     string `json:"name"`
				Severity string `json:"severity"`
			} `json:"info"`
		}
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			continue
		}
		matched := raw.Matched
		if matched == "" {
			matched = raw.Host
		}
		hit := scanTriageHit{
			TemplateID: raw.TemplateID,
			Name:       raw.Info.Name,
			Severity:   raw.Info.Severity,
			Matched:    matched,
		}
		if scanTriageActionable(raw.Info.Severity) {
			actionable = append(actionable, hit)
		} else {
			infoHits++
		}
	}
	return actionable, infoHits, nil
}

// recordScanTriage writes the triage fact node (the handoff to the LLM
// loop when the task proceeds, and the "no hits" report when it completes),
// an activity line, and best-effort summary files in the task directory.
func (s *Server) recordScanTriage(t *Task, res scanTriageResult, verdict scanTriageVerdict) {
	summary := fmt.Sprintf("Scan triage %s: mode=%s techs=%s tags=%s templates=%d duration_s=%d hits=%d (actionable=%d, info=%d) reached_target=%v truncated=%s verdict=%s (output=%s)",
		res.Target, res.Mode, res.Techs, res.Tags, res.Templates, res.DurationS, res.Hits, len(res.Shortlist), res.InfoHits, res.ReachedTarget, res.Truncated, verdict, scanTriageOutputFile)
	if res.Error != "" {
		summary += " error=" + res.Error
	}
	evBytes, _ := json.Marshal(res)
	payload := map[string]any{
		"subtype":        scanTriageFactSubtype,
		"summary":        summary,
		"source":         "tool_output",
		"confidence":     "observed",
		"mode":           res.Mode,
		"tags":           res.Tags,
		"techs":          res.Techs,
		"templates":      res.Templates,
		"duration_s":     res.DurationS,
		"scan_s":         res.ScanS,
		"hits":           res.Hits,
		"info_hits":      res.InfoHits,
		"reached_target": res.ReachedTarget,
		"truncated":      res.Truncated,
		"target":         res.Target,
		"verdict":        string(verdict),
		"output":         scanTriageOutputFile,
		"shortlist":      res.Shortlist,
		"evidence":       string(evBytes),
	}
	factID, err := t.Store.AddNode(db.KindFact, payload, 0, "confirmed", "system", nil)
	if err != nil {
		log.Printf("[scan-triage] task %s: failed to record triage fact: %v", t.ID, err)
	} else if origin, _ := t.Store.OriginFactID(); origin > 0 {
		_ = t.Store.Link(origin, db.RelYields, factID)
	}
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
	s.writeScanTriageFiles(t, res, verdict)
}

// writeScanTriageFiles persists the machine-readable summary and, on the
// clean path, a human-readable no-hits report in the task directory.
// Best effort: the fact node is the durable record.
func (s *Server) writeScanTriageFiles(t *Task, res scanTriageResult, verdict scanTriageVerdict) {
	if s == nil || s.engine == nil || s.engine.sandboxDataDir == "" {
		return
	}
	dir := filepath.Join(s.engine.sandboxDataDir, "tasks", t.ID)
	if err := os.MkdirAll(dir, 0o775); err != nil {
		log.Printf("[scan-triage] task %s: cannot create task dir %s: %v", t.ID, dir, err)
		return
	}
	summaryJSON, _ := json.MarshalIndent(res, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, scanTriageSummaryFile), summaryJSON, 0o644); err != nil {
		log.Printf("[scan-triage] task %s: cannot write %s: %v", t.ID, scanTriageSummaryFile, err)
	}
	if verdict != scanTriageCompleteClean {
		return
	}
	report := fmt.Sprintf("# Scan triage: no actionable hits — task completed without LLM\n\n"+
		"- Target: %s\n- Mode: %s (techs: %s; tags: %s)\n- Templates: %d\n- Duration: %d s (scan %d s)\n- Hits: %d total (%d actionable, %d info-only; truncated: %s)\n- Raw output: %s (in the task workspace)\n\n"+
		"The pre-LLM triage scan (fingerprint + directed nuclei scan, full-scan fallback for unknown stacks) found no actionable hits (severity >= low; info-only notes do not send a target to the LLM loop), so this task completed without spending any LLM tokens. No findings were recorded.\n",
		res.Target, res.Mode, res.Techs, res.Tags, res.Templates, res.DurationS, res.ScanS, res.Hits, len(res.Shortlist), res.InfoHits, res.Truncated, scanTriageOutputFile)
	if err := os.WriteFile(filepath.Join(dir, scanTriageReportFile), []byte(report), 0o644); err != nil {
		log.Printf("[scan-triage] task %s: cannot write %s: %v", t.ID, scanTriageReportFile, err)
	}
}

// completeScanTriageClean settles a clean task to done without any LLM
// call. Open seed intents are closed first so a later resume settles
// instead of waiting silently on an intent that will never run.
func (s *Server) completeScanTriageClean(t *Task) bool {
	if frontier, err := t.Store.Frontier(50); err != nil {
		log.Printf("[scan-triage] task %s: cannot list open intents: %v", t.ID, err)
	} else {
		for _, n := range frontier {
			if n.Kind == db.KindIntent {
				if err := t.Store.SetIntentState(n.ID, "done"); err != nil {
					log.Printf("[scan-triage] task %s: cannot close seed intent #%d: %v", t.ID, n.ID, err)
				}
			}
		}
	}
	won, err := s.m.SetTaskStatusGuarded(t.ID, "done", "")
	if err != nil {
		log.Printf("[scan-triage] task %s: failed to settle done: %v", t.ID, err)
		return false
	}
	if !won {
		// Already terminal (raced with a timeout/pause): stop anyway.
		return true
	}
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
		Summary: "Scan triage found no hits; task completed without LLM (0 LLM tokens spent)"})
	go s.reconcileConcurrency()
	return true
}
