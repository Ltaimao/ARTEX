package server

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseNucleiFPScanSummaryFiltered(t *testing.T) {
	line := "NUCLEI_FP_SCAN mode=filtered tags=apache,php,misconfig,exposure,default-login techs=apache-http-server:2.4.25,debian,php templates=2778 duration_s=358 scan_s=352 hits=19 truncated=run1 output=triage.jsonl"
	res, ok := parseNucleiFPScanSummary(line)
	if !ok {
		t.Fatal("expected a parsed summary")
	}
	if res.Mode != "filtered" || res.Templates != 2778 || res.DurationS != 358 || res.ScanS != 352 || res.Hits != 19 || res.Truncated != "run1" || res.Output != "triage.jsonl" {
		t.Fatalf("unexpected parse: %+v", res)
	}
	if res.Error != "" {
		t.Fatalf("unexpected error field: %q", res.Error)
	}
}

func TestParseNucleiFPScanSummaryError(t *testing.T) {
	line := "NUCLEI_FP_SCAN mode=error tags=none techs=none templates=0 duration_s=0 hits=0 truncated=none output=triage.jsonl error=no-nuclei-templates"
	res, ok := parseNucleiFPScanSummary(line)
	if !ok {
		t.Fatal("expected a parsed summary")
	}
	if res.Mode != "error" || res.Error != "no-nuclei-templates" || res.Templates != 0 {
		t.Fatalf("unexpected parse: %+v", res)
	}
}

func TestParseNucleiFPScanSummarySkipped(t *testing.T) {
	line := "NUCLEI_FP_SCAN mode=skipped tags=none techs=none templates=14633 duration_s=12 scan_s=0 hits=0 truncated=none output=triage.jsonl error=no-fingerprint-full-fallback-off"
	res, ok := parseNucleiFPScanSummary(line)
	if !ok {
		t.Fatal("expected a parsed summary")
	}
	if res.Mode != "skipped" || res.Error != "no-fingerprint-full-fallback-off" {
		t.Fatalf("unexpected parse: %+v", res)
	}
}

func TestParseNucleiFPScanSummaryAbsent(t *testing.T) {
	if _, ok := parseNucleiFPScanSummary("some nuclei output\nwithout a summary\n"); ok {
		t.Fatal("expected no parse without a summary line")
	}
}

func TestScanTriageActionable(t *testing.T) {
	for _, sev := range []string{"low", "medium", "high", "critical", "unknown", "", "LOW"} {
		if !scanTriageActionable(sev) {
			t.Errorf("severity %q should be actionable", sev)
		}
	}
	for _, sev := range []string{"info", "Info", " INFO "} {
		if scanTriageActionable(sev) {
			t.Errorf("severity %q should NOT be actionable", sev)
		}
	}
}

func TestDecideScanTriage(t *testing.T) {
	hit := func(sev string) scanTriageHit { return scanTriageHit{TemplateID: "x", Severity: sev} }
	cases := []struct {
		name string
		in   scanTriageResult
		want scanTriageVerdict
	}{
		{"actionable hit proceeds", scanTriageResult{Mode: "filtered", Hits: 19, Truncated: "run1", ReachedTarget: true, Shortlist: []scanTriageHit{hit("high")}, InfoHits: 18}, scanTriageProceed},
		{"info-only hits complete", scanTriageResult{Mode: "filtered", Hits: 5, Truncated: "none", ReachedTarget: true, InfoHits: 5}, scanTriageCompleteClean},
		{"clean filtered completes", scanTriageResult{Mode: "filtered", Hits: 0, Truncated: "none", ReachedTarget: true}, scanTriageCompleteClean},
		{"clean full completes", scanTriageResult{Mode: "full", Hits: 0, Truncated: "none", ReachedTarget: true}, scanTriageCompleteClean},
		{"truncated empty proceeds", scanTriageResult{Mode: "filtered", Hits: 0, Truncated: "run1", ReachedTarget: true}, scanTriageProceed},
		{"truncated full proceeds", scanTriageResult{Mode: "full", Hits: 0, Truncated: "full", ReachedTarget: true}, scanTriageProceed},
		{"info-only but truncated proceeds", scanTriageResult{Mode: "filtered", Hits: 5, Truncated: "run1", ReachedTarget: true, InfoHits: 5}, scanTriageProceed},
		{"unaccounted hits proceed", scanTriageResult{Mode: "filtered", Hits: 3, Truncated: "none", ReachedTarget: true}, scanTriageProceed},
		{"unreached target never completes", scanTriageResult{Mode: "filtered", Hits: 0, Truncated: "none", ReachedTarget: false}, scanTriageProceed},
		{"unreached info hits never complete", scanTriageResult{Mode: "full", Hits: 9, Truncated: "none", ReachedTarget: false, InfoHits: 9}, scanTriageProceed},
		{"error proceeds", scanTriageResult{Mode: "error", Hits: 0, Error: "no-nuclei-templates"}, scanTriageProceed},
		{"skipped proceeds", scanTriageResult{Mode: "skipped", Hits: 0, Error: "no-fingerprint-full-fallback-off"}, scanTriageProceed},
		{"unknown mode proceeds", scanTriageResult{Mode: "weird", Hits: 0, Truncated: "none"}, scanTriageProceed},
	}
	for _, c := range cases {
		if got := decideScanTriage(c.in); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestScanTriageReachedTarget(t *testing.T) {
	dir := t.TempDir()
	auditDir := filepath.Join(dir, "egress-audit", "99")
	if err := os.MkdirAll(auditDir, 0o755); err != nil {
		t.Fatal(err)
	}
	rows := "{\"task_id\":\"99\",\"host\":\"clean1\",\"decision\":\"deny\"}\n" +
		"{\"task_id\":\"99\",\"host\":\"clean1\",\"decision\":\"allow\"}\n"
	if err := os.WriteFile(filepath.Join(auditDir, "egress.jsonl"), []byte(rows), 0o644); err != nil {
		t.Fatal(err)
	}
	s := &Server{engine: &Engine{sandboxDataDir: dir}}
	if !s.scanTriageReachedTarget(&Task{ID: "99"}, "clean1") {
		t.Fatal("expected reached for an allowed host")
	}
	if s.scanTriageReachedTarget(&Task{ID: "99"}, "other") {
		t.Fatal("expected unreached for a host with no allow")
	}
	if s.scanTriageReachedTarget(&Task{ID: "100"}, "clean1") {
		t.Fatal("expected unreached for a missing audit file")
	}
}

func TestScanTriageTarget(t *testing.T) {
	if got := scanTriageTarget(&Task{Goal: "Test http://dvwa/ for web vulnerabilities", Description: "DVWA at http://dvwa/"}); got != "http://dvwa/" {
		t.Fatalf("got %q, want http://dvwa/", got)
	}
	if got := scanTriageTarget(&Task{Goal: "do a thing", Description: "no url here"}); got != "" {
		t.Fatalf("got %q, want empty", got)
	}
}

func TestScanTriageEnvSwitches(t *testing.T) {
	t.Setenv("ARTEX_SCAN_TRIAGE", "0")
	if scanTriageEnabled() {
		t.Fatal("ARTEX_SCAN_TRIAGE=0 should disable the gate")
	}
	t.Setenv("ARTEX_SCAN_TRIAGE", "yes")
	if !scanTriageEnabled() {
		t.Fatal("ARTEX_SCAN_TRIAGE=yes should enable the gate")
	}
	t.Setenv("ARTEX_TRIAGE_FULL_FALLBACK", "off")
	if scanTriageFullFallbackOn() {
		t.Fatal("ARTEX_TRIAGE_FULL_FALLBACK=off should switch the fallback off")
	}
}

func TestScanTriageFullFallbackDefaultOn(t *testing.T) {
	// Default (unset) is on. Save/restore explicitly so the test does not
	// depend on the ambient environment.
	old, had := os.LookupEnv("ARTEX_TRIAGE_FULL_FALLBACK")
	if had {
		defer os.Setenv("ARTEX_TRIAGE_FULL_FALLBACK", old)
	} else {
		defer os.Unsetenv("ARTEX_TRIAGE_FULL_FALLBACK")
	}
	os.Unsetenv("ARTEX_TRIAGE_FULL_FALLBACK")
	if !scanTriageFullFallbackOn() {
		t.Fatal("unset ARTEX_TRIAGE_FULL_FALLBACK should default the fallback on")
	}
}
