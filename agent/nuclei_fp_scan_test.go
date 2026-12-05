package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/egress"
)

// The fingerprint-first scan block must reach the live prompts even when the
// noise profile is off (the default): it is code-owned and appended after
// rendering, not gated on the profile and not part of the DB-seeded bodies.
func TestNucleiScanBlockInWorkerPrompt(t *testing.T) {
	s := workerSystem("", "", "/data", "/run")
	for _, want := range []string{
		"nuclei-fp-scan",
		"NUCLEI_FP_SCAN",
		"ingest_scan_output",
		"full scan",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("worker prompt missing %q", want)
		}
	}
}

func TestNucleiScanBlockInPlannerPrompt(t *testing.T) {
	s := plannerSystem("Test http://dvwa/ for web vulnerabilities.", "/data", "/run")
	for _, want := range []string{
		"nuclei-fp-scan",
		"first intent",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("planner prompt missing %q", want)
		}
	}
}

// The block must not depend on the noise profile being active: with the
// profile off, renderNoiseProfile is empty but the block still renders.
func TestNucleiScanBlockIndependentOfNoiseProfile(t *testing.T) {
	if got := renderNoiseProfile(egress.Profile{}); got != "" {
		t.Fatalf("expected empty block for off profile, got %q", got)
	}
	if !strings.Contains(nucleiScanBlock, "nuclei-fp-scan") {
		t.Fatal("nucleiScanBlock does not name the script")
	}
}
