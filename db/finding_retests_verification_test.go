package db

import (
	"strings"
	"testing"
)

// runRetest drives one retest session to its terminal state with the given
// staged verdict, using the same calls the server makes, and returns its ID.
func runRetest(t *testing.T, d *DB, fid int64, verdict, summary, finish string) int64 {
	t.Helper()
	ctx := t.Context()
	r, c, _, err := d.CreateFindingRetest(ctx, fid, "")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := d.StartFindingRetest(ctx, r.ID); err != nil || !ok {
		t.Fatalf("start retest: ok=%v err=%v", ok, err)
	}
	if verdict != "" {
		if err := d.RecordFindingRetestResult(ctx, c.ID, verdict, summary, "retest evidence"); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.FinishFindingRetest(r.ID, finish, ""); err != nil {
		t.Fatal(err)
	}
	return r.ID
}

func verificationOf(t *testing.T, d *DB, fid int64) (status string, poe int, note string) {
	t.Helper()
	if err := d.QueryRow(`SELECT verification_status, poe_level, verification_note FROM findings WHERE id=$1`, fid).
		Scan(&status, &poe, &note); err != nil {
		t.Fatal(err)
	}
	return
}

func TestRetestReproducedVerifiesUnverifiedFinding(t *testing.T) {
	d, fid := retestDB(t)
	runRetest(t, d, fid, "reproduced", "still exploitable with the original PoC", "completed")
	status, _, note := verificationOf(t, d, fid)
	if status != VerificationVerified || !strings.Contains(note, "retest") || !strings.Contains(note, "reproduced") {
		t.Fatalf("verification after reproduced: status=%s note=%q", status, note)
	}
}

func TestRetestFixedVerifiesAndKeepsFixedStatus(t *testing.T) {
	d, fid := retestDB(t)
	runRetest(t, d, fid, "fixed", "payload now rejected, control still works", "completed")
	status, _, note := verificationOf(t, d, fid)
	if status != VerificationVerified || !strings.Contains(note, "retest") || !strings.Contains(note, "fixed") {
		t.Fatalf("verification after fixed: status=%s note=%q", status, note)
	}
	f, err := d.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("get finding: %v", err)
	}
	if f.Status != FindingFixed {
		t.Fatalf("human status after fixed retest = %q, want %q", f.Status, FindingFixed)
	}
}

func TestRetestInconclusiveDoesNotDowngradeVerified(t *testing.T) {
	d, fid := retestDB(t)
	if err := d.SetFindingVerification(fid, VerificationVerified, 3, ""); err != nil {
		t.Fatal(err)
	}
	runRetest(t, d, fid, "inconclusive", "target unreachable from the retest session", "completed")
	status, poe, note := verificationOf(t, d, fid)
	if status != VerificationVerified || poe != 3 || note != "" {
		t.Fatalf("verified finding after inconclusive: status=%s poe=%d note=%q", status, poe, note)
	}
}

func TestRetestFailedOrStoppedLeavesVerificationUnchanged(t *testing.T) {
	for _, finish := range []string{"failed", "stopped"} {
		t.Run(finish, func(t *testing.T) {
			d, fid := retestDB(t)
			if err := d.SetFindingVerification(fid, VerificationNotAssessed, 3, "earlier note"); err != nil {
				t.Fatal(err)
			}
			// A verdict staged before the session was cut off must not count.
			runRetest(t, d, fid, "reproduced", "staged before interruption", finish)
			status, poe, note := verificationOf(t, d, fid)
			if status != VerificationNotAssessed || poe != 3 || note != "earlier note" {
				t.Fatalf("after %s: status=%s poe=%d note=%q", finish, status, poe, note)
			}
		})
	}
}

func TestRetestUpgradesFromNotAssessedAndBlocked(t *testing.T) {
	for _, from := range []string{VerificationNotAssessed, VerificationBlocked} {
		t.Run(from, func(t *testing.T) {
			d, fid := retestDB(t)
			if err := d.SetFindingVerification(fid, from, 0, ""); err != nil {
				t.Fatal(err)
			}
			runRetest(t, d, fid, "reproduced", "reproduced on retest", "completed")
			if status, _, _ := verificationOf(t, d, fid); status != VerificationVerified {
				t.Fatalf("from %s after reproduced: status=%s", from, status)
			}
		})
	}
}

// --- P1 B1 verifier verdicts ---

// runVerification drives one verification session to its terminal state with
// the given staged verdict, using the same calls the server makes.
func runVerification(t *testing.T, d *DB, fid int64, verdict, summary, finish string) int64 {
	t.Helper()
	ctx := t.Context()
	v, c, _, err := d.CreateFindingVerification(ctx, fid, "")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := d.StartFindingVerification(ctx, v.ID); err != nil || !ok {
		t.Fatalf("start verification: ok=%v err=%v", ok, err)
	}
	if verdict != "" {
		if err := d.RecordFindingVerification(ctx, c.ID, verdict, summary, "verification evidence"); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.FinishFindingVerification(v.ID, finish, ""); err != nil {
		t.Fatal(err)
	}
	return v.ID
}

func verificationCleanup(t *testing.T, d *DB, fid int64) {
	t.Helper()
	t.Cleanup(func() {
		// DeleteFinding cascades the verification rows; drop the orphaned
		// conversations they pointed at.
		if _, err := d.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_verifications WHERE finding_id=$1)`, fid); err != nil {
			t.Error(err)
		}
	})
}

func findingState(t *testing.T, d *DB, fid int64) (status, verification, note string) {
	t.Helper()
	f, err := d.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("get finding %d: %v", fid, err)
	}
	return f.Status, f.VerificationStatus, f.VerificationNote
}

func TestVerificationVerifiedConfirmsPendingFinding(t *testing.T) {
	d, fid := retestDB(t)
	verificationCleanup(t, d, fid)
	runVerification(t, d, fid, VerifierVerdictVerified, "exploit reproduced against the live service", "completed")
	status, verification, note := findingState(t, d, fid)
	if status != FindingConfirmed {
		t.Fatalf("status = %q, want %q", status, FindingConfirmed)
	}
	if verification != VerificationVerified {
		t.Fatalf("verification_status = %q, want verified", verification)
	}
	if !strings.Contains(note, "verified") {
		t.Fatalf("verification_note = %q, want it to mention the verdict", note)
	}
}

func TestVerificationNotReproducedMarksFalsePositive(t *testing.T) {
	d, fid := retestDB(t)
	verificationCleanup(t, d, fid)
	runVerification(t, d, fid, VerifierVerdictNotReproduced, "no such endpoint exists", "completed")
	status, verification, note := findingState(t, d, fid)
	if status != FindingFalsePositive {
		t.Fatalf("status = %q, want %q", status, FindingFalsePositive)
	}
	if verification != "false_positive" {
		t.Fatalf("verification_status = %q, want false_positive", verification)
	}
	if !strings.Contains(note, VerifierVerdictNotReproduced) {
		t.Fatalf("verification_note = %q, want it to mention the verdict", note)
	}
}

func TestVerificationInconclusiveLeavesFindingUntouched(t *testing.T) {
	d, fid := retestDB(t)
	verificationCleanup(t, d, fid)
	runVerification(t, d, fid, VerifierVerdictInconclusive, "target unreachable during the check", "completed")
	status, verification, note := findingState(t, d, fid)
	if status != FindingPending {
		t.Fatalf("status = %q, want pending", status)
	}
	if verification != VerificationUnverified {
		t.Fatalf("verification_status = %q, want unverified", verification)
	}
	if !strings.Contains(note, VerifierVerdictInconclusive) {
		t.Fatalf("verification_note = %q, want it to record the inconclusive verdict", note)
	}
}

func TestVerificationFromNonPendingDoesNotMoveStatus(t *testing.T) {
	cases := []struct {
		name    string
		status  string
		verdict string
	}{
		{"confirmed stays confirmed", FindingConfirmed, VerifierVerdictVerified},
		{"resolved stays resolved", FindingResolved, VerifierVerdictNotReproduced},
		{"in_progress stays in_progress", FindingInProgress, VerifierVerdictVerified},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, fid := retestDB(t)
			verificationCleanup(t, d, fid)
			if _, err := d.SetFindingStatus(fid, tc.status); err != nil {
				t.Fatal(err)
			}
			runVerification(t, d, fid, tc.verdict, "later verdict", "completed")
			status, _, _ := findingState(t, d, fid)
			if status != tc.status {
				t.Fatalf("status = %q, want %q", status, tc.status)
			}
		})
	}
}

func TestVerificationDoesNotDowngradeDecidedMachineState(t *testing.T) {
	d, fid := retestDB(t)
	verificationCleanup(t, d, fid)
	// The receipt check (S1) already verified this finding.
	if err := d.SetFindingVerification(fid, VerificationVerified, 3, ""); err != nil {
		t.Fatal(err)
	}
	// A later verifier disagreeing must not flip the finding to
	// false_positive, and must not overwrite the verified machine state.
	runVerification(t, d, fid, VerifierVerdictNotReproduced, "agent could not reproduce", "completed")
	status, verification, note := findingState(t, d, fid)
	if status != FindingPending {
		t.Fatalf("status = %q, want pending (no flip against a decided machine state)", status)
	}
	if verification != VerificationVerified {
		t.Fatalf("verification_status = %q, want verified", verification)
	}
	if note != "" {
		t.Fatalf("verification_note = %q, want empty (later verdict must not overwrite)", note)
	}
}

func TestVerificationRepeatVerdictIsIdempotent(t *testing.T) {
	d, fid := retestDB(t)
	verificationCleanup(t, d, fid)
	runVerification(t, d, fid, VerifierVerdictVerified, "first pass", "completed")
	runVerification(t, d, fid, VerifierVerdictVerified, "second pass", "completed")
	status, verification, _ := findingState(t, d, fid)
	if status != FindingConfirmed || verification != VerificationVerified {
		t.Fatalf("status=%q verification=%q, want confirmed/verified", status, verification)
	}
}

func TestVerificationFailedOrStoppedLeavesFindingUnchanged(t *testing.T) {
	for _, finish := range []string{"failed", "stopped"} {
		t.Run(finish, func(t *testing.T) {
			d, fid := retestDB(t)
			verificationCleanup(t, d, fid)
			if err := d.SetFindingVerification(fid, VerificationNotAssessed, 0, "earlier note"); err != nil {
				t.Fatal(err)
			}
			runVerification(t, d, fid, VerifierVerdictVerified, "would have verified", finish)
			status, verification, note := findingState(t, d, fid)
			if status != FindingPending || verification != VerificationNotAssessed || note != "earlier note" {
				t.Fatalf("status=%q verification=%q note=%q, want pending/not_assessed/earlier note", status, verification, note)
			}
		})
	}
}

func TestVerificationMissingVerdictFails(t *testing.T) {
	d, fid := retestDB(t)
	verificationCleanup(t, d, fid)
	// Complete without recording a verdict: the row must be failed, and the
	// finding must stay pending/unverified.
	vid := runVerification(t, d, fid, "", "", "completed")
	v, err := d.GetFindingVerification(vid)
	if err != nil || v == nil {
		t.Fatalf("get verification: %v", err)
	}
	if v.Status != "failed" {
		t.Fatalf("verification status = %q, want failed", v.Status)
	}
	status, verification, _ := findingState(t, d, fid)
	if status != FindingPending || verification != VerificationUnverified {
		t.Fatalf("status=%q verification=%q, want pending/unverified", status, verification)
	}
}

// --- B5 second half: a reproduced retest on a resolved finding sends it back
// to confirmed; on a pending finding it only lifts the machine state. ---

func TestRetestResolvedReproducedReturnsToConfirmed(t *testing.T) {
	d, fid := retestDB(t)
	if _, err := d.SetFindingStatus(fid, FindingResolved); err != nil {
		t.Fatal(err)
	}
	runRetest(t, d, fid, "reproduced", "still exploitable", "completed")
	status, verification, _ := findingState(t, d, fid)
	if status != FindingConfirmed {
		t.Fatalf("status = %q, want %q", status, FindingConfirmed)
	}
	if verification != VerificationVerified {
		t.Fatalf("verification_status = %q, want verified", verification)
	}
}

func TestRetestResolvedFixedClosesFinding(t *testing.T) {
	d, fid := retestDB(t)
	if _, err := d.SetFindingStatus(fid, FindingResolved); err != nil {
		t.Fatal(err)
	}
	runRetest(t, d, fid, "fixed", "patched, no longer exploitable", "completed")
	status, _, _ := findingState(t, d, fid)
	if status != FindingFixed {
		t.Fatalf("status = %q, want %q", status, FindingFixed)
	}
}

func TestRetestPendingReproducedKeepsPendingStatus(t *testing.T) {
	d, fid := retestDB(t)
	runRetest(t, d, fid, "reproduced", "exploit reproduced", "completed")
	status, verification, _ := findingState(t, d, fid)
	if status != FindingPending {
		t.Fatalf("status = %q, want pending (reproduced only lifts the machine state)", status)
	}
	if verification != VerificationVerified {
		t.Fatalf("verification_status = %q, want verified", verification)
	}
}
