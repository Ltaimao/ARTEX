package db

import (
	"context"
	"errors"
	"testing"
)

// caseFixture seeds one task with findings in each triage state the chain
// gate cares about: two confirmed, one pending+verified (retest-verified),
// one pending+unverified, one false_positive.
type caseFixture struct {
	taskID     int64
	confirmed  int64
	confirmed2 int64
	verified   int64
	unverified int64
	falsePos   int64
	otherTask  int64
	otherFind  int64
}

func seedCaseFixture(t *testing.T, d *DB) *caseFixture {
	t.Helper()
	tk, err := d.CreateTask("finding case test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })
	other, err := d.CreateTask("finding case other task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(other.ID) })

	mk := func(taskID int64, vuln string) int64 {
		id, err := d.AddFinding(taskID, 0, vuln, "", "high", "summary", "poc", "test", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	fx := &caseFixture{taskID: tk.ID, otherTask: other.ID}
	fx.confirmed = mk(tk.ID, "case-confirmed")
	fx.confirmed2 = mk(tk.ID, "case-confirmed-2")
	fx.verified = mk(tk.ID, "case-verified")
	fx.unverified = mk(tk.ID, "case-unverified")
	fx.falsePos = mk(tk.ID, "case-falsepos")
	fx.otherFind = mk(other.ID, "case-other-task")
	t.Cleanup(func() {
		for _, id := range []int64{fx.confirmed, fx.confirmed2, fx.verified, fx.unverified, fx.falsePos, fx.otherFind} {
			// n==0 is fine: a test may already have deleted its own
			// finding (e.g. the cascade test). Only a real error is loud.
			if _, err := d.DeleteFinding(id); err != nil {
				t.Errorf("cleanup DeleteFinding(%d): %v", id, err)
			}
		}
	})
	// Drive the states through the low-level setter (no notification side
	// effects needed for chain tests).
	if _, err := d.SetFindingStatus(fx.confirmed, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(fx.confirmed2, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(fx.falsePos, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingVerification(fx.verified, VerificationVerified, 3, "retest reproduced"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingVerification(fx.falsePos, VerificationFalsePositive, 0, "verifier: not reproduced"); err != nil {
		t.Fatal(err)
	}
	return fx
}

func TestFindingCaseCreateListIsolatedByTask(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	// Close via t.Cleanup (registered first, so it runs last): the fixture's
	// t.Cleanup deletes must run while the handle is still open. A
	// `defer d.Close()` would run before cleanups and silently break them
	// ("sql: database is closed").
	t.Cleanup(func() { d.Close() })
	fx := seedCaseFixture(t, d)

	c, err := d.CreateFindingCase(fx.taskID, "SSRF to RCE", "chain via internal metadata")
	if err != nil {
		t.Fatal(err)
	}
	if c.Version != 1 {
		t.Fatalf("new case version: want 1, got %d", c.Version)
	}
	if _, err := d.CreateFindingCase(fx.taskID, "second chain", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateFindingCase(fx.otherTask, "other task chain", ""); err != nil {
		t.Fatal(err)
	}
	cases, err := d.ListFindingCases(fx.taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) != 2 {
		t.Fatalf("list task cases: want 2, got %d", len(cases))
	}
	for _, got := range cases {
		if got.TaskID != fx.taskID {
			t.Fatalf("list leaked case %d from task %d", got.ID, got.TaskID)
		}
	}
	other, err := d.ListFindingCases(fx.otherTask)
	if err != nil {
		t.Fatal(err)
	}
	if len(other) != 1 || other[0].Title != "other task chain" {
		t.Fatalf("other task list: want 1 'other task chain', got %+v", other)
	}
	if _, err := d.CreateFindingCase(0, "no task", ""); err == nil {
		t.Fatal("create with task 0 should fail")
	}
	if _, err := d.CreateFindingCase(fx.taskID, "  ", ""); err == nil {
		t.Fatal("create with blank title should fail")
	}
	if _, err := d.CreateFindingCase(999999999, "ghost task", ""); err == nil {
		t.Fatal("create in a missing task should fail")
	}
}

func TestFindingCaseMembersOrderGateAndVersion(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	ctx := context.Background()
	fx := seedCaseFixture(t, d)

	c, err := d.CreateFindingCase(fx.taskID, "chain", "")
	if err != nil {
		t.Fatal(err)
	}

	// Unverified finding is refused at add time.
	if _, _, err := d.AddFindingCaseMember(ctx, c.ID, fx.unverified, 1, "step", 1); !errors.Is(err, ErrFindingNotChainEligible) {
		t.Fatalf("add unverified: want ErrFindingNotChainEligible, got %v", err)
	}
	// False positive is refused even though it was once a candidate.
	if _, _, err := d.AddFindingCaseMember(ctx, c.ID, fx.falsePos, 1, "step", 1); !errors.Is(err, ErrFindingNotChainEligible) {
		t.Fatalf("add false positive: want ErrFindingNotChainEligible, got %v", err)
	}
	// Cross-task finding is refused.
	if _, _, err := d.AddFindingCaseMember(ctx, c.ID, fx.otherFind, 1, "step", 1); !errors.Is(err, ErrFindingCaseCrossTask) {
		t.Fatalf("add cross-task: want ErrFindingCaseCrossTask, got %v", err)
	}
	// Stale version is refused and writes nothing.
	if _, _, err := d.AddFindingCaseMember(ctx, c.ID, fx.confirmed, 1, "step", 99); !errors.Is(err, ErrFindingCaseVersionConflict) {
		t.Fatalf("add stale version: want ErrFindingCaseVersionConflict, got %v", err)
	}

	// Confirmed at position 2, verified appended (position 0 = append).
	m1, v, err := d.AddFindingCaseMember(ctx, c.ID, fx.confirmed, 2, "entry via SSRF", 1)
	if err != nil {
		t.Fatal(err)
	}
	if v != 2 || m1.Position != 2 {
		t.Fatalf("add confirmed: want version 2 position 2, got version %d position %d", v, m1.Position)
	}
	m2, v, err := d.AddFindingCaseMember(ctx, c.ID, fx.verified, 0, "then RCE", 2)
	if err != nil {
		t.Fatal(err)
	}
	if v != 3 || m2.Position != 3 {
		t.Fatalf("append verified: want version 3 position 3, got version %d position %d", v, m2.Position)
	}
	// Same finding twice, and an occupied position, are both refused.
	if _, _, err := d.AddFindingCaseMember(ctx, c.ID, fx.confirmed, 5, "dup", 3); err == nil {
		t.Fatal("duplicate finding in one case should fail")
	}
	if _, _, err := d.AddFindingCaseMember(ctx, c.ID, fx.confirmed2, 2, "occupied", 3); err == nil {
		t.Fatal("occupied position should fail")
	}

	chain, err := d.GetFindingCaseWithFindings(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(chain.Members) != 2 {
		t.Fatalf("chain members: want 2, got %d", len(chain.Members))
	}
	if chain.Members[0].FindingID != fx.confirmed || chain.Members[0].LinkNote != "entry via SSRF" {
		t.Fatalf("first step wrong: %+v", chain.Members[0])
	}
	if chain.Members[1].FindingID != fx.verified || chain.Members[1].LinkNote != "then RCE" {
		t.Fatalf("second step wrong: %+v", chain.Members[1])
	}

	// Link-note edit bumps the version; a stale edit fails.
	v, err = d.UpdateFindingCaseMemberLinkNote(ctx, c.ID, fx.confirmed, "entry via SSRF, then pivot", 3)
	if err != nil || v != 4 {
		t.Fatalf("link-note edit: want version 4, got %d (%v)", v, err)
	}
	if _, err := d.UpdateFindingCaseMemberLinkNote(ctx, c.ID, fx.confirmed, "stale", 3); !errors.Is(err, ErrFindingCaseVersionConflict) {
		t.Fatalf("stale link-note edit: want version conflict, got %v", err)
	}

	// Move swaps positions: verified 3 -> 2, confirmed 2 -> 3.
	v, err = d.MoveFindingCaseMember(ctx, c.ID, fx.verified, 2, 4)
	if err != nil || v != 5 {
		t.Fatalf("move: want version 5, got %d (%v)", v, err)
	}
	chain, err = d.GetFindingCaseWithFindings(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if chain.Members[0].FindingID != fx.verified || chain.Members[0].Position != 2 {
		t.Fatalf("after move first step: want verified@2, got %+v", chain.Members[0])
	}
	if chain.Members[1].FindingID != fx.confirmed || chain.Members[1].Position != 3 {
		t.Fatalf("after move second step: want confirmed@3, got %+v", chain.Members[1])
	}

	// Remove drops the step and bumps the version; the finding itself stays.
	v, err = d.RemoveFindingCaseMember(ctx, c.ID, fx.verified, 5)
	if err != nil || v != 6 {
		t.Fatalf("remove: want version 6, got %d (%v)", v, err)
	}
	if f, _ := d.GetFinding(fx.verified); f == nil {
		t.Fatal("removing a member must not delete the finding")
	}
	chain, err = d.GetFindingCaseWithFindings(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(chain.Members) != 1 || chain.Members[0].FindingID != fx.confirmed {
		t.Fatalf("after remove: want only confirmed, got %+v", chain.Members)
	}

	// Title edit under the lock; stale edit fails.
	updated, err := d.UpdateFindingCase(ctx, c.ID, "renamed chain", "new desc", 6)
	if err != nil || updated.Version != 7 || updated.Title != "renamed chain" {
		t.Fatalf("case edit: want version 7 'renamed chain', got %+v (%v)", updated, err)
	}
	if _, err := d.UpdateFindingCase(ctx, c.ID, "stale", "", 6); !errors.Is(err, ErrFindingCaseVersionConflict) {
		t.Fatalf("stale case edit: want version conflict, got %v", err)
	}

	// Delete the case; members go with it, findings stay.
	ok, err := d.DeleteFindingCase(c.ID)
	if err != nil || !ok {
		t.Fatalf("delete case: want (true,nil), got (%v,%v)", ok, err)
	}
	if got, _ := d.GetFindingCase(c.ID); got != nil {
		t.Fatalf("case should be gone, got %+v", got)
	}
	if f, _ := d.GetFinding(fx.confirmed); f == nil {
		t.Fatal("deleting a case must not delete its findings")
	}
}

func TestFindingCaseMemberGoneWhenFindingDeleted(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	ctx := context.Background()
	fx := seedCaseFixture(t, d)

	c, err := d.CreateFindingCase(fx.taskID, "chain", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.AddFindingCaseMember(ctx, c.ID, fx.confirmed, 1, "step", 1); err != nil {
		t.Fatal(err)
	}
	if n, err := d.DeleteFinding(fx.confirmed); err != nil || n != 1 {
		t.Fatalf("delete finding: want (1,nil), got (%d,%v)", n, err)
	}
	chain, err := d.GetFindingCaseWithFindings(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(chain.Members) != 0 {
		t.Fatalf("member should cascade away with its finding, got %d members", len(chain.Members))
	}
}

func TestListFindingCasesForFindings(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	ctx := context.Background()
	fx := seedCaseFixture(t, d)

	c1, err := d.CreateFindingCase(fx.taskID, "chain one", "")
	if err != nil {
		t.Fatal(err)
	}
	c2, err := d.CreateFindingCase(fx.taskID, "chain two", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.AddFindingCaseMember(ctx, c1.ID, fx.confirmed, 1, "first", 1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.AddFindingCaseMember(ctx, c1.ID, fx.verified, 2, "second", 2); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.AddFindingCaseMember(ctx, c2.ID, fx.verified, 1, "only", 1); err != nil {
		t.Fatal(err)
	}

	// Exporting only the confirmed finding intersects chain one only.
	chains, err := d.ListFindingCasesForFindings([]int64{fx.confirmed})
	if err != nil {
		t.Fatal(err)
	}
	if len(chains) != 1 || chains[0].ID != c1.ID || len(chains[0].Members) != 1 {
		t.Fatalf("partial export: want chain one with 1 member, got %+v", chains)
	}
	// Exporting both findings intersects both chains; chain one keeps order.
	chains, err = d.ListFindingCasesForFindings([]int64{fx.confirmed, fx.verified})
	if err != nil {
		t.Fatal(err)
	}
	if len(chains) != 2 {
		t.Fatalf("full export: want 2 chains, got %d", len(chains))
	}
	if len(chains[0].Members) != 2 || chains[0].Members[0].FindingID != fx.confirmed {
		t.Fatalf("chain one order wrong: %+v", chains[0].Members)
	}
	if len(chains[1].Members) != 1 || chains[1].Members[0].FindingID != fx.verified {
		t.Fatalf("chain two wrong: %+v", chains[1].Members)
	}
	// Empty selection intersects nothing.
	chains, err = d.ListFindingCasesForFindings(nil)
	if err != nil || len(chains) != 0 {
		t.Fatalf("empty selection: want 0 chains, got %v (%v)", chains, err)
	}
}
