package db

import (
	"testing"
)

// TestListTaskScopeWithSourcesReturnsApprovalAndExpanded pins the scope-list
// display bug: ListTaskScopeWithSources omitted approved_by_operator and
// expanded from its SELECT, so GET /api/tasks/{id}/scope returned false for
// both even when the DB rows had them true (ListTaskScope selected them).
func TestListTaskScopeWithSourcesReturnsApprovalAndExpanded(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTask("scope-columns", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	// Operator-approved row: approved=true, expanded=false via the API.
	// (Add*Scope return the input struct without the DB id, so resolve the
	// real ids from ListTaskScope before asserting on them.)
	op, err := assets.AddOperatorScope(task.ID, "root_domain", "scopefix.test", "operator approval")
	if err != nil {
		t.Fatal(err)
	}
	if !op.ApprovedByOperator {
		t.Fatalf("operator row must be approved: %+v", op)
	}

	// Agent row covered by the declared root domain: approved=false,
	// expanded=false.
	covered, err := assets.AddAgentScope(task.ID, "subdomain", "www.scopefix.test", "agent widen", "agent")
	if err != nil {
		t.Fatal(err)
	}
	if covered.ApprovedByOperator || covered.Expanded {
		t.Fatalf("covered agent row must be unapproved and unexpanded: %+v", covered)
	}

	// Agent row outside any declared scope: approved=false, expanded=true.
	outside, err := assets.AddAgentScope(task.ID, "subdomain", "other.invalid", "agent widen", "agent")
	if err != nil {
		t.Fatal(err)
	}
	if outside.ApprovedByOperator || !outside.Expanded {
		t.Fatalf("outside agent row must be unapproved and expanded: %+v", outside)
	}

	// The operator row can also carry expanded=true in the DB (set by a
	// later write path); the read path must return it verbatim.
	seeded, err := assets.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var opID int64
	for _, r := range seeded {
		if r.Kind == "root_domain" && r.Domain == "scopefix.test" {
			opID = r.ID
		}
	}
	if opID == 0 {
		t.Fatalf("operator row not found in ListTaskScope: %+v", seeded)
	}
	if _, err := d.Exec(`UPDATE task_scope SET expanded=TRUE WHERE id=$1`, opID); err != nil {
		t.Fatal(err)
	}

	rows, err := assets.ListTaskScopeWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string]TaskScope{}
	for _, r := range rows {
		byKey[r.Kind+"/"+r.Domain] = r
	}
	if len(byKey) != 3 {
		t.Fatalf("want 3 scope rows, got %d: %+v", len(byKey), rows)
	}
	if got := byKey["root_domain/scopefix.test"]; !got.ApprovedByOperator || !got.Expanded {
		t.Fatalf("operator row must read approved=true expanded=true, got %+v", got)
	}
	if got := byKey["subdomain/www.scopefix.test"]; got.ApprovedByOperator || got.Expanded {
		t.Fatalf("covered agent row must read approved=false expanded=false, got %+v", got)
	}
	if got := byKey["subdomain/other.invalid"]; got.ApprovedByOperator || !got.Expanded {
		t.Fatalf("outside agent row must read approved=false expanded=true, got %+v", got)
	}
}
