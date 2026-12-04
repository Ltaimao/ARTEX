package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// caseCall invokes a finding-case handler directly with path values set,
// mirroring the assets_scope_test.go pattern.
func caseCall(t *testing.T, s *Server, h func(http.ResponseWriter, *http.Request), method, path, body string, pathValues map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	for k, v := range pathValues {
		req.SetPathValue(k, v)
	}
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

func seedCaseServer(t *testing.T) (*Server, int64, int64, int64, int64) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	// Close via t.Cleanup (registered first, so it runs last): the deletes
	// below must run while the manager is still open. A `defer m.Close()`
	// in the caller would run before cleanups and silently break them
	// ("sql: database is closed").
	t.Cleanup(func() { m.Close() })
	taskA, err := m.CreateTask("finding case A", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskB, err := m.CreateTask("finding case B", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, id := range []int64{mustTaskID(t, taskA.ID), mustTaskID(t, taskB.ID)} {
			if err := m.pg.DeleteTask(id); err != nil {
				t.Errorf("cleanup DeleteTask(%d): %v", id, err)
			}
		}
	})
	mk := func(vuln string) int64 {
		id, err := m.pg.AddFinding(mustTaskID(t, taskA.ID), 0, vuln, "", "high", "summary", "poc", "test", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	confirmed := mk("case-api-confirmed")
	verified := mk("case-api-verified")
	unverified := mk("case-api-unverified")
	if _, err := m.pg.SetFindingStatus(confirmed, db.FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetFindingVerification(verified, db.VerificationVerified, 3, "retest reproduced"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, id := range []int64{confirmed, verified, unverified} {
			// n==0 is fine: a test may already have deleted its own finding.
			if _, err := m.pg.DeleteFinding(id); err != nil {
				t.Errorf("cleanup DeleteFinding(%d): %v", id, err)
			}
		}
	})
	return &Server{m: m}, mustTaskID(t, taskA.ID), mustTaskID(t, taskB.ID), confirmed, verified
}

func TestFindingCaseHandlersCRUDAndIsolation(t *testing.T) {
	s, taskA, taskB, _, _ := seedCaseServer(t)
	taskPath := func(taskID int64) map[string]string { return map[string]string{"id": fmt.Sprint(taskID)} }

	// Create under task A.
	rec := caseCall(t, s, s.createFindingCase, http.MethodPost, "/api/tasks/x/finding-cases",
		`{"title":"SSRF to RCE","description":"chain"}`, taskPath(taskA))
	if rec.Code != 201 {
		t.Fatalf("create: want 201, got %d %s", rec.Code, rec.Body)
	}
	var created db.FindingCase
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Version != 1 || created.TaskID != taskA {
		t.Fatalf("created case wrong: %+v", created)
	}
	casePath := func(taskID int64) map[string]string {
		return map[string]string{"id": fmt.Sprint(taskID), "caseId": fmt.Sprint(created.ID)}
	}

	// List: A sees it, B sees nothing.
	rec = caseCall(t, s, s.listFindingCases, http.MethodGet, "/api/tasks/x/finding-cases", "", taskPath(taskA))
	var list struct {
		Items []db.FindingCase `json:"items"`
		Total int              `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if rec.Code != 200 || list.Total != 1 {
		t.Fatalf("list A: want total 1, got %d %s", rec.Code, rec.Body)
	}
	rec = caseCall(t, s, s.listFindingCases, http.MethodGet, "/api/tasks/x/finding-cases", "", taskPath(taskB))
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if rec.Code != 200 || list.Total != 0 {
		t.Fatalf("list B: want total 0, got %d %s", rec.Code, rec.Body)
	}

	// Detail under B is 404 (cross-task isolation), under A is 200.
	rec = caseCall(t, s, s.getFindingCase, http.MethodGet, "/api/tasks/x/finding-cases/1", "", casePath(taskB))
	if rec.Code != 404 {
		t.Fatalf("get under other task: want 404, got %d %s", rec.Code, rec.Body)
	}
	rec = caseCall(t, s, s.getFindingCase, http.MethodGet, "/api/tasks/x/finding-cases/1", "", casePath(taskA))
	if rec.Code != 200 {
		t.Fatalf("get: want 200, got %d %s", rec.Code, rec.Body)
	}

	// Update under the lock; stale version is 409.
	rec = caseCall(t, s, s.updateFindingCase, http.MethodPatch, "/api/tasks/x/finding-cases/1",
		`{"title":"renamed","expected_version":1}`, casePath(taskA))
	if rec.Code != 200 {
		t.Fatalf("update: want 200, got %d %s", rec.Code, rec.Body)
	}
	var updated db.FindingCase
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Version != 2 || updated.Title != "renamed" {
		t.Fatalf("updated case wrong: %+v", updated)
	}
	rec = caseCall(t, s, s.updateFindingCase, http.MethodPatch, "/api/tasks/x/finding-cases/1",
		`{"title":"stale","expected_version":1}`, casePath(taskA))
	if rec.Code != 409 {
		t.Fatalf("stale update: want 409, got %d %s", rec.Code, rec.Body)
	}

	// Delete, then the case is gone everywhere.
	rec = caseCall(t, s, s.deleteFindingCase, http.MethodDelete, "/api/tasks/x/finding-cases/1", "", casePath(taskA))
	if rec.Code != 200 {
		t.Fatalf("delete: want 200, got %d %s", rec.Code, rec.Body)
	}
	rec = caseCall(t, s, s.getFindingCase, http.MethodGet, "/api/tasks/x/finding-cases/1", "", casePath(taskA))
	if rec.Code != 404 {
		t.Fatalf("get after delete: want 404, got %d %s", rec.Code, rec.Body)
	}
}

func TestFindingCaseMemberHandlersGateAndVersion(t *testing.T) {
	s, taskA, _, confirmed, verified := seedCaseServer(t)
	taskVals := map[string]string{"id": fmt.Sprint(taskA)}

	rec := caseCall(t, s, s.createFindingCase, http.MethodPost, "/api/tasks/x/finding-cases",
		`{"title":"chain"}`, taskVals)
	var created db.FindingCase
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	memberVals := func(findingID int64) map[string]string {
		return map[string]string{"id": fmt.Sprint(taskA), "caseId": fmt.Sprint(created.ID), "findingId": fmt.Sprint(findingID)}
	}
	caseVals := map[string]string{"id": fmt.Sprint(taskA), "caseId": fmt.Sprint(created.ID)}

	// Unverified finding is refused with 422. The fixture's third finding is
	// pending+unverified; find it by vulnclass.
	var unverifiedID int64
	_ = s.m.pg.QueryRow(`SELECT id FROM findings WHERE vulnclass='case-api-unverified' ORDER BY id DESC LIMIT 1`).Scan(&unverifiedID)
	if unverifiedID == 0 {
		t.Fatal("unverified fixture finding missing")
	}
	rec = caseCall(t, s, s.addFindingCaseMember, http.MethodPost, "/api/tasks/x/finding-cases/1/members",
		fmt.Sprintf(`{"finding_id":%d,"position":1,"link_note":"entry","expected_version":1}`, unverifiedID), caseVals)
	if rec.Code != 422 {
		t.Fatalf("add unverified: want 422, got %d %s", rec.Code, rec.Body)
	}

	// Confirmed at position 1, verified appended; versions bump 1 -> 3.
	rec = caseCall(t, s, s.addFindingCaseMember, http.MethodPost, "/api/tasks/x/finding-cases/1/members",
		fmt.Sprintf(`{"finding_id":%d,"position":1,"link_note":"entry","expected_version":1}`, confirmed), caseVals)
	if rec.Code != 201 {
		t.Fatalf("add confirmed: want 201, got %d %s", rec.Code, rec.Body)
	}
	var added struct {
		Member  db.FindingCaseMember `json:"member"`
		Version int64                `json:"version"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &added); err != nil {
		t.Fatal(err)
	}
	if added.Version != 2 || added.Member.Position != 1 {
		t.Fatalf("added member wrong: %+v", added)
	}
	rec = caseCall(t, s, s.addFindingCaseMember, http.MethodPost, "/api/tasks/x/finding-cases/1/members",
		fmt.Sprintf(`{"finding_id":%d,"link_note":"escalation","expected_version":2}`, verified), caseVals)
	if rec.Code != 201 {
		t.Fatalf("append verified: want 201, got %d %s", rec.Code, rec.Body)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &added); err != nil {
		t.Fatal(err)
	}
	if added.Version != 3 || added.Member.Position != 2 {
		t.Fatalf("appended member wrong: %+v", added)
	}

	// Stale add is 409; duplicate member is 409.
	rec = caseCall(t, s, s.addFindingCaseMember, http.MethodPost, "/api/tasks/x/finding-cases/1/members",
		fmt.Sprintf(`{"finding_id":%d,"position":5,"expected_version":1}`, verified), caseVals)
	if rec.Code != 409 {
		t.Fatalf("stale add: want 409, got %d %s", rec.Code, rec.Body)
	}
	rec = caseCall(t, s, s.addFindingCaseMember, http.MethodPost, "/api/tasks/x/finding-cases/1/members",
		fmt.Sprintf(`{"finding_id":%d,"position":5,"expected_version":3}`, confirmed), caseVals)
	if rec.Code != 409 {
		t.Fatalf("duplicate add: want 409, got %d %s", rec.Code, rec.Body)
	}

	// Patch the link note (version 3 -> 4), then move verified to position 1
	// (version 4 -> 5), then remove it with the query-string version.
	rec = caseCall(t, s, s.updateFindingCaseMember, http.MethodPatch, "/api/tasks/x/finding-cases/1/members/1",
		`{"link_note":"entry, unauthenticated","expected_version":3}`, memberVals(confirmed))
	if rec.Code != 200 {
		t.Fatalf("patch link note: want 200, got %d %s", rec.Code, rec.Body)
	}
	rec = caseCall(t, s, s.updateFindingCaseMember, http.MethodPatch, "/api/tasks/x/finding-cases/1/members/1",
		`{"position":1,"expected_version":4}`, memberVals(verified))
	if rec.Code != 200 {
		t.Fatalf("move member: want 200, got %d %s", rec.Code, rec.Body)
	}
	var moved struct {
		Version int64 `json:"version"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &moved); err != nil {
		t.Fatal(err)
	}
	if moved.Version != 5 {
		t.Fatalf("move: want version 5, got %+v", moved)
	}
	rec = caseCall(t, s, s.removeFindingCaseMember, http.MethodDelete,
		"/api/tasks/x/finding-cases/1/members/1?expected_version=5", "", memberVals(verified))
	if rec.Code != 200 {
		t.Fatalf("remove member: want 200, got %d %s", rec.Code, rec.Body)
	}
	rec = caseCall(t, s, s.removeFindingCaseMember, http.MethodDelete,
		"/api/tasks/x/finding-cases/1/members/1?expected_version=6", "", memberVals(verified))
	if rec.Code != 404 {
		t.Fatalf("re-remove: want 404, got %d %s", rec.Code, rec.Body)
	}

	// The detail now shows one step, confirmed, with the edited note.
	rec = caseCall(t, s, s.getFindingCase, http.MethodGet, "/api/tasks/x/finding-cases/1", "", caseVals)
	var detail db.FindingCaseWithMembers
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if len(detail.Members) != 1 || detail.Members[0].FindingID != confirmed ||
		detail.Members[0].LinkNote != "entry, unauthenticated" {
		t.Fatalf("detail after edits wrong: %+v", detail.Members)
	}
}

func TestFindingCaseExportRendersChainFirst(t *testing.T) {
	s, taskA, _, confirmed, verified := seedCaseServer(t)

	c, err := s.m.pg.CreateFindingCase(taskA, "SSRF to RCE", "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if _, _, err := s.m.pg.AddFindingCaseMember(ctx, c.ID, confirmed, 1, "entry", 1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.m.pg.AddFindingCaseMember(ctx, c.ID, verified, 2, "escalation", 2); err != nil {
		t.Fatal(err)
	}
	// One more unchained finding in the same task.
	extra, err := s.m.pg.AddFinding(taskA, 0, "case-api-extra", "", "low", "summary", "", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = s.m.pg.DeleteFinding(extra) }()

	fs := make([]*db.DBFinding, 0, 3)
	for _, id := range []int64{confirmed, verified, extra} {
		f, err := s.m.pg.GetFinding(id)
		if err != nil || f == nil {
			t.Fatalf("GetFinding(%d): %v", id, err)
		}
		fs = append(fs, f)
	}
	md := s.findingsMarkdownWithChains(fs, time.Unix(0, 0))
	for _, want := range []string{
		"## Attack Chains", "### Chain 1. SSRF to RCE",
		"1. **[HIGH] ", "entry", "2. **[HIGH] ", "escalation",
		"### 1. [LOW] case-api-extra",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("chain export missing %q in\n%s", want, md)
		}
	}
	if !strings.Contains(md, "- **Total findings**: 3") {
		t.Errorf("chain export lost the total count\n%s", md)
	}
}
