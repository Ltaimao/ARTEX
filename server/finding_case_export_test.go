package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

func readZipEntries(t *testing.T, buf []byte) map[string]string {
	t.Helper()
	archive, err := zip.NewReader(bytes.NewReader(buf), int64(len(buf)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, entry := range archive.File {
		r, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		var content bytes.Buffer
		if _, err := content.ReadFrom(r); err != nil {
			t.Fatal(err)
		}
		_ = r.Close()
		out[entry.Name] = content.String()
	}
	return out
}

func TestFindingCaseSuggestionsHandler(t *testing.T) {
	s, taskA, taskB, confirmed, _ := seedCaseServer(t)

	// The seeded task has one confirmed + one verified finding with no
	// shared asset and no intent: no real link, so no suggestion.
	rec := caseCall(t, s, s.listFindingCaseSuggestions, "GET",
		fmt.Sprintf("/api/tasks/%d/finding-cases/suggestions", taskA), "",
		map[string]string{"id": fmt.Sprint(taskA)})
	if rec.Code != 200 {
		t.Fatalf("suggestions status: want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var empty struct {
		Items []*db.FindingChainSuggestion `json:"items"`
		Total int                          `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &empty); err != nil {
		t.Fatal(err)
	}
	if empty.Total != 0 {
		t.Fatalf("suggestions for unlinked findings: want 0, got %+v", empty.Items)
	}

	// Two confirmed findings sharing one asset: one shared_asset candidate.
	mk := func(vuln string) int64 {
		id, err := s.m.pg.AddFinding(taskA, 0, vuln, "", "high", "summary", "poc", "test", []int64{777})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.m.pg.SetFindingStatus(id, db.FindingConfirmed); err != nil {
			t.Fatal(err)
		}
		return id
	}
	assetA, assetB := mk("case-sugg-asset-a"), mk("case-sugg-asset-b")
	t.Cleanup(func() {
		for _, id := range []int64{assetA, assetB} {
			_, _ = s.m.pg.DeleteFinding(id)
		}
	})
	_ = confirmed

	rec = caseCall(t, s, s.listFindingCaseSuggestions, "GET",
		fmt.Sprintf("/api/tasks/%d/finding-cases/suggestions", taskA), "",
		map[string]string{"id": fmt.Sprint(taskA)})
	if rec.Code != 200 {
		t.Fatalf("suggestions status: want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Items []*db.FindingChainSuggestion `json:"items"`
		Total int                          `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Total != 1 || len(got.Items) != 1 {
		t.Fatalf("suggestions: want 1 shared_asset candidate, got %+v", got.Items)
	}
	sug := got.Items[0]
	if sug.Basis != "shared_asset" || len(sug.Members) != 2 || len(sug.Reasons) == 0 {
		t.Fatalf("suggestion shape wrong: %+v", sug)
	}
	ids := map[int64]bool{}
	for _, m := range sug.Members {
		ids[m.FindingID] = true
	}
	if !ids[assetA] || !ids[assetB] {
		t.Fatalf("suggestion members: want %d and %d, got %+v", assetA, assetB, sug.Members)
	}

	// Another task sees none of this task's candidates; a missing task 404s.
	rec = caseCall(t, s, s.listFindingCaseSuggestions, "GET",
		fmt.Sprintf("/api/tasks/%d/finding-cases/suggestions", taskB), "",
		map[string]string{"id": fmt.Sprint(taskB)})
	if rec.Code != 200 {
		t.Fatalf("other task suggestions status: want 200, got %d", rec.Code)
	}
	rec = caseCall(t, s, s.listFindingCaseSuggestions, "GET",
		"/api/tasks/999999/finding-cases/suggestions", "",
		map[string]string{"id": "999999"})
	if rec.Code != 404 {
		t.Fatalf("missing task suggestions status: want 404, got %d: %s", rec.Code, rec.Body.String())
	}
}

// TestFindingCaseSuggestionsRouteWinsOverCaseID proves the literal
// "suggestions" segment beats the "/finding-cases/{caseId}" wildcard on the
// real mux: GET .../finding-cases/suggestions must reach the suggestions
// handler (200 with items), not getFindingCase (which would 400 on the
// non-numeric case id).
func TestFindingCaseSuggestionsRouteWinsOverCaseID(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	taskA, err := m.CreateTask("finding case route A", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskAID := mustTaskID(t, taskA.ID)
	t.Cleanup(func() { _ = m.pg.DeleteTask(taskAID) })

	stamp := time.Now().UnixNano()
	s := &Server{
		m:              m,
		jwtKey:         []byte("0123456789abcdef0123456789abcdef"),
		loginLimit:     newLoginLimiter(time.Now),
		pwdLimit:       newLoginLimiter(time.Now),
		authHashKey:    fmt.Sprintf("test.password_hash.%d", stamp),
		authVersionKey: fmt.Sprintf("test.password_version.%d", stamp),
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1 OR key=$2`, s.authHashKey, s.authVersionKey)
	})
	s.setupToken = "setup-ok"
	w := httptest.NewRecorder()
	s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", strings.NewReader(`{"password":"correct-horse-1","setup_token":"setup-ok"}`)))
	if w.Code != 200 {
		t.Fatalf("init status=%d body=%s", w.Code, w.Body.String())
	}
	var issued struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &issued); err != nil || issued.Token == "" {
		t.Fatalf("init token: %v body=%s", err, w.Body.String())
	}

	req := requestWithToken("GET", fmt.Sprintf("/api/tasks/%d/finding-cases/suggestions", taskAID), issued.Token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("mux route status: want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Items []*db.FindingChainSuggestion `json:"items"`
		Total int                          `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Items == nil {
		t.Fatalf("suggestions response must carry an items array, got %s", rec.Body.String())
	}
	// And a numeric case id still routes to the case handler (404: no such case).
	req = requestWithToken("GET", fmt.Sprintf("/api/tasks/%d/finding-cases/999999", taskAID), issued.Token)
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("case route status: want 404, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestFindingsZipIncludesAttackChains(t *testing.T) {
	a := &db.DBFinding{ID: 11, Severity: "medium", Name: "SSRF", Status: db.FindingConfirmed, Summary: "ssrf"}
	b := &db.DBFinding{ID: 12, Severity: "critical", Name: "RCE", Status: db.FindingConfirmed, Summary: "rce"}
	chains := []report.FindingChain{{
		Title:       "SSRF to RCE",
		Description: "via internal metadata",
		Steps: []report.ChainStep{
			{Position: 1, LinkNote: "entry", Finding: a},
			{Position: 2, LinkNote: "escalation", Finding: b},
		},
	}}
	var buf bytes.Buffer
	if err := writeFindingsEvidenceZip(&buf, []*db.DBFinding{a, b}, t.TempDir(), time.Now(), chains); err != nil {
		t.Fatal(err)
	}
	entries := readZipEntries(t, buf.Bytes())
	chainsMD, ok := entries["attack-chains.md"]
	if !ok {
		t.Fatalf("zip entries %v: want attack-chains.md", keysOf(entries))
	}
	for _, want := range []string{"# Attack Chains", "### Chain 1. SSRF to RCE", "via internal metadata", "entry", "escalation", "finding #11", "finding #12"} {
		if !strings.Contains(chainsMD, want) {
			t.Errorf("attack-chains.md missing %q in\n%s", want, chainsMD)
		}
	}
	// Per-finding files are still all there, and csv/json are not this
	// function's business.
	if len(entries) != 3 {
		t.Fatalf("zip entries: want attack-chains.md + 2 finding files, got %v", keysOf(entries))
	}
	for _, name := range []string{"medium_SSRF_11.md", "critical_RCE_12.md"} {
		if _, ok := entries[name]; !ok {
			t.Errorf("zip missing per-finding file %s (have %v)", name, keysOf(entries))
		}
	}
}

func TestFindingsZipDissolvedChainHasNoChainsFile(t *testing.T) {
	// The chain's second step flipped to false_positive after chaining:
	// ChainMarkdown dissolves it, so the zip carries no attack-chains.md —
	// the same rule as the md-single export — and both findings still get
	// their own files.
	a := &db.DBFinding{ID: 21, Severity: "high", Name: "XSS", Status: db.FindingConfirmed, Summary: "xss"}
	b := &db.DBFinding{ID: 22, Severity: "high", Name: "CSRF", Status: db.FindingFalsePositive, Summary: "csrf"}
	chains := []report.FindingChain{{
		Title: "XSS to CSRF",
		Steps: []report.ChainStep{
			{Position: 1, LinkNote: "entry", Finding: a},
			{Position: 2, LinkNote: "escalation", Finding: b},
		},
	}}
	var buf bytes.Buffer
	if err := writeFindingsEvidenceZip(&buf, []*db.DBFinding{a, b}, t.TempDir(), time.Now(), chains); err != nil {
		t.Fatal(err)
	}
	entries := readZipEntries(t, buf.Bytes())
	if _, ok := entries["attack-chains.md"]; ok {
		t.Fatalf("dissolved chain must not produce attack-chains.md (have %v)", keysOf(entries))
	}
	if len(entries) != 2 {
		t.Fatalf("zip entries: want exactly the 2 finding files, got %v", keysOf(entries))
	}
}

func keysOf(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}
