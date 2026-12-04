package db

import (
	"strings"
	"testing"
)

// suggestionFixture seeds a task with chain-eligible findings wired to real
// links: two confirmed findings from one intent, two confirmed findings
// sharing one asset, one confirmed loner (no intent, no asset), one
// pending+unverified finding sharing the asset, and one false positive
// sharing the asset. Only the real links may ever be suggested.
type suggestionFixture struct {
	taskID     int64
	intentA    int64 // confirmed, low severity
	intentB    int64 // confirmed, critical severity; same intent as intentA
	assetA     int64 // confirmed, high severity; shares asset 101
	assetB     int64 // confirmed, medium severity; shares asset 101
	loner      int64 // confirmed; no intent, no asset
	unverified int64 // pending + unverified; shares asset 101
	falsePos   int64 // false_positive; shares asset 101
}

func seedSuggestionFixture(t *testing.T, d *DB) *suggestionFixture {
	t.Helper()
	tk, err := d.CreateTask("finding chain suggestions test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })
	store := d.Exploration(tk.ExplorationID)
	intentID, err := store.AddIntent(map[string]any{"summary": "probe admin panel"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	mk := func(vuln, severity string, assets []int64) int64 {
		id, err := d.AddFinding(tk.ID, 0, vuln, "", severity, "summary", "poc", "test", assets)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	mkWithIntent := func(vuln, severity string) int64 {
		nodeID, err := store.AddNode(KindFinding, map[string]any{"vulnclass": vuln}, 9, "confirmed", "test", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Link(intentID, RelYields, nodeID); err != nil {
			t.Fatal(err)
		}
		id, err := d.AddFinding(tk.ID, nodeID, vuln, "", severity, "summary", "poc", "test", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	fx := &suggestionFixture{taskID: tk.ID}
	fx.intentA = mkWithIntent("sugg-intent-low", "low")
	fx.intentB = mkWithIntent("sugg-intent-critical", "critical")
	fx.assetA = mk("sugg-asset-high", "high", []int64{101})
	fx.assetB = mk("sugg-asset-medium", "medium", []int64{101})
	fx.loner = mk("sugg-loner", "high", nil)
	fx.unverified = mk("sugg-unverified", "high", []int64{101})
	fx.falsePos = mk("sugg-falsepos", "critical", []int64{101})
	t.Cleanup(func() {
		for _, id := range []int64{fx.intentA, fx.intentB, fx.assetA, fx.assetB, fx.loner, fx.unverified, fx.falsePos} {
			if _, err := d.DeleteFinding(id); err != nil {
				t.Errorf("cleanup DeleteFinding(%d): %v", id, err)
			}
		}
	})
	for _, id := range []int64{fx.intentA, fx.intentB, fx.assetA, fx.assetB, fx.loner} {
		if _, err := d.SetFindingStatus(id, FindingConfirmed); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.SetFindingStatus(fx.falsePos, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingVerification(fx.falsePos, VerificationFalsePositive, 0, "not reproduced"); err != nil {
		t.Fatal(err)
	}
	return fx
}

func suggestionMemberIDs(s *FindingChainSuggestion) []int64 {
	ids := make([]int64, 0, len(s.Members))
	for _, m := range s.Members {
		ids = append(ids, m.FindingID)
	}
	return ids
}

func sameIDSet(t *testing.T, got []int64, want ...int64) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("member set: got %v, want %v", got, want)
	}
	set := map[int64]bool{}
	for _, id := range got {
		set[id] = true
	}
	for _, id := range want {
		if !set[id] {
			t.Fatalf("member set: got %v, want %v", got, want)
		}
	}
}

func TestSuggestFindingChainsLinks(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	fx := seedSuggestionFixture(t, d)

	sugs, err := d.SuggestFindingChains(fx.taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(sugs) != 2 {
		t.Fatalf("suggestions: want 2 (intent pair + asset pair), got %d: %+v", len(sugs), sugs)
	}
	// Best first: the intent pair outranks the asset pair.
	intentSug, assetSug := sugs[0], sugs[1]
	if intentSug.Basis != "shared_intent" || intentSug.Confidence != suggestConfidenceIntent {
		t.Fatalf("first suggestion: want shared_intent/%.2f, got %s/%.2f", suggestConfidenceIntent, intentSug.Basis, intentSug.Confidence)
	}
	sameIDSet(t, suggestionMemberIDs(intentSug), fx.intentA, fx.intentB)
	if assetSug.Basis != "shared_asset" || assetSug.Confidence != suggestConfidenceAsset {
		t.Fatalf("second suggestion: want shared_asset/%.2f, got %s/%.2f", suggestConfidenceAsset, assetSug.Basis, assetSug.Confidence)
	}
	sameIDSet(t, suggestionMemberIDs(assetSug), fx.assetA, fx.assetB)

	for _, s := range sugs {
		if len(s.Reasons) == 0 {
			t.Fatalf("suggestion %+v has no reasons", s)
		}
		for _, m := range s.Members {
			if m.Title == "" || m.Severity == "" {
				t.Fatalf("suggestion member %+v missing title/severity", m)
			}
		}
	}
	// Escalating severity inside each suggestion: foothold first.
	if intentSug.Members[0].FindingID != fx.intentA || intentSug.Members[1].FindingID != fx.intentB {
		t.Fatalf("intent suggestion order: want low(%d) then critical(%d), got %+v", fx.intentA, fx.intentB, intentSug.Members)
	}
	if intentSug.Members[0].Position != 1 || intentSug.Members[1].Position != 2 {
		t.Fatalf("intent suggestion positions: want 1,2 got %+v", intentSug.Members)
	}
	if assetSug.Members[0].FindingID != fx.assetB || assetSug.Members[1].FindingID != fx.assetA {
		t.Fatalf("asset suggestion order: want medium(%d) then high(%d), got %+v", fx.assetB, fx.assetA, assetSug.Members)
	}
	// The loner, the unverified finding and the false positive appear in
	// no suggestion: no real link, or not chain-eligible.
	for _, s := range sugs {
		for _, id := range []int64{fx.loner, fx.unverified, fx.falsePos} {
			for _, m := range s.Members {
				if m.FindingID == id {
					t.Fatalf("finding %d must never be suggested (in %+v)", id, s)
				}
			}
		}
	}
	// The intent reason names the producing intent.
	found := false
	for _, r := range intentSug.Reasons {
		if strings.Contains(r, "intent") {
			found = true
		}
	}
	if !found {
		t.Fatalf("intent suggestion reasons %v do not name the intent", intentSug.Reasons)
	}
}

func TestSuggestFindingChainsIntentAndAsset(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	tk, err := d.CreateTask("finding chain suggestions both test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })
	store := d.Exploration(tk.ExplorationID)
	intentID, err := store.AddIntent(map[string]any{"summary": "probe api"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	mk := func(vuln, severity string) int64 {
		nodeID, err := store.AddNode(KindFinding, map[string]any{"vulnclass": vuln}, 9, "confirmed", "test", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Link(intentID, RelYields, nodeID); err != nil {
			t.Fatal(err)
		}
		id, err := d.AddFinding(tk.ID, nodeID, vuln, "", severity, "summary", "poc", "test", []int64{202})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.SetFindingStatus(id, FindingConfirmed); err != nil {
			t.Fatal(err)
		}
		return id
	}
	a, b := mk("sugg-both-a", "medium"), mk("sugg-both-b", "high")
	t.Cleanup(func() {
		for _, id := range []int64{a, b} {
			_, _ = d.DeleteFinding(id)
		}
	})

	sugs, err := d.SuggestFindingChains(tk.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Same intent AND same asset collapse into one suggestion at the top
	// confidence — the two bases must not emit two copies of the same pair.
	if len(sugs) != 1 {
		t.Fatalf("suggestions: want 1 merged candidate, got %d: %+v", len(sugs), sugs)
	}
	if sugs[0].Basis != "shared_intent_and_asset" || sugs[0].Confidence != suggestConfidenceIntentAsset {
		t.Fatalf("merged suggestion: want shared_intent_and_asset/%.2f, got %s/%.2f", suggestConfidenceIntentAsset, sugs[0].Basis, sugs[0].Confidence)
	}
	sameIDSet(t, suggestionMemberIDs(sugs[0]), a, b)
}

func TestSuggestFindingChainsSuppressesExistingChain(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	fx := seedSuggestionFixture(t, d)

	c, err := d.CreateFindingCase(fx.taskID, "already built", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.AddFindingCaseMember(t.Context(), c.ID, fx.assetA, 0, "", 1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.AddFindingCaseMember(t.Context(), c.ID, fx.assetB, 0, "", 2); err != nil {
		t.Fatal(err)
	}

	sugs, err := d.SuggestFindingChains(fx.taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(sugs) != 1 {
		t.Fatalf("suggestions after chaining the asset pair: want 1 (intent pair only), got %d: %+v", len(sugs), sugs)
	}
	sameIDSet(t, suggestionMemberIDs(sugs[0]), fx.intentA, fx.intentB)
}

func TestSuggestFindingChainsNoLinksNoSuggestions(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	tk, err := d.CreateTask("finding chain suggestions empty test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })
	// Two confirmed findings, different assets, no intent: no real link, so
	// no suggestion — never suggest on co-existence alone.
	for i, vuln := range []string{"sugg-nolink-a", "sugg-nolink-b"} {
		id, err := d.AddFinding(tk.ID, 0, vuln, "", "high", "summary", "poc", "test", []int64{int64(300 + i)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.SetFindingStatus(id, FindingConfirmed); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.DeleteFinding(id) })
	}
	sugs, err := d.SuggestFindingChains(tk.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(sugs) != 0 {
		t.Fatalf("suggestions: want none, got %+v", sugs)
	}
	if _, err := d.SuggestFindingChains(0); err == nil {
		t.Fatal("task_id 0 must fail")
	}
	if _, err := d.SuggestFindingChains(-999999); err == nil {
		t.Fatal("missing task must fail")
	}
}
