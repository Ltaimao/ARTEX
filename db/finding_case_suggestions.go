package db

import (
	"fmt"
	"sort"
	"strings"
)

// Automatic chain suggestions (P1 B4 follow-up 1 of 3): candidates only, never
// an automatic chain. The operator still builds the case by hand; a
// suggestion only names findings that already share a real link, with the
// reason attached so the operator can judge whether the chain is real.
//
// Heuristic — what counts as a link, and what deliberately does not:
//
//   - Same producing intent (strongest, confidence 0.85): two findings whose
//     exploration nodes were both yielded by the same intent node
//     (intent --yields--> finding). The graph has no finding->finding edges,
//     so the shared producer is the only lineage link that exists; deeper
//     ancestry (a shared grandparent intent) is NOT used — sibling branches
//     of one ancestor are different lines of attack, not one chain.
//   - Shared asset (confidence 0.60): two findings with at least one asset
//     id in common. An asset is the entry point the findings were proven
//     against, so sharing one means the steps plausibly run against the
//     same target.
//   - Both (confidence 0.95): same intent AND at least one shared asset.
//
//   - Same vulnerability class alone is NOT a link: two SQL injections on
//     different assets are two findings, not a chain. Same severity alone
//     is not a link either. A finding with no intent and no asset is never
//     suggested — without a real link there is nothing to chain on.
//
// Gate: only ChainEligibleFinding rows are ever suggested (confirmed or
// verified, never false_positive). A candidate whose member set is already
// contained in an existing case is suppressed — suggesting a chain the
// operator already built would be noise.
//
// Order inside a suggestion is by escalating severity (foothold first,
// impact last: low -> medium -> high -> critical, discovery order breaking
// ties), because a chain reads as an escalation. Suggestions are returned
// best-first (confidence, then size) and capped, so a busy task does not
// drown the operator in candidates.

// SuggestedChainMember is one ordered step of a suggested chain.
type SuggestedChainMember struct {
	FindingID int64  `json:"finding_id"`
	Position  int    `json:"position"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
	VulnClass string `json:"vulnclass"`
}

// FindingChainSuggestion is one candidate chain: ordered members, why they
// belong together, and how much the heuristic trusts the link.
type FindingChainSuggestion struct {
	Members    []SuggestedChainMember `json:"members"`
	Confidence float64                `json:"confidence"`
	Basis      string                 `json:"basis"` // shared_intent | shared_asset | shared_intent_and_asset
	Reasons    []string               `json:"reasons"`
}

// MaxChainSuggestions caps how many candidates one call returns.
const MaxChainSuggestions = 10

// suggestion confidence by basis.
const (
	suggestConfidenceIntent      = 0.85
	suggestConfidenceAsset       = 0.60
	suggestConfidenceIntentAsset = 0.95
)

// sevEscalationRank orders findings inside a suggested chain: the foothold
// (lowest severity) first, the impact (highest severity) last. Unknown
// severities sort last, after the known ones.
var sevEscalationRank = map[string]int{"low": 0, "medium": 1, "high": 2, "critical": 3, "": 4}

func findingTitleForSuggestion(f *DBFinding) string {
	if f == nil {
		return "Uncategorized"
	}
	if strings.TrimSpace(f.Name) != "" {
		return f.Name
	}
	if strings.TrimSpace(f.VulnClass) != "" {
		return f.VulnClass
	}
	return "Uncategorized"
}

// SuggestFindingChains returns candidate chains for a task, best first.
// It never creates a case and never writes anything.
func (d *DB) SuggestFindingChains(taskID int64) ([]*FindingChainSuggestion, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("task_id is required")
	}
	task, err := d.GetTask(taskID)
	if err != nil {
		return nil, err
	}
	if task == nil {
		return nil, fmt.Errorf("task %d not found", taskID)
	}

	rows, err := d.Query(`SELECT `+findingSelectCols+`
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		WHERE f.task_id=$1 ORDER BY f.created_at ASC, f.id ASC`, taskID)
	if err != nil {
		return nil, err
	}
	all, err := scanFindings(rows)
	rows.Close()
	if err != nil {
		return nil, err
	}
	eligible := make([]*DBFinding, 0, len(all))
	for _, f := range all {
		if ChainEligibleFinding(f) {
			eligible = append(eligible, f)
		}
	}
	if len(eligible) < 2 {
		return []*FindingChainSuggestion{}, nil
	}

	// Producing intent per finding node (intent --yields--> finding node),
	// looked up through the task's exploration. Findings with no producing
	// intent (node_id null, or no yields edge) simply have no intent link.
	intentByNode := map[int64]int64{}
	intentSummary := map[int64]string{}
	if task.ExplorationID > 0 {
		intentRows, err := d.Query(`
			SELECT e.dst_id, e.src_id, COALESCE(n.payload->>'summary','')
			FROM exploration_edges e
			JOIN exploration_nodes n ON n.id = e.src_id AND n.exploration_id = e.exploration_id
			JOIN exploration_nodes dst ON dst.id = e.dst_id AND dst.exploration_id = e.exploration_id
			WHERE e.exploration_id=$1 AND e.rel=$2 AND n.kind='intent' AND dst.kind='finding'`,
			task.ExplorationID, RelYields)
		if err != nil {
			return nil, err
		}
		for intentRows.Next() {
			var nodeID, intentID int64
			var summary string
			if err := intentRows.Scan(&nodeID, &intentID, &summary); err != nil {
				intentRows.Close()
				return nil, err
			}
			intentByNode[nodeID] = intentID
			intentSummary[intentID] = summary
		}
		if err := intentRows.Err(); err != nil {
			intentRows.Close()
			return nil, err
		}
		intentRows.Close()
	}
	intentOf := func(f *DBFinding) int64 {
		if f.NodeID == nil {
			return 0
		}
		return intentByNode[*f.NodeID]
	}

	// Groups keyed by one real link each: one group per shared intent, one
	// per shared asset. A group of one is not a chain.
	type group struct {
		key     string
		members []*DBFinding
	}
	byIntent := map[int64][]*DBFinding{}
	byAsset := map[int64][]*DBFinding{}
	for _, f := range eligible {
		if intent := intentOf(f); intent != 0 {
			byIntent[intent] = append(byIntent[intent], f)
		}
		for _, assetID := range f.AssetIDs {
			byAsset[assetID] = append(byAsset[assetID], f)
		}
	}
	groups := []group{}
	for intent, members := range byIntent {
		if len(members) >= 2 {
			groups = append(groups, group{key: fmt.Sprintf("intent:%d", intent), members: members})
		}
	}
	for assetID, members := range byAsset {
		if len(members) >= 2 {
			groups = append(groups, group{key: fmt.Sprintf("asset:%d", assetID), members: members})
		}
	}

	// Member sets the operator already chained: a candidate fully contained
	// in one of these is suppressed, not re-suggested.
	eligibleIDs := make([]int64, 0, len(eligible))
	for _, f := range eligible {
		eligibleIDs = append(eligibleIDs, f.ID)
	}
	existing, err := d.ListFindingCasesForFindings(eligibleIDs)
	if err != nil {
		return nil, err
	}
	existingSets := make([]map[int64]bool, 0, len(existing))
	for _, c := range existing {
		set := map[int64]bool{}
		for _, m := range c.Members {
			set[m.FindingID] = true
		}
		if len(set) >= 2 {
			existingSets = append(existingSets, set)
		}
	}

	seen := map[string]*FindingChainSuggestion{}
	out := []*FindingChainSuggestion{}
	for _, g := range groups {
		members := append([]*DBFinding(nil), g.members...)
		// Escalating severity, discovery order breaking ties.
		sort.SliceStable(members, func(i, j int) bool {
			ri, rj := sevEscalationRank[members[i].Severity], sevEscalationRank[members[j].Severity]
			if ri != rj {
				return ri < rj
			}
			if !members[i].CreatedAt.Equal(members[j].CreatedAt) {
				return members[i].CreatedAt.Before(members[j].CreatedAt)
			}
			return members[i].ID < members[j].ID
		})
		idSet := map[int64]bool{}
		for _, f := range members {
			idSet[f.ID] = true
		}
		sigParts := make([]string, 0, len(members))
		for _, f := range members {
			sigParts = append(sigParts, fmt.Sprint(f.ID))
		}
		sort.Strings(sigParts)
		sig := strings.Join(sigParts, ",")
		// Suppress anything the operator already chained.
		suppressed := false
		for _, set := range existingSets {
			contained := true
			for id := range idSet {
				if !set[id] {
					contained = false
					break
				}
			}
			if contained {
				suppressed = true
				break
			}
		}
		if suppressed {
			continue
		}

		// Basis + confidence: does the whole group share one intent, and
		// does it share at least one asset?
		sharedIntent := int64(0)
		allSameIntent := true
		for _, f := range members {
			if intentOf(f) == 0 || (sharedIntent != 0 && intentOf(f) != sharedIntent) {
				allSameIntent = false
				break
			}
			sharedIntent = intentOf(f)
		}
		commonAssets := commonAssetIDs(members)
		basis := ""
		confidence := 0.0
		switch {
		case allSameIntent && len(commonAssets) > 0:
			basis, confidence = "shared_intent_and_asset", suggestConfidenceIntentAsset
		case allSameIntent:
			basis, confidence = "shared_intent", suggestConfidenceIntent
		case len(commonAssets) > 0:
			basis, confidence = "shared_asset", suggestConfidenceAsset
		default:
			// Cannot happen: every group is keyed by a shared intent or a
			// shared asset, so one of the two always holds. Skip rather
			// than emit a reason-less suggestion.
			continue
		}

		sug := &FindingChainSuggestion{Confidence: confidence, Basis: basis}
		for i, f := range members {
			sug.Members = append(sug.Members, SuggestedChainMember{
				FindingID: f.ID, Position: i + 1,
				Title: findingTitleForSuggestion(f), Severity: f.Severity, VulnClass: f.VulnClass,
			})
		}
		sug.Reasons = suggestionReasons(members, sharedIntent, allSameIntent, commonAssets, intentSummary)
		// Dedupe identical member sets across bases: the same findings can
		// share both an intent and an asset, so keep the highest-confidence
		// reading of the set.
		if prev, ok := seen[sig]; ok {
			if sug.Confidence > prev.Confidence {
				*prev = *sug
			}
			continue
		}
		seen[sig] = sug
		out = append(out, sug)
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Confidence != out[j].Confidence {
			return out[i].Confidence > out[j].Confidence
		}
		if len(out[i].Members) != len(out[j].Members) {
			return len(out[i].Members) > len(out[j].Members)
		}
		return out[i].Members[0].FindingID < out[j].Members[0].FindingID
	})
	if len(out) > MaxChainSuggestions {
		out = out[:MaxChainSuggestions]
	}
	return out, nil
}

// commonAssetIDs returns the asset ids present on every member, sorted.
func commonAssetIDs(members []*DBFinding) []int64 {
	if len(members) == 0 {
		return nil
	}
	counts := map[int64]int{}
	for _, f := range members {
		seen := map[int64]bool{}
		for _, id := range f.AssetIDs {
			if !seen[id] {
				counts[id]++
				seen[id] = true
			}
		}
	}
	out := []int64{}
	for id, n := range counts {
		if n == len(members) {
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// suggestionReasons spells out, in plain language, why these findings can
// plausibly form one chain. Every reason names the concrete shared fact
// (intent id, asset id, verification state) — a suggestion with no reason
// is not emitted.
func suggestionReasons(members []*DBFinding, sharedIntent int64, allSameIntent bool, commonAssets []int64, intentSummary map[int64]string) []string {
	reasons := []string{}
	if allSameIntent && sharedIntent != 0 {
		summary := strings.TrimSpace(intentSummary[sharedIntent])
		if summary != "" {
			reasons = append(reasons, fmt.Sprintf("Same producing intent #%d (%s) yielded all %d findings", sharedIntent, summary, len(members)))
		} else {
			reasons = append(reasons, fmt.Sprintf("Same producing intent #%d yielded all %d findings", sharedIntent, len(members)))
		}
	}
	if len(commonAssets) > 0 {
		ids := make([]string, 0, len(commonAssets))
		for _, id := range commonAssets {
			ids = append(ids, fmt.Sprintf("#%d", id))
		}
		reasons = append(reasons, fmt.Sprintf("Share asset %s — the steps run against the same target", strings.Join(ids, ", ")))
	}
	confirmed, verified := 0, 0
	for _, f := range members {
		switch {
		case f.Status == FindingConfirmed:
			confirmed++
		case f.VerificationStatus == VerificationVerified:
			verified++
		}
	}
	reasons = append(reasons, fmt.Sprintf("All %d members passed verification (%d confirmed, %d verified)", len(members), confirmed, verified))
	reasons = append(reasons, "Ordered by escalating severity — foothold first, impact last")
	return reasons
}
