package server

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

// S1 receipt check. A finding is verified only when a proof/verification
// traffic body is bound, the agent declared POE L3 or higher, and every quote
// appears verbatim (after whitespace normalization) in one of those response
// bodies. Anything else is unverified, blocked or not_assessed, with a note.

const (
	verificationMinPOE        = 3
	verificationMinQuoteRunes = 8       // shorter normalized quotes are ignored: "x7" proves nothing
	verificationReadCap       = 4 << 20 // bytes read per bound body; a quote beyond this cannot be confirmed
	verificationNoteQuoteLen  = 60
)

// boundBody is one bound response body, read through the evidence store and
// normalized for the substring check.
type boundBody struct {
	text      string // whitespace-normalized text (only when !nonText)
	truncated bool   // body was longer than verificationReadCap
	nonText   bool   // binary or non-UTF-8 content: never claimed as a match
}

// normalizeEvidenceText trims and collapses every run of whitespace to one space.
// Case is kept.
func normalizeEvidenceText(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// decodeEvidenceBody undoes the HTTP Content-Encoding declared in respHead on a
// captured response body, returning at most limit decoded bytes. Only identity
// and one layer of gzip or deflate are handled. Any other coding, a stacked
// coding or a stream that does not decode is an error: the raw bytes are never
// returned in place of a failed decode.
func decodeEvidenceBody(respHead string, raw []byte, limit int) (out []byte, truncated bool, err error) {
	coding := ""
	for _, line := range strings.Split(respHead, "\n") {
		name, value, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "Content-Encoding") {
			continue
		}
		for _, v := range strings.Split(value, ",") {
			switch v = strings.ToLower(strings.TrimSpace(v)); v {
			case "", "identity":
			case "gzip", "deflate":
				if coding != "" {
					return nil, false, fmt.Errorf("unsupported content-encoding: more than one compressed layer")
				}
				coding = v
			default:
				return nil, false, fmt.Errorf("unsupported content-encoding: %q", v)
			}
		}
	}
	if coding == "" || len(raw) == 0 {
		return raw, false, nil
	}
	var zr io.Reader
	switch {
	case coding == "gzip":
		zr, err = gzip.NewReader(bytes.NewReader(raw))
	case len(raw) >= 2 && raw[0]&0x0f == 8 && raw[0]>>4 <= 7 && (uint(raw[0])<<8|uint(raw[1]))%31 == 0:
		// HTTP "deflate" is the zlib format (RFC 9110); some servers send a bare
		// deflate stream instead, told apart by the zlib header.
		zr, err = zlib.NewReader(bytes.NewReader(raw))
	default:
		zr = flate.NewReader(bytes.NewReader(raw))
	}
	if err == nil {
		out, err = io.ReadAll(io.LimitReader(zr, int64(limit)+1))
	}
	if err != nil {
		return nil, false, fmt.Errorf("%s body: %w", coding, err)
	}
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

// readBoundResponse reads the response side of a bound snapshot through the
// evidence store (same bytes the UI shows), capped at verificationReadCap, and
// decodes its Content-Encoding under the same cap.
func readBoundResponse(store *evidence.Store, snap db.TrafficEvidenceSnapshot) (boundBody, error) {
	f, _, err := store.OpenBody(snap, "response")
	if err != nil {
		return boundBody{}, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, verificationReadCap+1))
	if err != nil {
		return boundBody{}, err
	}
	var bb boundBody
	if len(raw) > verificationReadCap {
		bb.truncated = true
		raw = raw[:verificationReadCap]
	}
	raw, cut, err := decodeEvidenceBody(snap.RespHead, raw, verificationReadCap)
	if err != nil {
		return boundBody{}, err
	}
	if cut {
		bb.truncated = true
	}
	if bb.truncated {
		// The cap may cut a multi-byte rune: drop at most UTFMax-1 trailing bytes.
		for i := 0; i < utf8.UTFMax-1 && !utf8.Valid(raw) && len(raw) > 0; i++ {
			raw = raw[:len(raw)-1]
		}
	}
	if bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) {
		bb.nonText = true
		return bb, nil
	}
	bb.text = normalizeEvidenceText(string(raw))
	return bb, nil
}

// assessFindingVerification computes the verification state of a finding from
// its bound traffic and the quotes the agent supplied. poe is the declared POE
// level (0 when absent). It never returns "verified" unless every rule passes.
func (s *Server) assessFindingVerification(ctx context.Context, findingID int64, poe int, quotes []string) (status, note string) {
	finding, err := s.m.pg.GetFinding(findingID)
	if err != nil {
		return db.VerificationNotAssessed, "finding read error: " + err.Error()
	}
	if finding == nil {
		return db.VerificationNotAssessed, "finding not found"
	}
	tr, err := s.m.pg.GetFindingTraffic(ctx, findingID)
	if err != nil {
		return db.VerificationNotAssessed, "binding read error: " + err.Error()
	}
	var proofs []db.FindingTrafficBinding
	for _, b := range tr.Bindings {
		if b.Role == "proof" || b.Role == "verification" {
			proofs = append(proofs, b)
		}
	}
	if len(proofs) == 0 {
		return db.VerificationUnverified, "no proof traffic bound"
	}
	if db.IsCORSFinding(finding.VulnClass) {
		for _, proof := range proofs {
			if err := db.ValidateCORSProofHeads(proof.Snapshot.ReqHead, proof.Snapshot.RespHead); err != nil {
				return db.VerificationUnverified, "CORS proof validation failed: " + err.Error()
			}
		}
	}
	if poe < verificationMinPOE {
		return db.VerificationUnverified, fmt.Sprintf("POE L%d below L3", poe)
	}
	if len(quotes) == 0 {
		return db.VerificationUnverified, "no evidence quotes provided"
	}
	var checked []string
	for _, q := range quotes {
		if utf8.RuneCountInString(normalizeEvidenceText(q)) >= verificationMinQuoteRunes {
			checked = append(checked, q)
		}
	}
	if len(checked) == 0 {
		return db.VerificationUnverified, "evidence quote too short"
	}
	store := s.evidenceStore()
	bodies := make([]boundBody, 0, len(proofs))
	for _, b := range proofs {
		bb, err := readBoundResponse(store, b.Snapshot)
		if err != nil {
			// Fail closed: an unreadable body is never an "unverified" verdict.
			return db.VerificationNotAssessed, "evidence body unreadable: " + err.Error()
		}
		bodies = append(bodies, bb)
	}
	for _, q := range checked {
		nq := normalizeEvidenceText(q)
		if nq != "" && quoteInBodies(nq, bodies) {
			continue
		}
		for _, bb := range bodies {
			if bb.nonText {
				return db.VerificationNotAssessed, "non-text evidence"
			}
		}
		for _, bb := range bodies {
			if bb.truncated {
				return db.VerificationNotAssessed, "quote not found within read cap of bound evidence"
			}
		}
		return db.VerificationUnverified, "quote not found in bound evidence: " + shortQuote(q)
	}
	return db.VerificationVerified, ""
}

func quoteInBodies(nq string, bodies []boundBody) bool {
	for _, bb := range bodies {
		if !bb.nonText && strings.Contains(bb.text, nq) {
			return true
		}
	}
	return false
}

// shortQuote returns the first verificationNoteQuoteLen runes of the trimmed
// quote, for use in a note.
func shortQuote(q string) string {
	r := []rune(strings.TrimSpace(q))
	if len(r) > verificationNoteQuoteLen {
		r = r[:verificationNoteQuoteLen]
	}
	return string(r)
}

// seedFindingVerificationSchema adds the S1 optional properties to the
// update_finding_report schema of existing databases. Idempotent: a property is
// added only when the stored schema lacks it, and user edits are preserved.
func (s *Server) seedFindingVerificationSchema() {
	raw, err := json.Marshal(s.toolUpdateFindingReport().InputSchema())
	if err != nil {
		log.Printf("[verification] tool schema: %v", err)
		return
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return
	}
	var properties map[string]json.RawMessage
	if err := json.Unmarshal(obj["properties"], &properties); err != nil {
		return
	}
	for _, name := range []string{"poe_level", "evidence_quotes"} {
		if len(properties[name]) == 0 {
			continue
		}
		_, err := s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,ARRAY['properties',$2::text],$3::jsonb,true),updated_at=now()
WHERE key=$1 AND system AND NOT(COALESCE(schema->'properties','{}'::jsonb) ? $2)`, "update_finding_report", name, string(properties[name]))
		if err != nil {
			log.Printf("[verification] upgrade update_finding_report.%s: %v", name, err)
		}
	}
}

// seedFindingEvidenceSchema adds the optional counterevidence /
// confidence_rationale properties to the report_finding schema of existing
// databases (SeedTool is first-insert only, so without this the model would never
// see them). Idempotent: a property is added only when the stored schema lacks it,
// and user edits are preserved.
func (s *Server) seedFindingEvidenceSchema() {
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key != "report_finding" {
			continue
		}
		raw, err := json.Marshal(seed.Schema)
		if err != nil {
			log.Printf("[evidence] report_finding schema: %v", err)
			return
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			return
		}
		var properties map[string]json.RawMessage
		if err := json.Unmarshal(obj["properties"], &properties); err != nil {
			return
		}
		for _, name := range []string{"counterevidence", "confidence_rationale"} {
			if len(properties[name]) == 0 {
				continue
			}
			_, err := s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,ARRAY['properties',$2::text],$3::jsonb,true),updated_at=now()
WHERE key=$1 AND system AND NOT(COALESCE(schema->'properties','{}'::jsonb) ? $2)`, "report_finding", name, string(properties[name]))
			if err != nil {
				log.Printf("[evidence] upgrade report_finding.%s: %v", name, err)
			}
		}
		return
	}
}

// ---------------------------------------------------------------------------
// P1 B1/B2/B7: first-verification agent (verifier), its tools, seed, finish,
// reporter re-trigger and compensation sweep.
//
// Vocabulary (three coexisting sets — do not mix them):
//   - verifier verdicts:      verified / not_reproduced / inconclusive
//     (stored in finding_verifications; see db/finding_verifications.go)
//   - retest verdicts:        reproduced / fixed / inconclusive
//     (stored in finding_retests)
//   - verification_status:    verified / unverified / blocked / not_assessed /
//     false_positive (machine state on findings; both agents write into it)
// The verifier decides whether a newly registered finding is real at all;
// the retester re-checks a finding after a fix.
// ---------------------------------------------------------------------------

// verifierFindingMessage is the on-finding trigger prompt for the verifier
// agent (B2). The trigger context appended after it carries the finding node
// id; the agent opens the verification session for exactly that finding.
const verifierFindingMessage = "A vulnerability was just registered. Verify it now, independently of the report writer: read the finding node id from the trigger context below and call get_finding_verification_context(finding_node_id) to open the verification session for that finding, then perform a minimal targeted verification against the original evidence and save exactly one verdict with record_finding_verification. Do not write the finding's report and do not change its status yourself; the system applies the verdict."

// Both tools derive the finding from server-owned conversation context. Tool
// arguments cannot redirect a result into a different finding or conversation —
// except get_finding_verification_context, which takes the node id from the
// trigger message to open the session: the trigger message is server-generated,
// and the session it opens is bound to this conversation from then on.
func (s *Server) findingVerificationTools() []actool.CoreTool {
	return []actool.CoreTool{
		roTool("get_finding_verification_context", "Open (or resume) the verification session for one newly registered vulnerability and read its evidence snapshot, current verification state, and task constraints. Pass finding_node_id from the trigger context (the exploration node id, not the findings-table id). The session binds to this conversation; a verification already running for the same finding in another session is refused.",
			objSchema(map[string]any{
				"finding_node_id": map[string]any{"type": "integer", "description": "exploration node id of the finding to verify (from the trigger context)"},
			}, "finding_node_id"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				var a struct {
					FindingNodeID int64 `json:"finding_node_id"`
				}
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if a.FindingNodeID <= 0 {
					return actool.Errorf("finding_node_id is required"), nil
				}
				findingID, err := s.m.pg.FindingIDByNodeID(a.FindingNodeID)
				if errors.Is(err, sql.ErrNoRows) {
					return actool.Errorf(fmt.Sprintf("no vulnerability record found for finding_node_id=%d", a.FindingNodeID)), nil
				}
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				v, created, err := s.m.pg.BeginFindingVerification(ctx, findingID, intercept.ConvIDFromContext(ctx), "")
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				var constraints []db.Constraint
				f, err := s.m.pg.GetFinding(findingID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if f != nil && f.TaskID != nil {
					if task, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10)); ok {
						constraints, err = task.Store.ListConstraints()
						if err != nil {
							return actool.Errorf(err.Error()), nil
						}
					}
				}
				return jsonResult(map[string]any{"verification": v, "created": created, "current_constraints": constraints})
			}),
		wrTool("record_finding_verification", "Save the single conclusion for the current verification session; the original vulnerability evidence and report stay unchanged. verified moves a pending finding to confirmed; not_reproduced marks it a false positive; inconclusive leaves the finding untouched. Evidence from this actual check is required; when it cannot be confirmed, state the blocking reason.",
			objSchema(map[string]any{
				"verdict":  map[string]any{"type": "string", "enum": []string{"verified", "not_reproduced", "inconclusive"}},
				"summary":  strParam("summary of this verification conclusion"),
				"evidence": strParam("Markdown: actual steps, observations, comparisons, and basis for the conclusion of this run; if unconfirmable, list what was checked and the blocking reason"),
			}, "verdict", "summary", "evidence"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				var a struct {
					Verdict  string `json:"verdict"`
					Summary  string `json:"summary"`
					Evidence string `json:"evidence"`
				}
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if err := s.m.pg.RecordFindingVerification(ctx, intercept.ConvIDFromContext(ctx), a.Verdict, a.Summary, a.Evidence); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"saved": true, "verdict": a.Verdict})
			}),
	}
}

// Seed the editable agent atomically, without an automatic discovery trigger.
// Once seeded, user edits/deletion survive restarts; a pre-existing key is kept.
// The on-finding trigger is created only together with a newly seeded agent, so
// a trigger the user deleted is never silently recreated — the compensation
// sweep below still covers findings in that case.
func (s *Server) seedFindingVerifier() error {
	for _, t := range s.findingVerificationTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal([]string{db.FindingVerificationAgentKey})
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	const flag = "finding_verifier_seed_v1"
	agentCreated := false
	if v, _, _ := s.m.pg.GetSetting(flag); v != "true" {
		tx, err := s.m.pg.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		// Lock this migration, including concurrent server initialization.
		if _, err = tx.Exec(`SELECT pg_advisory_xact_lock(7337741011)`); err != nil {
			return err
		}
		var done string
		err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, flag).Scan(&done)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if done != "true" {
			var id int64
			err = tx.QueryRow(`INSERT INTO agents(key,name,description,role,builtin,enabled)
			VALUES ($1,'Vulnerability Verifier','Verifies a newly registered vulnerability in a dedicated session and saves one verdict: verified, not_reproduced, or inconclusive.','assistant',false,true)
			ON CONFLICT (key) DO NOTHING RETURNING id`, db.FindingVerificationAgentKey).Scan(&id)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if id > 0 {
				agentCreated = true
				var pid int64
				if err = tx.QueryRow(`INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by)
				VALUES ($1,1,$2,'built-in default','system') RETURNING id`, id, agent.VerifierDefaultPrompt).Scan(&pid); err != nil {
					return err
				}
				if _, err = tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, id); err != nil {
					return err
				}
			}
			if _, err = tx.Exec(`INSERT INTO settings(key,value) VALUES ($1,'true') ON CONFLICT(key) DO UPDATE SET value='true'`, flag); err != nil {
				return err
			}
			if err = tx.Commit(); err != nil {
				return err
			}
		}
	}
	if !agentCreated {
		return nil
	}
	// Trigger run policy: parallel + none — one verification per vulnerability,
	// several findings concurrently each verifying their own.
	// merge must be none: otherwise (default all) a wave of findings merges into one run and parallelism is pointless.
	// maxParallel=5: at most 5 verification sessions at once, avoiding a burst of too many LLM calls.
	if err := s.m.pg.SetAgentTriggerBehavior(db.FindingVerificationAgentKey, "parallel", "none", 5); err != nil {
		log.Printf("[verifier] failed to set trigger run policy: %v", err)
	}
	if _, err := s.m.pg.CreateTrigger(&db.AgentTrigger{
		AgentKey:       db.FindingVerificationAgentKey,
		Enabled:        true,
		OnFinding:      true,
		FindingMessage: verifierFindingMessage,
	}); err != nil {
		log.Printf("[verifier] failed to create trigger: %v", err)
	}
	log.Printf("[verifier] seeded the 'vulnerability verifier' agent + finding trigger")
	return nil
}

func (s *Server) finishVerification(id int64, status, reason string) {
	if err := s.m.pg.FinishFindingVerification(id, status, reason); err != nil {
		// Surface failure to the conversation runner rather than inventing a result.
		log.Printf("[verification %d] finish: %v", id, err)
		return
	}
	v, err := s.m.pg.GetFindingVerification(id)
	if err != nil || v == nil {
		return
	}
	if v.Verdict == db.VerifierVerdictVerified {
		s.maybeRetriggerReporterForFinding(v.FindingID)
	}
}

// reporterReverifyMessage is the re-trigger prompt for the reporter after a
// finding passed verification (B7). It names both ids the way the
// creation-time trigger does, so the reporter run needs no other context.
func reporterReverifyMessage(f *db.DBFinding) string {
	nodeID := int64(0)
	if f.NodeID != nil {
		nodeID = *f.NodeID
	}
	return fmt.Sprintf("Finding #%d (finding node id %d) has passed verification (status=%s, verification_status=%s). Write its detailed report now: "+
		"read the current evidence list and its version with get_finding_traffic(finding_id=%d) first (an empty list is normal — write the report as usual); "+
		"finally call update_finding_report(finding_id=%d, report, evidence_version=the version actually read) to save; "+
		"evidence_version must be passed, or the report will be permanently marked as needing an update. Do not mix up the two kinds of id.",
		f.ID, nodeID, f.Status, f.VerificationStatus, f.ID, nodeID)
}

// maybeRetriggerReporterForFinding starts one reporter run for a finding that
// just passed verification and still has no report (B7). It is a no-op for
// findings that already have a report, or are not verified yet — so a
// first-run reporter that hit the report gate (B6) is retried exactly once
// per verification, and never loops: after the re-triggered run writes the
// report, the report != "" guard stops further re-triggers.
func (s *Server) maybeRetriggerReporterForFinding(findingID int64) {
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil {
		log.Printf("[verifier] reporter re-trigger: load finding %d: %v", findingID, err)
		return
	}
	if f == nil {
		return
	}
	if f.Report != "" {
		return // already reported; a re-write is the operator's call, not ours
	}
	if f.Status != db.FindingConfirmed && f.VerificationStatus != db.VerificationVerified {
		return
	}
	var taskID int64
	var desc, goal string
	if f.TaskID != nil {
		taskID = *f.TaskID
		if t, err := s.m.pg.GetTask(taskID); err == nil && t != nil {
			desc, goal = t.Description, t.Goal
		}
	}
	log.Printf("[verifier] finding %d verified without a report; re-triggering reporter", findingID)
	s.StartTriggeredRun("reporter", fmt.Sprintf("Verification passed · finding #%d", findingID), reporterReverifyMessage(f), taskID, true, desc, goal)
}

// verificationSweepInterval is how often the scheduler looks for findings the
// on-finding trigger missed (B2 compensation): a trigger fires once per
// finding at creation, so a verifier run that never started (server restart,
// trigger seeded late, run interrupted before its first tool call) would
// otherwise leave the finding pending+unverified forever. Fresh findings
// younger than this interval belong to the on-finding trigger, not the sweep.
const verificationSweepInterval = 10 * time.Minute

// sweepPendingVerifications creates one verification session per pending
// finding that has no verification record yet and is older than the sweep
// interval. Failures only log: the sweep is best-effort compensation, and the
// next tick retries.
func (s *Server) sweepPendingVerifications() {
	pg := s.m.pg
	if pg == nil {
		return
	}
	a, err := pg.GetAgentByKey(db.FindingVerificationAgentKey)
	if err != nil || a == nil || !a.Enabled {
		return // verifier not seeded/enabled; nothing to sweep into
	}
	for _, key := range []string{"get_finding_verification_context", "record_finding_verification"} {
		t, err := pg.GetTool(key)
		if err != nil || t == nil || !t.Enabled || !slices.Contains(t.Agents, a.Key) {
			log.Printf("[verifier] sweep skipped: tool %s is not enabled and bound to the verifier", key)
			return
		}
	}
	if s.resolveChatAgent(&db.Conversation{AgentKey: a.Key}) == nil {
		return
	}
	if s.ctx.Err() != nil {
		return
	}
	findings, err := pg.ListPendingUnverifiedFindings(context.Background(), verificationSweepInterval, 20)
	if err != nil {
		log.Printf("[verifier] sweep list: %v", err)
		return
	}
	for _, f := range findings {
		v, conv, created, err := pg.CreateFindingVerification(context.Background(), f.ID, "auto: verification sweep")
		if err != nil {
			log.Printf("[verifier] sweep create for finding %d: %v", f.ID, err)
			continue
		}
		if !created {
			continue
		}
		busyKey := s.convBusyKey(conv.ID)
		s.chatMu.Lock()
		s.chatBusy[busyKey] = true
		s.chatMu.Unlock()
		s.runConversation(conv, v.InitialMessage(), busyKey)
	}
}
