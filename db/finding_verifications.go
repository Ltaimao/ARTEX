package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// FindingVerificationAgentKey is the agent key of the first-verification agent
// (P1 B1). It is deliberately distinct from the retester: the verifier decides
// whether a newly registered finding is real at all, the retester re-checks a
// finding after a fix.
const FindingVerificationAgentKey = "verifier"

// Verifier verdicts (P1 B1). These are NOT the retest verdicts
// (reproduced / fixed / inconclusive) and NOT the five verification_status
// values (verified / unverified / blocked / not_assessed / false_positive):
//   - verified:       this run observed the original vulnerability's key behavior.
//   - not_reproduced: the trigger conditions were confirmed present and do not
//                     reproduce the claimed behavior.
//   - inconclusive:   neither evidence bar was met; what blocked the check is
//                     recorded instead of a verdict on the finding.
// FinishFindingVerification maps a completed verdict onto findings.status
// (pending-only) and findings.verification_status; see there.
const (
	VerifierVerdictVerified      = "verified"
	VerifierVerdictNotReproduced = "not_reproduced"
	VerifierVerdictInconclusive  = "inconclusive"
)

var ErrVerificationNotRunning = errors.New("this verification has ended or has not started; please start a new verification from the finding details")

// FindingVerification is an immutable historical check once its conversation
// turn ends. Snapshot is only loaded for the agent, never sent with the
// history list.
type FindingVerification struct {
	ID             int64           `json:"id"`
	FindingID      int64           `json:"finding_id"`
	ConversationID *int64          `json:"conversation_id"`
	Status         string          `json:"status"`
	Verdict        string          `json:"verdict"`
	Notes          string          `json:"notes"`
	Snapshot       json.RawMessage `json:"snapshot,omitempty"`
	Summary        string          `json:"summary"`
	Evidence       string          `json:"evidence"`
	Error          string          `json:"error"`
	CreatedAt      time.Time       `json:"created_at"`
	StartedAt      *time.Time      `json:"started_at"`
	FinishedAt     *time.Time      `json:"finished_at"`
}

const verificationCols = `id, finding_id, conversation_id, status, verdict, notes, summary, evidence, error, created_at, started_at, finished_at`

func scanVerification(row interface{ Scan(...any) error }) (*FindingVerification, error) {
	v := &FindingVerification{}
	err := row.Scan(&v.ID, &v.FindingID, &v.ConversationID, &v.Status, &v.Verdict, &v.Notes,
		&v.Summary, &v.Evidence, &v.Error, &v.CreatedAt, &v.StartedAt, &v.FinishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return v, err
}

// verificationSnapshotTx reads the finding, its assets and its task
// constraints for the verifier's snapshot, locking the finding row so two
// concurrent verification starts serialize. Same shape as the retest snapshot
// in CreateFindingRetest; kept separate so either can evolve alone.
func verificationSnapshotTx(ctx context.Context, tx *sql.Tx, findingID int64) (title string, snapshot []byte, err error) {
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), 'Uncategorized'),
	jsonb_build_object('finding', to_jsonb(f),
	 'assets', COALESCE((SELECT jsonb_agg(to_jsonb(a)) FROM assets a WHERE f.asset_ids @> to_jsonb(ARRAY[a.id])), '[]'::jsonb),
	 'constraints', COALESCE((SELECT jsonb_agg(to_jsonb(c)) FROM task_constraints c JOIN tasks t ON t.exploration_id=c.exploration_id WHERE t.id=f.task_id), '[]'::jsonb))
	FROM findings f WHERE f.id=$1 FOR UPDATE OF f`, findingID).Scan(&title, &snapshot)
	return title, snapshot, err
}

// CreateFindingVerification atomically snapshots the source, creates its
// conversation and persists the first message. A finding row lock deduplicates
// simultaneous starts across clients; an existing active verification is
// returned without dispatching. Mirrors CreateFindingRetest; used by the
// compensation sweep and any future manual start (trigger-started runs bind to
// their existing conversation via BeginFindingVerification instead).
func (d *DB) CreateFindingVerification(ctx context.Context, findingID int64, notes string) (*FindingVerification, *Conversation, bool, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, false, err
	}
	defer tx.Rollback()
	title, snapshot, err := verificationSnapshotTx(ctx, tx, findingID)
	if err != nil {
		return nil, nil, false, err
	}
	v, err := scanVerification(tx.QueryRowContext(ctx, `SELECT `+verificationCols+` FROM finding_verifications WHERE finding_id=$1 AND status IN ('pending','running')`, findingID))
	if err != nil {
		return nil, nil, false, err
	}
	if v != nil {
		return v, nil, false, nil
	}
	// Keep the title within the same limit as ordinary conversations.
	if runes := []rune(title); len(runes) > 100 {
		title = string(runes[:100])
	}
	// The verification conversation takes the target-gate opt-in of the finding's task.
	// Pins are never copied: a pin belongs to the scope it was approved in.
	c, err := scanConv(tx.QueryRowContext(ctx, `INSERT INTO conversations(agent_key,title,target_gate) VALUES ($1,$2,
	COALESCE((SELECT t.target_gate FROM findings f JOIN tasks t ON t.id=f.task_id WHERE f.id=$3), false)) RETURNING `+convCols,
		FindingVerificationAgentKey, fmt.Sprintf("Verification #%d · %s", findingID, title), findingID))
	if err != nil {
		return nil, nil, false, err
	}
	v, err = scanVerification(tx.QueryRowContext(ctx, `INSERT INTO finding_verifications(finding_id,conversation_id,notes,snapshot) VALUES ($1,$2,$3,$4) RETURNING `+verificationCols,
		findingID, c.ID, strings.TrimSpace(notes), snapshot))
	if err != nil {
		return nil, nil, false, err
	}
	msg := v.InitialMessage()
	_, err = tx.ExecContext(ctx, `INSERT INTO conversation_activities(conversation_id,worker,kind,summary,detail) VALUES ($1,$2,'user',$3,$4)`,
		c.ID, FindingVerificationAgentKey, fmt.Sprintf("Please verify vulnerability #%d", findingID), msg)
	if err != nil {
		return nil, nil, false, err
	}
	if err = tx.Commit(); err != nil {
		return nil, nil, false, err
	}
	return v, &c, true, nil
}

// BeginFindingVerification binds a verification session to an already-running
// conversation (on-finding trigger runs): the conversation exists, so unlike
// CreateFindingVerification no conversation is created here. The row starts
// 'running' — the caller is executing right now — so the conclusion tool can
// record into it immediately. An active verification for the same finding in
// another conversation is refused; a completed one does not block a re-run.
// Calling it twice from the same conversation returns the same row.
func (d *DB) BeginFindingVerification(ctx context.Context, findingID, conversationID int64, notes string) (*FindingVerification, bool, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()
	_, snapshot, err := verificationSnapshotTx(ctx, tx, findingID)
	if err != nil {
		return nil, false, err
	}
	v, err := scanVerification(tx.QueryRowContext(ctx, `SELECT `+verificationCols+` FROM finding_verifications WHERE finding_id=$1 AND status IN ('pending','running')`, findingID))
	if err != nil {
		return nil, false, err
	}
	if v != nil {
		if v.ConversationID != nil && *v.ConversationID == conversationID {
			return v, false, nil
		}
		return nil, false, errors.New("another verification is already running for this finding")
	}
	v, err = scanVerification(tx.QueryRowContext(ctx, `SELECT `+verificationCols+` FROM finding_verifications WHERE conversation_id=$1`, conversationID))
	if err != nil {
		return nil, false, err
	}
	if v != nil {
		if v.FindingID != findingID {
			return nil, false, fmt.Errorf("this conversation already verifies finding #%d, not #%d", v.FindingID, findingID)
		}
		return v, false, nil
	}
	// The snapshot was read (and the finding row locked) above; the insert
	// reuses those bytes so the row carries the same snapshot
	// CreateFindingVerification stores.
	v, err = scanVerification(tx.QueryRowContext(ctx, `INSERT INTO finding_verifications(finding_id,conversation_id,status,notes,snapshot,started_at) VALUES ($1,$2,'running',$3,$4,now()) RETURNING `+verificationCols,
		findingID, conversationID, strings.TrimSpace(notes), snapshot))
	if err != nil {
		return nil, false, err
	}
	if err = tx.Commit(); err != nil {
		return nil, false, err
	}
	return v, true, nil
}

func (v *FindingVerification) InitialMessage() string {
	msg := fmt.Sprintf("Please verify vulnerability #%d. First call get_finding_verification_context to read the original evidence and constraints associated with this conversation, then perform a minimal targeted verification, and finally call record_finding_verification to save the conclusion.", v.FindingID)
	if v.Notes != "" {
		msg += "\n\nAdditional notes for this verification:\n" + v.Notes
	}
	return msg
}

func (d *DB) GetFindingVerification(id int64) (*FindingVerification, error) {
	return scanVerification(d.QueryRow(`SELECT `+verificationCols+` FROM finding_verifications WHERE id=$1`, id))
}

func (d *DB) ListFindingVerifications(findingID int64) ([]*FindingVerification, error) {
	rows, err := d.Query(`SELECT `+verificationCols+` FROM finding_verifications WHERE finding_id=$1 ORDER BY id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FindingVerification{}
	for rows.Next() {
		v, err := scanVerification(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (d *DB) FindingVerificationForConversation(ctx context.Context, conversationID int64) (*FindingVerification, error) {
	v, err := scanVerification(d.QueryRowContext(ctx, `SELECT `+verificationCols+` FROM finding_verifications WHERE conversation_id=$1`, conversationID))
	if err != nil || v == nil {
		return v, err
	}
	err = d.QueryRowContext(ctx, `SELECT snapshot FROM finding_verifications WHERE id=$1`, v.ID).Scan(&v.Snapshot)
	return v, err
}

// FailPendingVerificationForConversation seals a conversation's unfinished
// verification when the runner could not even load it — the verification ID is
// unknown on that path, so the conversation ID is the only handle. Without it
// a transient read error leaves the row 'pending' forever: every later
// verification launch is deduped against a run that is not happening, with
// only a process restart (RecoverFindingVerifications) able to clear it.
func (d *DB) FailPendingVerificationForConversation(conversationID int64, reason string) error {
	_, err := d.Exec(`UPDATE finding_verifications SET status='failed', error=$2, finished_at=now()
		WHERE conversation_id=$1 AND status IN ('pending','running')`, conversationID, reason)
	return err
}

func (d *DB) StartFindingVerification(ctx context.Context, id int64) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE finding_verifications SET status='running', started_at=now() WHERE id=$1 AND status='pending'`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// RecordFindingVerification never accepts a finding ID: ownership comes from
// the runtime conversation. Identical retries are safe; a second verdict is
// refused.
func (d *DB) RecordFindingVerification(ctx context.Context, conversationID int64, verdict, summary, evidence string) error {
	if verdict != VerifierVerdictVerified && verdict != VerifierVerdictNotReproduced && verdict != VerifierVerdictInconclusive {
		return errors.New("verdict must be verified / not_reproduced / inconclusive")
	}
	summary, evidence = strings.TrimSpace(summary), strings.TrimSpace(evidence)
	if summary == "" || evidence == "" {
		return errors.New("summary and evidence must not be empty; when the result cannot be confirmed, describe the actual checks and the blocking reason")
	}
	if len(summary) > 16000 || len(evidence) > 128000 {
		return errors.New("verification conclusion is too long (summary ≤ 16KB, evidence ≤ 128KB)")
	}
	res, err := d.ExecContext(ctx, `UPDATE finding_verifications SET verdict=$2,summary=$3,evidence=$4
	WHERE conversation_id=$1 AND status='running' AND (verdict='' OR (verdict=$2 AND summary=$3 AND evidence=$4))`, conversationID, verdict, summary, evidence)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrVerificationNotRunning
	}
	return nil
}

// FinishFindingVerification seals the result and applies the verdict.
// Cancellation/failure takes precedence over a staged verdict so an
// interrupted check cannot appear to have verified anything.
//
// Verdict mapping (only on completed; status moves only from pending while
// the machine verification state is still undecided — never overwriting a
// human disposition that already moved on, and never flipping status against
// a decided machine state):
//   - verified:       machine state → verified (only from unverified /
//                     not_assessed / blocked); pending findings → confirmed.
//   - not_reproduced: machine state → false_positive (same guard); pending
//                     findings → false_positive (enters the false-positive
//                     library B3 reads).
//   - inconclusive:   nothing is downgraded; the note is recorded only while
//                     the machine state is still undecided, so an earlier
//                     verified/false_positive is never overwritten by a later
//                     inconclusive run.
// A replay must not overwrite a later manual triage decision: sealing an
// already-terminal row is a no-op.
func (d *DB) FinishFindingVerification(id int64, status, reason string) error {
	if status != "completed" && status != "failed" && status != "stopped" {
		return errors.New("invalid terminal verification status")
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Lock the finding before the verification, matching creation and cascading deletion.
	var findingID int64
	err = tx.QueryRow(`SELECT f.id FROM findings f WHERE f.id=(SELECT finding_id FROM finding_verifications WHERE id=$1) FOR UPDATE OF f`, id).Scan(&findingID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // Finding/verification already deleted.
	}
	if err != nil {
		return err
	}
	var finalStatus, verdict, summary string
	err = tx.QueryRow(`UPDATE finding_verifications SET
	status=CASE WHEN $2='completed' AND verdict='' THEN 'failed' ELSE $2 END,
	error=CASE WHEN $2='completed' AND verdict='' THEN 'Agent did not save the verification conclusion; please review the conversation and verify again' ELSE $3 END,
	finished_at=now() WHERE id=$1 AND status IN ('pending','running') RETURNING status,verdict,summary`, id, status, reason).Scan(&finalStatus, &verdict, &summary)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // A replay must not overwrite a later manual triage decision.
	}
	if err != nil {
		return err
	}
	if finalStatus == "completed" {
		var curStatus, curVerification string
		if err := tx.QueryRow(`SELECT COALESCE(status,'pending'), COALESCE(verification_status,'unverified') FROM findings WHERE id=$1`, findingID).Scan(&curStatus, &curVerification); err != nil {
			return err
		}
		// The machine verification state is the arbiter of "undecided". Once
		// it has a decision (verified or false_positive), a later verifier
		// run only records history — it must not flip the finding's status
		// the other way, or status and verification_status would contradict
		// each other (e.g. false_positive + verified).
		undecided := curVerification == "unverified" || curVerification == "not_assessed" || curVerification == "blocked"
		note := fmt.Sprintf("verification #%d: %s — %s", id, verdict, truncateRunes(summary, retestNoteSummaryRunes))
		switch verdict {
		case VerifierVerdictVerified:
			if _, err := tx.Exec(`UPDATE findings SET verification_status='verified', verification_note=$2
				WHERE id=$1 AND verification_status IN ('unverified','not_assessed','blocked')`, findingID, note); err != nil {
				return err
			}
			if curStatus == FindingPending && undecided {
				// Go through the notifying version, sharing the same semantics as a
				// manual status change on the details page.
				if _, _, _, _, err := SetFindingStatusTx(context.Background(), tx, findingID, FindingConfirmed); err != nil {
					return err
				}
			}
		case VerifierVerdictNotReproduced:
			if _, err := tx.Exec(`UPDATE findings SET verification_status='false_positive', verification_note=$2
				WHERE id=$1 AND verification_status IN ('unverified','not_assessed','blocked')`, findingID, note); err != nil {
				return err
			}
			if curStatus == FindingPending && undecided {
				if _, _, _, _, err := SetFindingStatusTx(context.Background(), tx, findingID, FindingFalsePositive); err != nil {
					return err
				}
			}
		case VerifierVerdictInconclusive:
			if _, err := tx.Exec(`UPDATE findings SET verification_note=$2
				WHERE id=$1 AND verification_status IN ('unverified','not_assessed','blocked')`, findingID, note); err != nil {
				return err
			}
		}
		if err := syncLessonsForFindingTx(context.Background(), tx, findingID); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}

func (d *DB) RecoverFindingVerifications() error {
	_, err := d.Exec(`UPDATE finding_verifications SET status='stopped', error='Server restarted; the verification was interrupted, please start it again', finished_at=now() WHERE status IN ('pending','running')`)
	return err
}

// ListPendingUnverifiedFindings returns pending findings that have no
// verification record at all and were created before now-olderThan, oldest
// first (B2 compensation sweep). Findings with any verification row —
// completed, failed or still running — are never re-swept: a failed run stays
// visible in the UI for a manual re-verify instead of being silently retried.
func (d *DB) ListPendingUnverifiedFindings(ctx context.Context, olderThan time.Duration, limit int) ([]*DBFinding, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := d.QueryContext(ctx, `SELECT f.id, f.task_id, f.node_id, f.vulnclass, COALESCE(f.name,''), f.severity, COALESCE(f.status,'pending'), f.asset_ids, f.created_at
		FROM findings f
		WHERE COALESCE(f.status,'pending')='pending'
		  AND f.created_at < now() - make_interval(secs => $1)
		  AND NOT EXISTS (SELECT 1 FROM finding_verifications v WHERE v.finding_id=f.id)
		ORDER BY f.created_at ASC, f.id ASC
		LIMIT $2`, int64(olderThan/time.Second), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*DBFinding{}
	for rows.Next() {
		f := &DBFinding{}
		var aidsJSON string
		var taskID, nodeID sql.NullInt64
		if err := rows.Scan(&f.ID, &taskID, &nodeID, &f.VulnClass, &f.Name, &f.Severity, &f.Status, &aidsJSON, &f.CreatedAt); err != nil {
			return nil, err
		}
		if taskID.Valid {
			f.TaskID = &taskID.Int64
		}
		if nodeID.Valid {
			f.NodeID = &nodeID.Int64
		}
		_ = json.Unmarshal([]byte(aidsJSON), &f.AssetIDs)
		out = append(out, f)
	}
	return out, rows.Err()
}
