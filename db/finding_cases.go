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

// Attack chains (P1 B4): a finding_case is the container for one chain inside
// one task, and finding_case_members is the ordered chain itself (position +
// link_note per step). The chain only ever holds findings that passed
// verification — see ChainEligibleFinding — and the report renderer filters
// again at render time, so a finding flipped to false_positive after being
// chained never appears in a chain presentation.
//
// Concurrency: every member mutation takes the caller's expected version,
// locks the case row, and bumps version on success. A stale expected version
// fails with ErrFindingCaseVersionConflict and writes nothing.
//
// Membership is manual (operator builds the case, adds findings in order,
// writes the link note between steps). No automatic chain is suggested from
// exploration_edges: that graph has no finding->finding edges at all today
// (only intent --yields--> finding), so a suggestion builder would be a
// separate heuristic feature, not a cheap reuse.

var (
	// ErrFindingCaseVersionConflict is returned when a member mutation is
	// attempted with a stale expected version; nothing was written.
	ErrFindingCaseVersionConflict = errors.New("finding case was modified by another writer; reload and retry with the current version")
	// ErrFindingNotChainEligible is returned when a finding that has not
	// passed verification (or was judged a false positive) is added to a
	// chain.
	ErrFindingNotChainEligible = errors.New("finding is not chain-eligible: only confirmed or verified findings can be chained")
	// ErrFindingCaseCrossTask is returned when a finding from another task
	// is added to a case.
	ErrFindingCaseCrossTask = errors.New("finding belongs to a different task than the case")
	// ErrFindingCasePositionTaken is returned when a member is added at a
	// position another step already occupies.
	ErrFindingCasePositionTaken = errors.New("position is already taken in this case")
	// ErrFindingCaseDuplicateMember is returned when a finding already in
	// the case is added again.
	ErrFindingCaseDuplicateMember = errors.New("finding is already in this case")
	// ErrFindingCaseMemberNotFound is returned when a member operation names
	// a finding that is not in the case.
	ErrFindingCaseMemberNotFound = errors.New("finding is not a member of this case")
)

// FindingCase is one attack-chain container inside one task.
type FindingCase struct {
	ID          int64  `json:"id"`
	TaskID      int64  `json:"task_id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	// Version is the optimistic lock, bumped by every member mutation.
	Version   int64     `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// FindingCaseMember is one ordered step of a chain: the finding plus the
// note explaining how this step leads to the next.
type FindingCaseMember struct {
	ID        int64      `json:"id"`
	CaseID    int64      `json:"case_id"`
	FindingID int64      `json:"finding_id"`
	Position  int        `json:"position"`
	LinkNote  string     `json:"link_note"`
	CreatedAt time.Time  `json:"created_at"`
	Finding   *DBFinding `json:"finding,omitempty"`
}

// FindingCaseWithMembers is a case with its chain, ordered by position.
type FindingCaseWithMembers struct {
	FindingCase
	Members []*FindingCaseMember `json:"members"`
}

const findingCaseCols = `id, task_id, title, description, version, created_at, updated_at`

func scanFindingCase(row interface{ Scan(...any) error }) (*FindingCase, error) {
	c := &FindingCase{}
	err := row.Scan(&c.ID, &c.TaskID, &c.Title, &c.Description, &c.Version, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return c, err
}

// ChainEligibleFinding reports whether a finding may be chained. The rule
// mirrors the B6 report gate (status==confirmed ||
// verification_status==verified) with one addition: a finding judged a false
// positive is never eligible even if its status field was left at something
// else by a manual edit.
func ChainEligibleFinding(f *DBFinding) bool {
	if f == nil {
		return false
	}
	if f.Status == FindingFalsePositive || f.VerificationStatus == VerificationFalsePositive {
		return false
	}
	return f.Status == FindingConfirmed || f.VerificationStatus == VerificationVerified
}

// CreateFindingCase creates an empty chain container in a task. The task
// must exist (deleted tasks are rejected, matching GetTask).
func (d *DB) CreateFindingCase(taskID int64, title, description string) (*FindingCase, error) {
	title = strings.TrimSpace(title)
	if taskID <= 0 {
		return nil, errors.New("task_id is required")
	}
	if title == "" {
		return nil, errors.New("title is required")
	}
	if len([]rune(title)) > 200 {
		return nil, errors.New("title must be at most 200 characters")
	}
	if len([]rune(description)) > 4000 {
		return nil, errors.New("description must be at most 4000 characters")
	}
	task, err := d.GetTask(taskID)
	if err != nil {
		return nil, err
	}
	if task == nil {
		return nil, fmt.Errorf("task %d not found", taskID)
	}
	return scanFindingCase(d.QueryRow(
		`INSERT INTO finding_cases(task_id, title, description) VALUES ($1,$2,$3) RETURNING `+findingCaseCols,
		taskID, title, strings.TrimSpace(description)))
}

// GetFindingCase returns a case by id, or nil when there is none.
func (d *DB) GetFindingCase(id int64) (*FindingCase, error) {
	return scanFindingCase(d.QueryRow(`SELECT `+findingCaseCols+` FROM finding_cases WHERE id=$1`, id))
}

// ListFindingCases returns a task's cases, oldest first. The caller must
// pass a real task id: there is no cross-task list, so a case can never leak
// into another task's view.
func (d *DB) ListFindingCases(taskID int64) ([]*FindingCase, error) {
	if taskID <= 0 {
		return nil, errors.New("task_id is required")
	}
	rows, err := d.Query(`SELECT `+findingCaseCols+` FROM finding_cases WHERE task_id=$1 ORDER BY id ASC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FindingCase{}
	for rows.Next() {
		c, err := scanFindingCase(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetFindingCaseWithFindings returns a case with its chain ordered by
// position, each member carrying its finding row. Members whose finding was
// deleted are gone already (ON DELETE CASCADE); members that no longer pass
// the chain gate are still returned here — the caller (report rendering)
// filters them, so the operator can see and repair the chain instead of
// having steps silently dropped from the stored data.
func (d *DB) GetFindingCaseWithFindings(caseID int64) (*FindingCaseWithMembers, error) {
	c, err := d.GetFindingCase(caseID)
	if err != nil || c == nil {
		return nil, err
	}
	out := &FindingCaseWithMembers{FindingCase: *c, Members: []*FindingCaseMember{}}
	rows, err := d.Query(`SELECT m.id, m.case_id, m.finding_id, m.position, m.link_note, m.created_at,
		`+findingSelectCols+`, COALESCE(f.report, '')
		FROM finding_case_members m
		JOIN findings f ON f.id = m.finding_id
		LEFT JOIN tasks t ON f.task_id = t.id
		WHERE m.case_id=$1 ORDER BY m.position ASC, m.id ASC`, caseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		m := &FindingCaseMember{}
		f := &DBFinding{}
		var aidsJSON string
		if err := rows.Scan(&m.ID, &m.CaseID, &m.FindingID, &m.Position, &m.LinkNote, &m.CreatedAt,
			&f.ID, &f.TaskID, &f.NodeID, &f.VulnClass, &f.Name, &f.Severity,
			&f.Summary, &f.Evidence, &f.Worker, &aidsJSON, &f.Status, &f.ReportState, &f.CreatedAt,
			&f.TaskDescription, &f.EvidenceVersion, &f.ReportEvidenceVersion, &f.PoELevel, &f.VerificationStatus, &f.VerificationNote, &f.Counterevidence, &f.ConfidenceRationale, &f.TrafficCount, &f.Report); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(aidsJSON), &f.AssetIDs)
		m.Finding = f
		out.Members = append(out.Members, m)
	}
	return out, rows.Err()
}

// lockCaseTx locks the case row and returns its task id and version. The
// caller must hold the transaction open; the lock serializes concurrent
// member mutations on the same case.
func lockCaseTx(ctx context.Context, tx *sql.Tx, caseID int64) (taskID, version int64, err error) {
	err = tx.QueryRowContext(ctx, `SELECT task_id, version FROM finding_cases WHERE id=$1 FOR UPDATE`, caseID).Scan(&taskID, &version)
	return taskID, version, err
}

func checkCaseVersion(current, expected int64) error {
	if expected <= 0 {
		return errors.New("expected_version is required")
	}
	if expected != current {
		return fmt.Errorf("%w (current version %d)", ErrFindingCaseVersionConflict, current)
	}
	return nil
}

func bumpCaseVersionTx(ctx context.Context, tx *sql.Tx, caseID, current int64) error {
	res, err := tx.ExecContext(ctx, `UPDATE finding_cases SET version=version+1, updated_at=now() WHERE id=$1 AND version=$2`, caseID, current)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return ErrFindingCaseVersionConflict
	}
	return nil
}

// AddFindingCaseMember appends a finding to a chain at the given position
// (position <= 0 appends after the last step). The finding must belong to
// the case's task and pass the chain gate. The case version is bumped.
func (d *DB) AddFindingCaseMember(ctx context.Context, caseID, findingID int64, position int, linkNote string, expectedVersion int64) (*FindingCaseMember, int64, error) {
	if len([]rune(linkNote)) > 2000 {
		return nil, 0, errors.New("link_note must be at most 2000 characters")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback()
	taskID, version, err := lockCaseTx(ctx, tx, caseID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, fmt.Errorf("finding case %d not found", caseID)
	}
	if err != nil {
		return nil, 0, err
	}
	if err := checkCaseVersion(version, expectedVersion); err != nil {
		return nil, 0, err
	}
	f, err := d.GetFinding(findingID)
	if err != nil {
		return nil, 0, err
	}
	if f == nil {
		return nil, 0, fmt.Errorf("finding %d not found", findingID)
	}
	if f.TaskID == nil || *f.TaskID != taskID {
		return nil, 0, ErrFindingCaseCrossTask
	}
	if !ChainEligibleFinding(f) {
		return nil, 0, fmt.Errorf("%w (finding %d: status=%s, verification_status=%s)", ErrFindingNotChainEligible, findingID, f.Status, f.VerificationStatus)
	}
	if position <= 0 {
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(position),0)+1 FROM finding_case_members WHERE case_id=$1`, caseID).Scan(&position); err != nil {
			return nil, 0, err
		}
	}
	m := &FindingCaseMember{}
	err = tx.QueryRowContext(ctx, `INSERT INTO finding_case_members(case_id, finding_id, position, link_note)
		VALUES ($1,$2,$3,$4) RETURNING id, case_id, finding_id, position, link_note, created_at`,
		caseID, findingID, position, strings.TrimSpace(linkNote)).Scan(&m.ID, &m.CaseID, &m.FindingID, &m.Position, &m.LinkNote, &m.CreatedAt)
	if err != nil {
		if strings.Contains(err.Error(), "finding_case_members_case_id_position_key") {
			return nil, 0, fmt.Errorf("%w: position %d", ErrFindingCasePositionTaken, position)
		}
		if strings.Contains(err.Error(), "finding_case_members_case_id_finding_id_key") {
			return nil, 0, fmt.Errorf("%w: finding %d", ErrFindingCaseDuplicateMember, findingID)
		}
		return nil, 0, err
	}
	m.Finding = f
	if err := bumpCaseVersionTx(ctx, tx, caseID, version); err != nil {
		return nil, 0, err
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, err
	}
	return m, version + 1, nil
}

// UpdateFindingCaseMemberLinkNote rewrites one step's衔接说明. The case
// version is bumped.
func (d *DB) UpdateFindingCaseMemberLinkNote(ctx context.Context, caseID, findingID int64, linkNote string, expectedVersion int64) (int64, error) {
	if len([]rune(linkNote)) > 2000 {
		return 0, errors.New("link_note must be at most 2000 characters")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	_, version, err := lockCaseTx(ctx, tx, caseID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("finding case %d not found", caseID)
	}
	if err != nil {
		return 0, err
	}
	if err := checkCaseVersion(version, expectedVersion); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `UPDATE finding_case_members SET link_note=$3 WHERE case_id=$1 AND finding_id=$2`,
		caseID, findingID, strings.TrimSpace(linkNote))
	if err != nil {
		return 0, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return 0, err
	} else if n == 0 {
		return 0, fmt.Errorf("%w: finding %d", ErrFindingCaseMemberNotFound, findingID)
	}
	if err := bumpCaseVersionTx(ctx, tx, caseID, version); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return version + 1, nil
}

// MoveFindingCaseMember moves one step to a new position, swapping with the
// step that occupies it (if any) so positions stay unique without renumbering
// the whole chain. The case version is bumped.
func (d *DB) MoveFindingCaseMember(ctx context.Context, caseID, findingID int64, newPosition int, expectedVersion int64) (int64, error) {
	if newPosition < 1 {
		return 0, errors.New("position must be at least 1")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	_, version, err := lockCaseTx(ctx, tx, caseID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("finding case %d not found", caseID)
	}
	if err != nil {
		return 0, err
	}
	if err := checkCaseVersion(version, expectedVersion); err != nil {
		return 0, err
	}
	var memberID int64
	var oldPosition int
	err = tx.QueryRowContext(ctx, `SELECT id, position FROM finding_case_members WHERE case_id=$1 AND finding_id=$2`, caseID, findingID).Scan(&memberID, &oldPosition)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("%w: finding %d", ErrFindingCaseMemberNotFound, findingID)
	}
	if err != nil {
		return 0, err
	}
	if oldPosition == newPosition {
		return version, nil
	}
	// Swap via a temporary position above the current maximum, so the unique
	// (case_id, position) constraint never sees a duplicate mid-swap and the
	// position >= 1 check still holds.
	var temp int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(position),0)+1 FROM finding_case_members WHERE case_id=$1`, caseID).Scan(&temp); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE finding_case_members SET position=$3 WHERE case_id=$1 AND finding_id=$2`, caseID, findingID, temp); err != nil {
		return 0, err
	}
	// The occupant of the target position (if any) takes the old position.
	if _, err := tx.ExecContext(ctx, `UPDATE finding_case_members SET position=$3 WHERE case_id=$1 AND position=$2`, caseID, newPosition, oldPosition); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE finding_case_members SET position=$2 WHERE case_id=$1 AND position=$3`, caseID, newPosition, temp); err != nil {
		return 0, err
	}
	if err := bumpCaseVersionTx(ctx, tx, caseID, version); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return version + 1, nil
}

// RemoveFindingCaseMember drops one step from a chain. Positions are not
// renumbered — gaps are fine, rendering sorts by position. The case version
// is bumped.
func (d *DB) RemoveFindingCaseMember(ctx context.Context, caseID, findingID int64, expectedVersion int64) (int64, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	_, version, err := lockCaseTx(ctx, tx, caseID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("finding case %d not found", caseID)
	}
	if err != nil {
		return 0, err
	}
	if err := checkCaseVersion(version, expectedVersion); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM finding_case_members WHERE case_id=$1 AND finding_id=$2`, caseID, findingID)
	if err != nil {
		return 0, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return 0, err
	} else if n == 0 {
		return 0, fmt.Errorf("%w: finding %d", ErrFindingCaseMemberNotFound, findingID)
	}
	if err := bumpCaseVersionTx(ctx, tx, caseID, version); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return version + 1, nil
}

// UpdateFindingCase rewrites a case's title/description under the optimistic
// lock. The version is bumped.
func (d *DB) UpdateFindingCase(ctx context.Context, caseID int64, title, description string, expectedVersion int64) (*FindingCase, error) {
	title = strings.TrimSpace(title)
	if title == "" {
		return nil, errors.New("title is required")
	}
	if len([]rune(title)) > 200 {
		return nil, errors.New("title must be at most 200 characters")
	}
	if len([]rune(description)) > 4000 {
		return nil, errors.New("description must be at most 4000 characters")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	_, version, err := lockCaseTx(ctx, tx, caseID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("finding case %d not found", caseID)
	}
	if err != nil {
		return nil, err
	}
	if err := checkCaseVersion(version, expectedVersion); err != nil {
		return nil, err
	}
	c, err := scanFindingCase(tx.QueryRowContext(ctx, `UPDATE finding_cases SET title=$2, description=$3, updated_at=now() WHERE id=$1 RETURNING `+findingCaseCols,
		caseID, title, strings.TrimSpace(description)))
	if err != nil {
		return nil, err
	}
	if err := bumpCaseVersionTx(ctx, tx, caseID, version); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	c.Version = version + 1
	return c, nil
}

// DeleteFindingCase deletes a case and all its members (members cascade).
func (d *DB) DeleteFindingCase(caseID int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM finding_cases WHERE id=$1`, caseID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ListFindingCasesForFindings returns every case that contains at least one
// of the given findings, with members restricted to those findings (ordered
// by position). This is the export path: the caller hands it the exported
// finding set and gets back exactly the chains that intersect it, so a
// partial export never pulls in findings outside the selection.
func (d *DB) ListFindingCasesForFindings(findingIDs []int64) ([]*FindingCaseWithMembers, error) {
	if len(findingIDs) == 0 {
		return []*FindingCaseWithMembers{}, nil
	}
	placeholders := make([]string, len(findingIDs))
	args := make([]any, 0, len(findingIDs)+1)
	for i, id := range findingIDs {
		placeholders[i] = fmt.Sprintf("$%d", i+1)
		args = append(args, id)
	}
	rows, err := d.Query(`SELECT c.`+strings.ReplaceAll(findingCaseCols, ", ", ", c.")+`,
		m.id, m.case_id, m.finding_id, m.position, m.link_note, m.created_at
		FROM finding_cases c
		JOIN finding_case_members m ON m.case_id = c.id
		WHERE m.finding_id IN (`+strings.Join(placeholders, ",")+`)
		ORDER BY c.id ASC, m.position ASC, m.id ASC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byCase := map[int64]*FindingCaseWithMembers{}
	order := []*FindingCaseWithMembers{}
	for rows.Next() {
		c := &FindingCase{}
		m := &FindingCaseMember{}
		if err := rows.Scan(&c.ID, &c.TaskID, &c.Title, &c.Description, &c.Version, &c.CreatedAt, &c.UpdatedAt,
			&m.ID, &m.CaseID, &m.FindingID, &m.Position, &m.LinkNote, &m.CreatedAt); err != nil {
			return nil, err
		}
		chain, ok := byCase[c.ID]
		if !ok {
			chain = &FindingCaseWithMembers{FindingCase: *c, Members: []*FindingCaseMember{}}
			byCase[c.ID] = chain
			order = append(order, chain)
		}
		chain.Members = append(chain.Members, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return order, nil
}
