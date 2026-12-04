package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

// Finding-case (attack chain) HTTP handlers (P1 B4). Cases live inside one
// task and are never visible from another task: every handler loads the case
// and compares its task id with the path task id, answering 404 on mismatch
// so a cross-task probe is indistinguishable from a missing case.
//
// Member mutations are optimistic-locked: the caller passes the version it
// read, and a stale version fails with 409 carrying the current version.
// The chain gate (only confirmed/verified findings) is enforced in the db
// layer at add time and again at report render time.

func findingCaseTaskID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	taskID := int64(atoiDefault(r.PathValue("id"), 0))
	if taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return 0, false
	}
	return taskID, true
}

func (s *Server) findingCaseTaskOr404(w http.ResponseWriter, taskID int64) bool {
	task, err := s.m.pg.GetTask(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return false
	}
	if task == nil {
		writeErr(w, 404, "task not found")
		return false
	}
	return true
}

func (s *Server) loadFindingCaseForTask(w http.ResponseWriter, taskID, caseID int64) (*db.FindingCase, bool) {
	if caseID <= 0 {
		writeErr(w, 400, "bad case id")
		return nil, false
	}
	c, err := s.m.pg.GetFindingCase(caseID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return nil, false
	}
	if c == nil || c.TaskID != taskID {
		writeErr(w, 404, "finding case not found")
		return nil, false
	}
	return c, true
}

func decodeFindingCaseBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "Request body too large")
		} else {
			writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		}
		return false
	}
	return true
}

// writeFindingCaseErr maps db-layer chain errors onto HTTP statuses.
func writeFindingCaseErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrFindingCaseVersionConflict):
		writeErr(w, 409, err.Error())
	case errors.Is(err, db.ErrFindingNotChainEligible):
		writeErr(w, 422, err.Error())
	case errors.Is(err, db.ErrFindingCaseCrossTask),
		errors.Is(err, db.ErrFindingCasePositionTaken),
		errors.Is(err, db.ErrFindingCaseDuplicateMember):
		writeErr(w, 409, err.Error())
	case errors.Is(err, db.ErrFindingCaseMemberNotFound):
		writeErr(w, 404, err.Error())
	default:
		writeErr(w, 500, err.Error())
	}
}

// listFindingCases serves a task's chain containers, oldest first.
func (s *Server) listFindingCases(w http.ResponseWriter, r *http.Request) {
	taskID, ok := findingCaseTaskID(w, r)
	if !ok {
		return
	}
	if !s.findingCaseTaskOr404(w, taskID) {
		return
	}
	cases, err := s.m.pg.ListFindingCases(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": cases, "total": len(cases)})
}

// createFindingCase creates an empty chain container in a task.
func (s *Server) createFindingCase(w http.ResponseWriter, r *http.Request) {
	taskID, ok := findingCaseTaskID(w, r)
	if !ok {
		return
	}
	if !s.findingCaseTaskOr404(w, taskID) {
		return
	}
	var req struct {
		Title       string `json:"title"`
		Description string `json:"description"`
	}
	if !decodeFindingCaseBody(w, r, &req) {
		return
	}
	c, err := s.m.pg.CreateFindingCase(taskID, req.Title, req.Description)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, c)
}

// getFindingCase serves one case with its ordered chain and finding rows.
func (s *Server) getFindingCase(w http.ResponseWriter, r *http.Request) {
	taskID, ok := findingCaseTaskID(w, r)
	if !ok {
		return
	}
	caseID := int64(atoiDefault(r.PathValue("caseId"), 0))
	if _, ok := s.loadFindingCaseForTask(w, taskID, caseID); !ok {
		return
	}
	chain, err := s.m.pg.GetFindingCaseWithFindings(caseID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if chain == nil {
		writeErr(w, 404, "finding case not found")
		return
	}
	writeJSON(w, 200, chain)
}

// updateFindingCase rewrites a case's title/description under the optimistic
// lock (expected_version required).
func (s *Server) updateFindingCase(w http.ResponseWriter, r *http.Request) {
	taskID, ok := findingCaseTaskID(w, r)
	if !ok {
		return
	}
	caseID := int64(atoiDefault(r.PathValue("caseId"), 0))
	current, ok := s.loadFindingCaseForTask(w, taskID, caseID)
	if !ok {
		return
	}
	var req struct {
		Title           *string `json:"title"`
		Description     *string `json:"description"`
		ExpectedVersion int64   `json:"expected_version"`
	}
	if !decodeFindingCaseBody(w, r, &req) {
		return
	}
	title := current.Title
	if req.Title != nil {
		title = *req.Title
	}
	description := current.Description
	if req.Description != nil {
		description = *req.Description
	}
	updated, err := s.m.pg.UpdateFindingCase(r.Context(), caseID, title, description, req.ExpectedVersion)
	if err != nil {
		writeFindingCaseErr(w, err)
		return
	}
	writeJSON(w, 200, updated)
}

// deleteFindingCase deletes a case and its members; findings stay.
func (s *Server) deleteFindingCase(w http.ResponseWriter, r *http.Request) {
	taskID, ok := findingCaseTaskID(w, r)
	if !ok {
		return
	}
	caseID := int64(atoiDefault(r.PathValue("caseId"), 0))
	if _, ok := s.loadFindingCaseForTask(w, taskID, caseID); !ok {
		return
	}
	deleted, err := s.m.pg.DeleteFindingCase(caseID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !deleted {
		writeErr(w, 404, "finding case not found")
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true})
}

// addFindingCaseMember appends a finding to a chain. position <= 0 (or
// omitted) appends after the last step; expected_version is required.
func (s *Server) addFindingCaseMember(w http.ResponseWriter, r *http.Request) {
	taskID, ok := findingCaseTaskID(w, r)
	if !ok {
		return
	}
	caseID := int64(atoiDefault(r.PathValue("caseId"), 0))
	if _, ok := s.loadFindingCaseForTask(w, taskID, caseID); !ok {
		return
	}
	var req struct {
		FindingID       int64  `json:"finding_id"`
		Position        int    `json:"position"`
		LinkNote        string `json:"link_note"`
		ExpectedVersion int64  `json:"expected_version"`
	}
	if !decodeFindingCaseBody(w, r, &req) {
		return
	}
	if req.FindingID <= 0 {
		writeErr(w, 400, "finding_id is required")
		return
	}
	m, version, err := s.m.pg.AddFindingCaseMember(r.Context(), caseID, req.FindingID, req.Position, req.LinkNote, req.ExpectedVersion)
	if err != nil {
		writeFindingCaseErr(w, err)
		return
	}
	writeJSON(w, 201, map[string]any{"member": m, "version": version})
}

// updateFindingCaseMember rewrites a step's link_note and/or moves it to a
// new position. Both edits share one expected_version; when both are given
// the note is written first and the move uses the bumped version.
func (s *Server) updateFindingCaseMember(w http.ResponseWriter, r *http.Request) {
	taskID, ok := findingCaseTaskID(w, r)
	if !ok {
		return
	}
	caseID := int64(atoiDefault(r.PathValue("caseId"), 0))
	if _, ok := s.loadFindingCaseForTask(w, taskID, caseID); !ok {
		return
	}
	findingID := int64(atoiDefault(r.PathValue("findingId"), 0))
	if findingID <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var req struct {
		LinkNote        *string `json:"link_note"`
		Position        *int    `json:"position"`
		ExpectedVersion int64   `json:"expected_version"`
	}
	if !decodeFindingCaseBody(w, r, &req) {
		return
	}
	if req.LinkNote == nil && req.Position == nil {
		writeErr(w, 400, "link_note or position is required")
		return
	}
	ctx := r.Context()
	version := req.ExpectedVersion
	if req.LinkNote != nil {
		v, err := s.m.pg.UpdateFindingCaseMemberLinkNote(ctx, caseID, findingID, *req.LinkNote, version)
		if err != nil {
			writeFindingCaseErr(w, err)
			return
		}
		version = v
	}
	if req.Position != nil {
		v, err := s.m.pg.MoveFindingCaseMember(ctx, caseID, findingID, *req.Position, version)
		if err != nil {
			writeFindingCaseErr(w, err)
			return
		}
		version = v
	}
	writeJSON(w, 200, map[string]any{"version": version})
}

// removeFindingCaseMember drops one step; expected_version comes from the
// query string because DELETE carries no body.
func (s *Server) removeFindingCaseMember(w http.ResponseWriter, r *http.Request) {
	taskID, ok := findingCaseTaskID(w, r)
	if !ok {
		return
	}
	caseID := int64(atoiDefault(r.PathValue("caseId"), 0))
	if _, ok := s.loadFindingCaseForTask(w, taskID, caseID); !ok {
		return
	}
	findingID := int64(atoiDefault(r.PathValue("findingId"), 0))
	if findingID <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	version, err := s.m.pg.RemoveFindingCaseMember(r.Context(), caseID, findingID,
		int64(atoiDefault(r.URL.Query().Get("expected_version"), 0)))
	if err != nil {
		writeFindingCaseErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"version": version})
}

// listFindingCaseSuggestions serves read-only chain candidates for a task
// (P1 B4 follow-up 1): findings that already share a real link — the same
// producing intent, a shared asset, or both — ordered best-first with the
// reason attached. Suggestions never create a case; the operator builds
// the chain by hand from the candidate.
func (s *Server) listFindingCaseSuggestions(w http.ResponseWriter, r *http.Request) {
	taskID, ok := findingCaseTaskID(w, r)
	if !ok {
		return
	}
	if !s.findingCaseTaskOr404(w, taskID) {
		return
	}
	sugs, err := s.m.pg.SuggestFindingChains(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": sugs, "total": len(sugs)})
}

// findingChainsForExport builds the report chains intersecting the exported
// finding set (B9): cases from ListFindingCasesForFindings, restricted to
// the exported findings, in position order. Nil when there is nothing to
// present (or the lookup fails — the export must never fail because of a
// chain lookup). Shared by the md-single and md-zip export paths.
func (s *Server) findingChainsForExport(fs []*db.DBFinding) []report.FindingChain {
	ids := make([]int64, 0, len(fs))
	byID := make(map[int64]*db.DBFinding, len(fs))
	for _, f := range fs {
		ids = append(ids, f.ID)
		byID[f.ID] = f
	}
	cases, err := s.m.pg.ListFindingCasesForFindings(ids)
	if err != nil || len(cases) == 0 {
		return nil
	}
	chains := make([]report.FindingChain, 0, len(cases))
	for _, c := range cases {
		ch := report.FindingChain{CaseID: c.ID, Title: c.Title, Description: c.Description}
		for _, m := range c.Members {
			f := byID[m.FindingID]
			if f == nil {
				continue
			}
			ch.Steps = append(ch.Steps, report.ChainStep{Position: m.Position, LinkNote: m.LinkNote, Finding: f})
		}
		chains = append(chains, ch)
	}
	return chains
}

// findingsMarkdownWithChains renders the md-single export with attack
// chains first (B9): chains intersecting the exported finding set are
// presented ordered, the rest fall through to the severity list. On any
// lookup failure it falls back to the plain rendering — the export must
// never fail because of a chain lookup.
func (s *Server) findingsMarkdownWithChains(fs []*db.DBFinding, now time.Time) string {
	if chains := s.findingChainsForExport(fs); len(chains) > 0 {
		return report.FindingsMarkdownWithChains(fs, chains, now)
	}
	return report.FindingsMarkdown(fs, now)
}
