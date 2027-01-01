package api

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/abradner/chuvar/backend/internal/store"
)

type stagedDiffView struct {
	ID                    string   `json:"id"`
	Subject               string   `json:"subject"`
	Content               string   `json:"content"`
	ProposedScopes        []string `json:"proposed_scopes"`
	TargetFactID          *string  `json:"target_fact_id,omitempty"`
	Status                string   `json:"status"`
	DedupeVerdict         *string  `json:"dedupe_verdict,omitempty"`
	DedupeCandidateFactID *string  `json:"dedupe_candidate_fact_id,omitempty"`
	CreatedAt             string   `json:"created_at"`
}

func toStagedDiffView(d store.StagedDiff) stagedDiffView {
	v := stagedDiffView{
		ID:                    d.ID,
		Subject:               d.Subject,
		Content:               d.Content,
		ProposedScopes:        d.ProposedScopes,
		TargetFactID:          d.TargetFactID,
		Status:                string(d.Status),
		DedupeCandidateFactID: d.DedupeCandidateFactID,
		CreatedAt:             d.CreatedAt.Format(timeFormat),
	}
	if d.DedupeVerdict != nil {
		s := string(*d.DedupeVerdict)
		v.DedupeVerdict = &s
	}
	return v
}

const timeFormat = "2006-01-02T15:04:05Z07:00"

type factView struct {
	ID        string   `json:"id"`
	Content   string   `json:"content"`
	Scopes    []string `json:"scopes"`
	CreatedAt string   `json:"created_at"`
	ValidAt   string   `json:"valid_at"`
}

func toFactView(f store.Fact) factView {
	return factView{
		ID:        f.ID,
		Content:   f.Content,
		Scopes:    f.Scopes,
		CreatedAt: f.CreatedAt.Format(timeFormat),
		ValidAt:   f.ValidAt.Format(timeFormat),
	}
}

// getFact handles GET /api/facts/{id}. Added specifically so the approval UI can
// show a staged diff's target_fact_id as actual content, not an opaque UUID, before
// a human approves what might be a supersession — see store.GetFact's doc comment
// for why this doesn't apply an additional scope filter on top of the shared-token
// auth already gating every route in this package.
func (a *API) getFact(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	f, err := a.Store.GetFact(r.Context(), id)
	if err != nil {
		slog.Error("api: getFact", "id", id, "error", err)
		writeError(w, http.StatusNotFound, errors.New("fact not found"))
		return
	}
	// As for an agent's read: no entry, no content.
	reviewer := reviewerFromContext(r.Context())
	detail := mustAuditJSON(struct {
		store.ReadAuditDetail
		ByToken string `json:"by_token"`
	}{store.ReadAuditDetail{Facts: []store.ReadFactDisclosure{{FactID: f.ID, Depth: "full"}}}, reviewer.ID})
	if err := a.Store.LogAudit(r.Context(), "reviewer_read", reviewer.Label, &f.ID, nil, nil, nil, f.Scopes, detail); err != nil {
		writeStoreError(w, http.StatusInternalServerError, "getFact", "could not audit", err)
		return
	}
	writeJSON(w, http.StatusOK, toFactView(f))
}

// validStatuses mirrors the CHECK constraint on staged_diffs.status — same
// hand-synced closed vocabulary stance as store.ValidDepth. Validating here
// means an unknown status is a clean 400 naming the problem instead of
// silently returning an empty list (which reads as "nothing in that state", a
// materially different answer).
var validStatuses = map[store.DiffStatus]bool{
	store.DiffPending:   true,
	store.DiffApproved:  true,
	store.DiffRejected:  true,
	store.DiffCommitted: true,
}

// listStagedDiffs handles GET /api/staged-diffs?status=pending&limit=50&cursor=...
// (status default: pending, limit default: defaultListLimit). Cursor-paginated,
// oldest first (review-queue order) — see store.ListStagedDiffsPage's doc
// comment for the keyset-vs-offset rationale, and pagination.go for the
// limit/cursor parsing shared with listGrants.
func (a *API) listStagedDiffs(w http.ResponseWriter, r *http.Request) {
	status := store.DiffStatus(r.URL.Query().Get("status"))
	if status == "" {
		status = store.DiffPending
	}
	if !validStatuses[status] {
		writeError(w, http.StatusBadRequest, fmt.Errorf("status must be one of pending, approved, rejected, committed (got %q)", status))
		return
	}
	limit, err := parseListLimit(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	cursor, err := parseListCursor(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}

	diffs, hasMore, err := a.Store.ListStagedDiffsPage(r.Context(), status, limit, cursor)
	if err != nil {
		writeStoreError(w, http.StatusInternalServerError, "listStagedDiffs", "could not list staged diffs", err)
		return
	}

	var next *string
	if len(diffs) > 0 {
		last := diffs[len(diffs)-1]
		next = nextCursorFor(hasMore, last.CreatedAt, last.ID)
	}

	views := make([]stagedDiffView, len(diffs))
	for i, d := range diffs {
		views[i] = toStagedDiffView(d)
	}
	writeJSON(w, http.StatusOK, page[stagedDiffView]{Items: views, NextCursor: next})
}

// approveStagedDiff handles POST /api/staged-diffs/{id}/approve. This is the only
// path in the whole system, outside the store package's own tests, that turns a
// staged diff into a real fact — see AGENTS.md §3.1. decided_by is the
// authenticated reviewer (reviewerFromContext), not a request body field — see
// the package comment.
func (a *API) approveStagedDiff(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	reviewer := reviewerFromContext(r.Context()).Label

	diff, err := a.Store.GetStagedDiff(r.Context(), id)
	if err != nil {
		// GetStagedDiff wraps every failure the same way, including a real DB
		// error, not just "no row with that id" — treating them identically made a
		// genuine internal failure indistinguishable from a bad ID at the client.
		// Only pgx.ErrNoRows means "not found"; everything else is a 500, logged
		// server-side via writeStoreError (never echoed to the client) — same
		// distinction as grantRequestExists in grant_requests.go.
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, errors.New("staged diff not found"))
			return
		}
		writeStoreError(w, http.StatusInternalServerError, "approveStagedDiff", "could not look up staged diff", err)
		return
	}

	vec, err := a.Embedder.Embed(r.Context(), diff.Content)
	if err != nil {
		writeStoreError(w, http.StatusInternalServerError, "approveStagedDiff.Embed", "could not embed diff content", err)
		return
	}

	summary, err := a.Summarizer.Summarize(r.Context(), diff.Content)
	if err != nil {
		writeStoreError(w, http.StatusInternalServerError, "approveStagedDiff.Summarize", "could not summarize diff content", err)
		return
	}

	fact, err := a.Store.CommitDiff(r.Context(), id, reviewer, vec, summary)
	if err != nil {
		writeStoreError(w, http.StatusConflict, "approveStagedDiff.CommitDiff", "could not approve diff — it may no longer be pending", err)
		return
	}
	writeJSON(w, http.StatusOK, fact)
}

// rejectStagedDiff handles POST /api/staged-diffs/{id}/reject. decided_by is the
// authenticated reviewer, same as approveStagedDiff.
func (a *API) rejectStagedDiff(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	reviewer := reviewerFromContext(r.Context()).Label

	if err := a.Store.RejectDiff(r.Context(), id, reviewer); err != nil {
		writeStoreError(w, http.StatusConflict, "rejectStagedDiff", "could not reject diff — it may no longer be pending", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
