package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/abradner/chuvar/backend/internal/store"
	"github.com/abradner/chuvar/backend/internal/summarize"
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

type summariesView struct {
	// Written is whether an approved proposal gets a summary.
	Written bool `json:"written"`
	// FactsWithout is how many current facts have none.
	FactsWithout int `json:"facts_without"`
}

// getSummaries handles GET /api/summaries. At "summary" depth a fact is found by its summary alone, so one without a summary can't be found
// there. The list of proposals shows this to the reviewer before they approve one.
func (a *API) getSummaries(w http.ResponseWriter, r *http.Request) {
	n, err := a.Store.CountFactsWithoutSummary(r.Context())
	if err != nil {
		writeStoreError(w, http.StatusInternalServerError, "getSummaries", "could not count the facts without a summary", err)
		return
	}
	writeJSON(w, http.StatusOK, summariesView{Written: summarize.Writes(a.Summarizer), FactsWithout: n})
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

// approveStagedDiff handles POST /api/staged-diffs/{id}/approve. This and
// approveStagedDiffs are the only paths in the whole system, outside the store package's own tests, that turn a
// staged diff into a real fact — see AGENTS.md §3.1. decided_by is the
// authenticated reviewer (reviewerFromContext), not a request body field — see
// the package comment.
func (a *API) approveStagedDiff(w http.ResponseWriter, r *http.Request) {
	facts, ok := a.approve(w, r, []string{r.PathValue("id")})
	if ok {
		writeJSON(w, http.StatusOK, facts[0])
	}
}

// maxApprovedAtOnce is how many proposals one second factor can approve. A person has to have read each of them.
const maxApprovedAtOnce = 20

type approveStagedDiffsRequest struct {
	IDs []string `json:"ids"`
}

type approveStagedDiffsResponse struct {
	Facts []store.Fact `json:"facts"`
}

// approveStagedDiffs handles POST /api/staged-diffs/approve: several proposals with one second factor, all of them or none. The caller names
// each one. There is no way to say "all that are pending", because one could have come in that nobody has read.
func (a *API) approveStagedDiffs(w http.ResponseWriter, r *http.Request) {
	var req approveStagedDiffsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Errorf("decoding request body: %w", err))
		return
	}
	if n := len(req.IDs); n == 0 || n > maxApprovedAtOnce {
		writeError(w, http.StatusBadRequest, fmt.Errorf("ids has %d entries: it takes between 1 and %d", n, maxApprovedAtOnce))
		return
	}
	// The same id can be written in more than one way.
	ids := make([]string, len(req.IDs))
	for i, id := range req.IDs {
		if !isUUID(id) {
			writeError(w, http.StatusBadRequest, errors.New("ids has something in it that is no proposal's id"))
			return
		}
		ids[i] = strings.ToLower(id)
	}
	if len(slices.Compact(slices.Sorted(slices.Values(ids)))) != len(ids) {
		writeError(w, http.StatusBadRequest, errors.New("ids names a proposal twice"))
		return
	}
	if facts, ok := a.approve(w, r, ids); ok {
		writeJSON(w, http.StatusOK, approveStagedDiffsResponse{Facts: facts})
	}
}

// approve turns proposals into facts, all of them or none. If that fails it has answered already, and if it was because of one of the
// proposals, the answer names that one.
func (a *API) approve(w http.ResponseWriter, r *http.Request, ids []string) ([]store.Fact, bool) {
	diffs := make([]store.DiffToCommit, 0, len(ids))
	for _, id := range ids {
		diff, ok := a.prepareToCommit(w, r, id)
		if !ok {
			return nil, false
		}
		diffs = append(diffs, diff)
	}
	facts, err := a.Store.CommitDiffs(r.Context(), diffs, reviewerFromContext(r.Context()).Label)
	var one *store.DiffError
	if errors.As(err, &one) {
		slog.Error("api: a proposal can't be approved", "error", err)
		for _, why := range []error{store.ErrDiffDecided, store.ErrSameFactExists, store.ErrTargetReplaced} {
			if errors.Is(err, why) {
				text := "could not approve: " + why.Error()
				if len(ids) > 1 && why != store.ErrDiffDecided { //nolint:errorlint // why comes from the list
					text += ", or another selected proposal does the same"
				}
				writeJSON(w, http.StatusConflict, errorResponse{Error: text, DiffID: one.DiffID})
				return nil, false
			}
		}
	}
	if err != nil {
		writeStoreError(w, http.StatusInternalServerError, "approveStagedDiff.CommitDiff", "could not approve", err)
		return nil, false
	}
	return facts, true
}

func (a *API) prepareToCommit(w http.ResponseWriter, r *http.Request, id string) (store.DiffToCommit, bool) {
	var none store.DiffToCommit
	diff, err := a.Store.GetStagedDiff(r.Context(), id)
	if err != nil {
		// GetStagedDiff wraps every failure the same way, including a real DB
		// error, not just "no row with that id" — treating them identically made a
		// genuine internal failure indistinguishable from a bad ID at the client.
		// Only pgx.ErrNoRows means "not found"; everything else is a 500, logged
		// server-side via writeStoreError (never echoed to the client) — same
		// distinction as grantRequestExists in grant_requests.go.
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, errorResponse{Error: "staged diff not found", DiffID: id})
			return none, false
		}
		writeStoreError(w, http.StatusInternalServerError, "approveStagedDiff", "could not look up staged diff", err)
		return none, false
	}

	vec, err := a.Embedder.Embed(r.Context(), diff.Content)
	if err != nil {
		writeStoreError(w, http.StatusInternalServerError, "approveStagedDiff.Embed", "could not embed diff content", err)
		return none, false
	}

	summary, err := a.Summarizer.Summarize(r.Context(), diff.Content)
	if err != nil {
		writeStoreError(w, http.StatusInternalServerError, "approveStagedDiff.Summarize", "could not summarize diff content", err)
		return none, false
	}

	return store.DiffToCommit{ID: id, Embedding: vec, Summary: summary}, true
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
