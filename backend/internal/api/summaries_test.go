package api

import (
	"context"
	"net/http"
	"testing"
)

// The reviewer has to know before the approval that nobody will find the fact at "summary" depth.
func TestSummaries(t *testing.T) {
	srv, st := testServer(t)
	get := func() summariesView {
		t.Helper()
		resp := doJSON(t, http.MethodGet, srv.URL+"/api/summaries", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		return decodeInto[summariesView](t, resp)
	}
	if got := get(); got != (summariesView{}) {
		t.Fatalf("with no facts = %+v, want none written and none without", got)
	}
	mustCommitAgentFact(t, st, "agent-a", "has a summary", []string{"home"}, "a summary")
	diff, _, err := st.ProposeDiff(context.Background(), "agent-a", "approved as the stub does it", []string{"home"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("ProposeDiff() error = %v", err)
	}
	if resp := doJSON(t, http.MethodPost, srv.URL+"/api/staged-diffs/"+diff.ID+"/approve", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("approve: status = %d, want 200", resp.StatusCode)
	}
	if got := get(); got != (summariesView{FactsWithout: 1}) {
		t.Fatalf("after two approvals = %+v, want one without", got)
	}
	if resp := doJSONWithAuth(t, http.MethodGet, srv.URL+"/api/summaries", nil, ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("without a token: status = %d, want 401", resp.StatusCode)
	}
}

// An agent that sees a fact only as a summary can't find out by searching what its content is.
func TestAgentSearch_SummaryDepthIgnoresTheContent(t *testing.T) {
	srv, st, _, token := agentTestServer(t, "agent-a", nil)
	ctx := context.Background()
	mustCommitAgentFact(t, st, "agent-a", "allergic to penicillin", []string{"health"}, "an allergy")
	mustCommitAgentFact(t, st, "agent-a", "blood type is 0 negative", []string{"health"}, "")
	if _, err := st.CreateGrant(ctx, "agent-a", []string{"health"}, "memory", "summary", nil, "human-reviewer"); err != nil {
		t.Fatalf("CreateGrant() error = %v", err)
	}
	for query, want := range map[string]int{"penicillin": 0, "allergic to penicillin": 0, "blood": 0, "blood type is 0 negative": 0, "allergy": 1} {
		out := decodeInto[agentSearchResponse](t, doAgentJSON(t, http.MethodPost, srv.URL+"/api/agent/search",
			agentSearchRequest{Query: query, RequestedScopes: []string{"health"}}, token))
		if out.Status != "ok" || len(out.Facts) != want {
			t.Errorf("search for %q = %+v, want %d facts", query, out, want)
		}
		if out.Note != summaryDepthNote {
			t.Errorf("search for %q: note = %q, want the same one whatever was found", query, out.Note)
		}
	}
	// It says something about the grants, which the agent knows, and nothing about what is stored.
	if _, err := st.CreateGrant(ctx, "agent-a", []string{"work"}, "memory", "facts", nil, "human-reviewer"); err != nil {
		t.Fatalf("CreateGrant() error = %v", err)
	}
	for scope, want := range map[string]string{"health": summaryDepthNote, "work": summaryDepthNote} {
		out := decodeInto[agentSearchResponse](t, doAgentJSON(t, http.MethodPost, srv.URL+"/api/agent/search",
			agentSearchRequest{Query: "nothing like it", RequestedScopes: []string{scope}}, token))
		if out.Note != want {
			t.Errorf("searching with %q requested: note = %q, want %q", scope, out.Note, want)
		}
	}
}

func TestAgentSearch_NoNoteWithoutSummaryDepth(t *testing.T) {
	srv, st, _, token := agentTestServer(t, "agent-a", nil)
	if _, err := st.CreateGrant(context.Background(), "agent-a", []string{"work"}, "memory", "facts", nil, "human-reviewer"); err != nil {
		t.Fatalf("CreateGrant() error = %v", err)
	}
	out := decodeInto[agentSearchResponse](t, doAgentJSON(t, http.MethodPost, srv.URL+"/api/agent/search",
		agentSearchRequest{Query: "anything", RequestedScopes: []string{"work"}}, token))
	if out.Status != "ok" || out.Note != "" {
		t.Errorf("search = %+v, want ok and no note", out)
	}
}
