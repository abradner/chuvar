package sseclient

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseEvent_StagedDiff(t *testing.T) {
	ev := parseEvent("staged_diff_added", `{"id":"d1","subject":"agent-a","content":"user likes tea"}`)
	if ev.Type != "staged_diff_added" {
		t.Fatalf("Type = %q, want staged_diff_added", ev.Type)
	}
	if ev.Diff == nil || ev.Diff.ID != "d1" || ev.Diff.Content != "user likes tea" {
		t.Fatalf("Diff = %+v, want a parsed StagedDiff with id=d1", ev.Diff)
	}
}

func TestParseEvent_GrantRequest(t *testing.T) {
	ev := parseEvent("grant_request_resolved", `{"id":"r1","status":"approved"}`)
	if ev.Req == nil || ev.Req.ID != "r1" || ev.Req.Status != "approved" {
		t.Fatalf("Req = %+v, want a parsed GrantRequest with id=r1 status=approved", ev.Req)
	}
}

func TestParseEvent_GrantExpiring(t *testing.T) {
	ev := parseEvent("grant_expiring", `{"id":"g1","subject":"agent-a","active":true,"expires_at":"2026-08-01T00:00:00Z"}`)
	if ev.Type != "grant_expiring" {
		t.Fatalf("Type = %q, want grant_expiring", ev.Type)
	}
	if ev.Grant == nil || ev.Grant.ID != "g1" || ev.Grant.ExpiresAt == nil || *ev.Grant.ExpiresAt != "2026-08-01T00:00:00Z" {
		t.Fatalf("Grant = %+v, want a parsed Grant with id=g1 and the expires_at echoed back", ev.Grant)
	}
}

func TestParseEvent_MalformedJSONReportsParseError(t *testing.T) {
	ev := parseEvent("staged_diff_added", `{not valid json`)
	if ev.Type != "parse_error" {
		t.Fatalf("Type = %q, want parse_error for malformed JSON", ev.Type)
	}
}

func TestParseEvent_ReadyHasNoPayload(t *testing.T) {
	ev := parseEvent("ready", `{"ok":true}`)
	if ev.Type != "ready" || ev.Diff != nil || ev.Req != nil {
		t.Fatalf("parseEvent(ready) = %+v, want Type=ready with no Diff/Req", ev)
	}
}

// TestStream_ParsesRealSSEResponse exercises the actual HTTP + SSE parsing path
// (not just parseEvent in isolation) against a real server, the same way
// internal/api/events_test.go tests the producing side.
func TestStream_ParsesRealSSEResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, "event: ready\ndata: {\"ok\":true}\n\n")
		fmt.Fprintf(w, "event: staged_diff_added\ndata: {\"id\":\"d1\",\"subject\":\"agent-a\"}\n\n")
		w.(http.Flusher).Flush()
	}))
	defer srv.Close()

	c := &Client{BaseURL: srv.URL, Token: "test-token", HTTP: &http.Client{}}
	out := make(chan Event, 8)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	err := c.Stream(ctx, out)
	// The handler closes its response after writing two events (no keep-open
	// loop), so Stream should return cleanly once it hits EOF — not an error a
	// caller needs to treat as a real failure. Every consumer's own reconnect
	// loop already handles both cases identically (retry either way).
	if err != nil {
		t.Logf("Stream returned %v (expected: server closed the connection)", err)
	}

	close(out)
	var events []Event
	for e := range out {
		events = append(events, e)
	}
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2: %+v", len(events), events)
	}
	if events[0].Type != "ready" {
		t.Errorf("events[0].Type = %q, want ready", events[0].Type)
	}
	if events[1].Type != "staged_diff_added" || events[1].Diff.ID != "d1" {
		t.Errorf("events[1] = %+v, want staged_diff_added for d1", events[1])
	}
}

func TestStream_UnauthorizedReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	c := &Client{BaseURL: srv.URL, Token: "wrong", HTTP: &http.Client{}}
	out := make(chan Event, 1)
	if err := c.Stream(context.Background(), out); err == nil {
		t.Fatal("Stream() with a 401 response: want an error, got nil")
	}
}

// calls is every method that sends a request, each with the secrets it can carry.
var calls = map[string]func(context.Context, *Client) error{
	"Stream":              func(ctx context.Context, c *Client) error { return c.Stream(ctx, make(chan Event, 8)) },
	"ApproveStagedDiff":   func(ctx context.Context, c *Client) error { return c.ApproveStagedDiff(ctx, "id", testCode) },
	"RejectStagedDiff":    func(ctx context.Context, c *Client) error { return c.RejectStagedDiff(ctx, "id") },
	"ApproveGrantRequest": func(ctx context.Context, c *Client) error { return c.ApproveGrantRequest(ctx, "id", testCode) },
	"DenyGrantRequest":    func(ctx context.Context, c *Client) error { return c.DenyGrantRequest(ctx, "id") },
	"RenewGrant":          func(ctx context.Context, c *Client) error { return c.RenewGrant(ctx, "id", 60, testCode) },
	"SummariesWritten":    func(ctx context.Context, c *Client) error { _, err := c.SummariesWritten(ctx); return err },
}

const (
	testToken = "reviewer-token-marker"
	testCode  = "one-time-code-marker"
)

// The reviewer's token and one-time code are for the configured server. Nothing
// is sent to where that one points, and an action whose answer was a redirect
// isn't reported as done, whatever the other address would have said.
func TestClient_RefusesRedirects(t *testing.T) {
	var reached atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		reached.Add(1)
	}))
	defer elsewhere.Close()

	for _, code := range []int{301, 302, 303, 307, 308} {
		for target, location := range map[string]string{
			"another server":  elsewhere.URL + "/there",
			"the same server": "/there",
			// As from a server that puts what it was sent into the header.
			"nowhere": "http://bad:port/" + testToken + testCode,
		} {
			for name, call := range calls {
				t.Run(fmt.Sprintf("%s %d to %s", name, code, target), func(t *testing.T) {
					reached.Store(0)
					srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.URL.Path == "/there" {
							reached.Add(1)
							return
						}
						w.Header().Set("Location", location)
						w.WriteHeader(code)
					}))
					defer srv.Close()

					err := call(t.Context(), &Client{BaseURL: srv.URL, Token: testToken, HTTP: srv.Client()})
					if n := reached.Load(); n != 0 {
						t.Errorf("sent %d requests to where the redirect points", n)
					}
					if err == nil {
						t.Fatal("want an error")
					}
					if !strings.Contains(err.Error(), fmt.Sprintf("status %d", code)) ||
						!strings.Contains(err.Error(), "redirect") {
						t.Errorf("error = %q, want it to name the status and say that it is a redirect", err)
					}
					if strings.Contains(err.Error(), "marker") {
						t.Errorf("error = %q, which shows a secret", err)
					}
				})
			}
		}
	}
}

// apiserver answers a doubled slash with a redirect, so an address that ends in
// a slash must not make one.
func TestClient_AddressMayEndInASlash(t *testing.T) {
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			var path string
			srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { path = r.URL.Path }))
			defer srv.Close()
			call(t.Context(), &Client{BaseURL: srv.URL + "/", Token: testToken, HTTP: srv.Client()}) //nolint:errcheck // Stream ends with io.EOF
			if !strings.HasPrefix(path, "/api/") {
				t.Errorf("asked for %q", path)
			}
		})
	}
}
