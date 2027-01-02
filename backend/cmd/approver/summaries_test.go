package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/abradner/chuvar/backend/internal/sseclient"
)

func TestAskAboutSummaries(t *testing.T) {
	for name, tt := range map[string]struct {
		status int
		answer string
		want   string
	}{
		"none are written": {200, `{"written":false,"facts_without":3}`, noSummary},
		"written":          {200, `{"written":true,"facts_without":3}`, ""},
		"an older server":  {404, `not found`, summaryUnknown},
		"nonsense":         {200, `nonsense`, summaryUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/summaries" || r.Header.Get("Authorization") != "Bearer a-token" {
					t.Errorf("asked for %s with %q", r.URL.Path, r.Header.Get("Authorization"))
				}
				w.WriteHeader(tt.status)
				w.Write([]byte(tt.answer)) //nolint:errcheck // a test server
			}))
			defer srv.Close()
			m := newModel()
			if m.summary != summaryUnknown {
				t.Errorf("before the answer: %q", m.summary)
			}
			events := make(chan appEvent, 1)
			c := &sseclient.Client{BaseURL: srv.URL, Token: "a-token", HTTP: srv.Client()}
			handleEvent(context.Background(), c, m, appEvent{Type: "ready"}, events)
			m.apply(<-events)
			if m.summary != tt.want {
				t.Errorf("summary = %q, want %q", m.summary, tt.want)
			}
		})
	}
}

// After a reconnect there can be a newer apiserver, so what the old one said no longer counts, however late it comes.
func TestAskAboutSummaries_AnOlderAnswerThatComesLastIsIgnored(t *testing.T) {
	const written, none, failed = `{"written":true}`, `{"written":false}`, "failed"
	for _, tt := range []struct{ older, newer, want string }{
		{older: written, newer: none, want: noSummary},
		{older: none, newer: written, want: ""},
		{older: failed, newer: none, want: noSummary},
		{older: none, newer: failed, want: summaryUnknown},
	} {
		t.Run("older "+tt.older+", newer "+tt.newer, func(t *testing.T) {
			answers := make(chan string, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Write([]byte(<-answers)) //nolint:errcheck // a test server
			}))
			defer srv.Close()
			c := &sseclient.Client{BaseURL: srv.URL, Token: "a-token", HTTP: srv.Client()}
			m := newModel()
			events := make(chan appEvent, 1)
			m.apply(appEvent{Type: "ready"})
			older := m.asked
			m.apply(appEvent{Type: "ready"})
			for _, q := range []struct {
				asked  int
				answer string
			}{{m.asked, tt.newer}, {older, tt.older}} {
				answers <- q.answer
				askAboutSummaries(context.Background(), c, q.asked, events)
				m.apply(<-events)
				if m.summary != tt.want {
					t.Fatalf("summary = %q, want %q", m.summary, tt.want)
				}
			}
		})
	}
}
