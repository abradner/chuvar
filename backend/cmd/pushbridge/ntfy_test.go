package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNtfyNotifier_PostsTitleMessageAndClickLink(t *testing.T) {
	var gotTitle, gotClick, gotBody, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotTitle = r.Header.Get("Title")
		gotClick = r.Header.Get("Click")
		// io.ReadAll, not a single Read() call: Read is not guaranteed to fill
		// the buffer or return the whole body in one call — a single call can
		// flake or truncate on a body split across reads. Found in review.
		body, _ := io.ReadAll(r.Body)
		gotBody = string(body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := &ntfyNotifier{baseURL: srv.URL, topic: "chuvar-test", http: srv.Client()}
	if err := n.notify(context.Background(), "New staged diff from agent-a", "user likes tea", "http://localhost:5173"); err != nil {
		t.Fatalf("notify() error = %v", err)
	}

	if gotPath != "/chuvar-test" {
		t.Errorf("path = %q, want /chuvar-test (posted to the configured topic)", gotPath)
	}
	if gotTitle != "New staged diff from agent-a" {
		t.Errorf("Title header = %q", gotTitle)
	}
	if gotClick != "http://localhost:5173" {
		t.Errorf("Click header = %q", gotClick)
	}
	if gotBody != "user likes tea" {
		t.Errorf("body = %q, want the message text", gotBody)
	}
}

func TestNtfyNotifier_ServerErrorIsReturned(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	n := &ntfyNotifier{baseURL: srv.URL, topic: "chuvar-test", http: srv.Client()}
	if err := n.notify(context.Background(), "t", "m", ""); err == nil {
		t.Fatal("notify() with a 500 response: want an error, got nil")
	}
}

func TestSanitizeHeader_StripsNewlines(t *testing.T) {
	got := sanitizeHeader("line one\nline two\r\nline three")
	if got != "line one line two  line three" {
		t.Errorf("sanitizeHeader() = %q", got)
	}
}

// Whoever knows the topic can read every notification, and NTFY_URL may hold a password.
func TestNtfyNotifier_ErrorsDoNotShowTheTopicOrThePassword(t *testing.T) {
	redirects := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "http://bad:port"+r.URL.Path)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer redirects.Close()
	for _, n := range []*ntfyNotifier{
		{baseURL: redirects.URL, topic: "marker"},
		{baseURL: "http://u:marker@127.0.0.1:1", topic: "marker"},
		{baseURL: "http://u:marker%zz@127.0.0.1:1", topic: "marker"},
		{baseURL: "http://127.0.0.1:1", topic: "marker%zz"},
		{baseURL: "marker", topic: "marker"},
	} {
		n.http = &http.Client{}
		err := n.notify(context.Background(), "t", "m", "")
		if err == nil {
			t.Fatal("want an error")
		}
		if strings.Contains(err.Error(), "marker") {
			t.Errorf("%v", err)
		}
	}
}
