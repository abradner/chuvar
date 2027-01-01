package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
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
	notHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, r.URL.Path+"\r\n\r\n")
	}))
	defer notHTTP.Close()
	for _, n := range []*ntfyNotifier{
		{baseURL: redirects.URL, topic: "marker"},
		{baseURL: notHTTP.URL, topic: "marker"},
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

// A notification has an agent's text in it, and its address has the topic. Both
// are for the server in NTFY_URL, and not for another one that it names.
func TestNtfyNotifier_RefusesRedirects(t *testing.T) {
	var reached atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	defer elsewhere.Close()

	for _, code := range []int{301, 302, 303, 307, 308} {
		for target, location := range map[string]string{
			"another server":  elsewhere.URL + "/there",
			"the same server": "/there",
			"nowhere":         "http://bad:port/marker",
		} {
			t.Run(fmt.Sprintf("%d to %s", code, target), func(t *testing.T) {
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

				n := &ntfyNotifier{baseURL: srv.URL, topic: "marker", http: srv.Client()}
				err := n.notify(t.Context(), "marker", "marker", "")
				if n := reached.Load(); n != 0 {
					t.Errorf("sent %d requests to where the redirect points", n)
				}
				if err == nil {
					t.Fatal("want an error")
				}
				for _, want := range []string{fmt.Sprintf("status %d", code), "redirect", "Set NTFY_URL"} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("error = %q, want it to have %q", err, want)
					}
				}
				if strings.Contains(err.Error(), "marker") {
					t.Errorf("error = %q, which shows the topic or the text", err)
				}
			})
		}
	}
}

// A server may answer a doubled slash with a redirect, as Go's does, so an
// address that ends in a slash must not make one.
func TestNtfyNotifier_AddressMayEndInASlash(t *testing.T) {
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { path = r.URL.Path }))
	defer srv.Close()
	n := &ntfyNotifier{baseURL: srv.URL + "/", topic: "chuvar-test", http: srv.Client()}
	if err := n.notify(t.Context(), "t", "m", ""); err != nil {
		t.Fatal(err)
	}
	if path != "/chuvar-test" {
		t.Errorf("posted to %q", path)
	}
}
