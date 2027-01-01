package noredirect

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// The server at the other end of a redirect gets nothing, and the caller gets the
// redirect as it came, less the address.
func TestClient_HandsRedirectsBack(t *testing.T) {
	var reached atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	defer elsewhere.Close()

	for _, given := range []*http.Client{{}, {Transport: &http.Transport{}}} {
		for _, location := range []string{elsewhere.URL + "/there", "/there", "http://bad:port/", ""} {
			for _, code := range []int{301, 302, 303, 307, 308} {
				t.Run(fmt.Sprintf("%d to %q", code, location), func(t *testing.T) {
					reached.Store(0)
					srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.URL.Path == "/there" {
							reached.Add(1)
							return
						}
						if location != "" {
							w.Header().Set("Location", location)
						}
						w.WriteHeader(code)
						_, _ = io.WriteString(w, "body")
					}))
					defer srv.Close()

					resp, err := Client(given).Post(srv.URL, "text/plain", strings.NewReader("secret"))
					if err != nil {
						t.Fatalf("error = %v, want the answer", err)
					}
					defer resp.Body.Close()
					if n := reached.Load(); n != 0 {
						t.Errorf("sent %d requests to where the redirect points", n)
					}
					if resp.StatusCode != code || !Refused(resp) {
						t.Errorf("status = %d, refused = %v, want %d and true", resp.StatusCode, Refused(resp), code)
					}
					if got := resp.Header.Get("Location"); got != "" {
						t.Errorf("Location = %q, want it gone", got)
					}
					if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "body" {
						t.Errorf("body = %q, %v", body, err)
					}
				})
			}
		}
	}
}

func TestRefused_OnlyRedirects(t *testing.T) {
	for code, want := range map[int]bool{200: false, 299: false, 300: true, 399: true, 400: false, 500: false} {
		if got := Refused(&http.Response{StatusCode: code}); got != want {
			t.Errorf("Refused(%d) = %v, want %v", code, got, want)
		}
	}
}

// The client may be shared, and its other users keep their own rule.
func TestClient_LeavesTheGivenOneAlone(t *testing.T) {
	given := &http.Client{}
	Client(given)
	if given.Transport != nil {
		t.Error("the given http.Client was changed")
	}
}
