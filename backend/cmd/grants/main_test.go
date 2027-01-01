package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const testToken = "TOKEN-made-up"

// serving is held while a fakeAPI handles a request. A client that gave up does not wait for the end of one, so the tests do.
var serving sync.Mutex

// fakeAPI answers as apiserver does for one subject's grants, two to a page.
type fakeAPI struct {
	t      *testing.T
	url    string
	grants []grant // newest first
	// requests has the method and path of each request that came in.
	requests []string
	// first sees each request before the fake does. If it returns true, it has answered.
	first func(w http.ResponseWriter, r *http.Request) bool
}

func newFakeAPI(t *testing.T, grants ...grant) *fakeAPI {
	t.Helper()
	f := &fakeAPI{t: t, grants: grants}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	f.url = srv.URL
	t.Setenv("CHUVAR_API_BASE_URL", srv.URL)
	t.Setenv("CHUVAR_API_TOKEN", testToken)
	t.Setenv("CHUVAR_API_TOKEN_FILE", "")
	return f
}

func answerError(w http.ResponseWriter, status int, reason string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": reason})
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	serving.Lock()
	defer serving.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	if f.first != nil && f.first(w, r) {
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+testToken {
		answerError(w, 401, "unauthorized")
		return
	}
	if r.Method == "GET" && r.URL.Path == "/api/grants" {
		after := r.URL.Query().Get("cursor") // the last grant of the page before
		start := 1 + slices.IndexFunc(f.grants, func(g grant) bool { return g.ID == after })
		page := grantPage{Items: []grant{}}
		for _, g := range f.grants[start:] {
			if len(page.Items) == 2 {
				page.NextCursor = &page.Items[1].ID
				break
			}
			if g.Subject == r.URL.Query().Get("subject") {
				page.Items = append(page.Items, g)
			}
		}
		_ = json.NewEncoder(w).Encode(page)
		return
	}
	http.NotFound(w, r)
}

func in(d time.Duration) *time.Time {
	t := time.Now().Add(d).Truncate(time.Second)
	return &t
}

func activeGrant(id string, scopes ...string) grant {
	return grant{ID: id, Subject: "agent-a", Scopes: scopes, Depth: "facts", Active: new(true), CreatedAt: *in(-time.Hour), ExpiresAt: in(2 * time.Hour)}
}

func revokedGrant(id string) grant {
	g := activeGrant(id, "old.revoked")
	g.Active, g.RevokedAt = new(false), in(-time.Minute)
	return g
}

func expiredGrant(id string) grant {
	g := activeGrant(id, "old.expired")
	g.Active, g.ExpiresAt = new(false), in(-time.Hour)
	return g
}

type result struct {
	code        int
	out, errOut string
}

func runGrants(t *testing.T, args ...string) result {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(context.Background(), args, &out, &errOut)
	serving.Lock()
	defer serving.Unlock()
	require.NotContains(t, out.String()+errOut.String(), testToken) // whatever happens
	return result{code, out.String(), errOut.String()}
}

func TestList_ShowsEveryPageAndWhatIsActiveFirst(t *testing.T) {
	endless := activeGrant("g5", "e")
	endless.ExpiresAt = nil
	f := newFakeAPI(t, revokedGrant("g1"), expiredGrant("g2"), activeGrant("g3", "a.b", "c"), revokedGrant("g4"), endless)

	got := runGrants(t, "list", "agent-a")
	require.Equal(t, 0, got.code, got.errOut)
	require.Len(t, f.requests, 4, "two to a page, and the first page again")
	require.Contains(t, got.out, ": 2 active, 1 expired, 2 revoked")
	lines := strings.Split(got.out, "\n")
	require.Regexp(t, `^active +(2h 0m|1h 59m) left, until .* g3 +facts +a\.b, c$`, lines[1])
	require.Regexp(t, `^active +no end +g5 `, lines[2])
	require.Regexp(t, `^revoked +since .* g1 `, lines[3])
	require.Regexp(t, `^expired +since .* g2 `, lines[4])
}

func TestList_TimeLeftIsByTheServersClock(t *testing.T) {
	f := newFakeAPI(t, activeGrant("g1", "a"))
	f.first = func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Date", in(-3*time.Hour).UTC().Format(http.TimeFormat))
		return false
	}
	require.Regexp(t, `active +(5h 0m|4h 59m) left`, runGrants(t, "list", "agent-a").out)
}

func TestList_SaysThatItIsIncomplete(t *testing.T) {
	f := newFakeAPI(t, activeGrant("g1", "a"), activeGrant("g2", "b"), activeGrant("g3", "c"))
	f.first = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("cursor") == "" {
			return false
		}
		answerError(w, 500, "could not list grants")
		return true
	}
	got := runGrants(t, "list", "agent-a")
	require.Equal(t, exitNotDone, got.code)
	require.Contains(t, got.out, "g2")
	require.NotContains(t, got.out, "2 active", "a total would look like the whole")
	require.Contains(t, got.errOut, "NOT COMPLETE")
	require.Contains(t, got.errOut, "could not list grants")
}

// Pages come newest first, so what is made while the later ones are read is on none of them.
func TestGrants_FindsWhatIsNewSinceTheFirstPage(t *testing.T) {
	five := func() []grant {
		return []grant{activeGrant("g1", "a"), activeGrant("g2", "b"), activeGrant("g3", "c"), activeGrant("g4", "d"), activeGrant("g5", "e")}
	}
	onLastPage := func(r *http.Request) bool { return r.URL.Query().Get("cursor") == "g4" }

	t.Run("more than a page of them", func(t *testing.T) {
		f := newFakeAPI(t, five()...)
		f.first = func(_ http.ResponseWriter, r *http.Request) bool {
			if onLastPage(r) {
				f.grants = append([]grant{activeGrant("n1", "x"), activeGrant("n2", "y"), activeGrant("n3", "z")}, f.grants...)
			}
			return false
		}
		got := runGrants(t, "list", "agent-a")
		require.Equal(t, 0, got.code, got.errOut)
		require.Contains(t, got.out, "8 active")
		for _, id := range []string{"n1", "n2", "n3", "g1", "g5"} {
			require.Equal(t, 1, strings.Count(got.out, " "+id+" "), id)
		}
	})

	t.Run("without end", func(t *testing.T) {
		f := newFakeAPI(t, five()...)
		f.first = func(_ http.ResponseWriter, r *http.Request) bool {
			if r.Method == "GET" && r.URL.Query().Get("cursor") == "" {
				// Revoked ones, so that only the changes can be what is wrong.
				id := fmt.Sprint("n", len(f.requests))
				f.grants = append([]grant{revokedGrant(id), revokedGrant(id + "b")}, f.grants...)
			}
			return false
		}
		got := runGrants(t, "list", "agent-a")
		require.Equal(t, exitUnclear, got.code)
		require.Contains(t, got.errOut, "kept appearing")
		require.Less(t, len(f.requests), 100)
	})
}

func TestGrants_PagesWithoutEnd(t *testing.T) {
	for name, c := range map[string]struct {
		item string
		code int
		says string
	}{
		"each with a grant": {`{"id":"g%d","subject":"agent-a","active":true,"created_at":"2027-01-01T00:00:00Z"}`, exitUnclear, "more than 2000 pages"},
		"empty ones":        {"", exitNotDone, "an empty page"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeAPI(t)
			f.first = func(w http.ResponseWriter, _ *http.Request) bool {
				n := len(f.requests)
				if n > 5000 {
					return false // without this a failure would take forever
				}
				item := c.item
				if item != "" {
					item = fmt.Sprintf(item, n)
				}
				_, _ = fmt.Fprintf(w, `{"items":[%s],"next_cursor":"%d"}`, item, n)
				return true
			}
			got := runGrants(t, "list", "agent-a")
			require.Equal(t, c.code, got.code)
			require.Contains(t, got.errOut, c.says)
		})
	}
}

// An answer that leaves open whether a grant works must not pass for one that says no.
func TestGrants_ThatMayOrMayNotWork(t *testing.T) {
	later, earlier := in(time.Hour).Format(time.RFC3339), in(-time.Hour).Format(time.RFC3339)
	for name, fields := range map[string]string{
		"not said":                     `"expires_at":"` + later + `"`,
		"null":                         `"active":null,"expires_at":"` + earlier + `"`,
		"not said, but revoked":        `"revoked_at":"` + earlier + `"`,
		"active, but revoked":          `"active":true,"revoked_at":"` + earlier + `"`,
		"active, but past its end":     `"active":true,"expires_at":"` + earlier + `"`,
		"over, but not revoked or old": `"active":false`,
		"over, but ends later":         `"active":false,"expires_at":"` + later + `"`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeAPI(t)
			f.first = func(w http.ResponseWriter, _ *http.Request) bool {
				_, _ = io.WriteString(w, `{"items":[{"id":"g1","subject":"agent-a","scopes":["a"],"depth":"facts","created_at":"2027-01-01T00:00:00Z",`+fields+`}]}`)
				return true
			}
			got := runGrants(t, "list", "agent-a")
			require.Equal(t, exitUnclear, got.code)
			require.Regexp(t, `(?m)^unclear .* g1 `, got.out)
			require.Contains(t, got.errOut, "does not say")
		})
	}
}

func TestList_ASubjectWithoutGrants(t *testing.T) {
	newFakeAPI(t)
	got := runGrants(t, "list", "agent-x")
	require.Equal(t, 0, got.code)
	require.Contains(t, got.out, "never had one")
}

// What is accepted here is taken for the truth about who has access.
func TestGrants_RefusesAnswersThatCannotBeRight(t *testing.T) {
	for name, body := range map[string]string{
		"a web page":              "<html></html>",
		"no list":                 "{}",
		"another subject's grant": `{"items":[{"id":"g1","subject":"agent-b","active":true,"created_at":"2027-01-01T00:00:00Z"}]}`,
		"pages in a circle":       `{"items":[{"id":"g1","subject":"agent-a","active":false,"revoked_at":"2027-01-01T00:00:00Z","created_at":"2027-01-01T00:00:00Z"}],"next_cursor":"1"}`,
		"a grant without an id":   `{"items":[{"subject":"agent-a","active":true,"created_at":"2027-01-01T00:00:00Z"}]}`,
		"a date that is none":     `{"items":[{"id":"g1","subject":"agent-a","active":true,"created_at":"yesterday"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeAPI(t)
			f.first = func(w http.ResponseWriter, _ *http.Request) bool {
				if len(f.requests) > 20 {
					t.Error("it goes on and on")
					return false
				}
				_, _ = io.WriteString(w, body)
				return true
			}
			got := runGrants(t, "list", "agent-a")
			require.Equal(t, exitNotDone, got.code)
			require.Contains(t, got.errOut, "no usable answer")
		})
	}
}

func TestGrants_ASubjectIsOneValueInTheAddress(t *testing.T) {
	const odd = "a&cursor=2 #é"
	f := newFakeAPI(t)
	f.first = func(_ http.ResponseWriter, r *http.Request) bool {
		require.Equal(t, odd, r.URL.Query().Get("subject"))
		require.Empty(t, r.URL.Query().Get("cursor"))
		return false
	}
	require.Equal(t, 0, runGrants(t, "list", odd).code)
}

func TestOutput_HasNoControlCharactersFromElsewhere(t *testing.T) {
	const evil = "x\x1b[2J\u009b1A\u202e\r\ny"
	g := activeGrant("g1", evil)
	g.Subject, g.Depth = evil, evil
	f := newFakeAPI(t, g)
	check := func(got result) {
		t.Helper()
		require.NotRegexp(t, "[\x1b\u009b\u202e\r]", got.out+got.errOut)
		require.NotContains(t, got.out+got.errOut, "\ny", "a line of its own could pass for one of ours")
	}
	check(runGrants(t, "list", evil))
	f.first = func(w http.ResponseWriter, _ *http.Request) bool {
		answerError(w, 500, evil)
		return true
	}
	check(runGrants(t, "list", evil))
}

func TestServer_DownOrSilent(t *testing.T) {
	f := newFakeAPI(t, activeGrant("g1", "a"))
	t.Run("silent", func(t *testing.T) {
		old := answerTimeout
		answerTimeout = 50 * time.Millisecond
		t.Cleanup(func() { answerTimeout = old })
		f.first = func(_ http.ResponseWriter, r *http.Request) bool {
			<-r.Context().Done()
			return true
		}
		got := runGrants(t, "list", "agent-a")
		require.Equal(t, exitNotDone, got.code)
		require.Contains(t, got.errOut, "no answer from "+f.url+" within 50ms")
	})
	t.Run("down", func(t *testing.T) {
		t.Setenv("CHUVAR_API_BASE_URL", "http://127.0.0.1:1")
		got := runGrants(t, "list", "agent-a")
		require.Equal(t, exitNotDone, got.code)
		require.Contains(t, got.errOut, "no usable answer from http://127.0.0.1:1")
	})
}

func TestToken_Refused(t *testing.T) {
	newFakeAPI(t, activeGrant("g1", "a"))
	t.Setenv("CHUVAR_API_TOKEN", "another")
	got := runGrants(t, "list", "agent-a")
	require.Equal(t, exitRefused, got.code)
	require.Contains(t, got.errOut, "unauthorized")
}

// The token is for the address that the person configured.
func TestClient_FollowsNoRedirect(t *testing.T) {
	reached := false
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	t.Cleanup(elsewhere.Close)
	f := newFakeAPI(t, activeGrant("g1", "a"))
	f.first = func(w http.ResponseWriter, r *http.Request) bool {
		http.Redirect(w, r, elsewhere.URL+r.URL.Path, http.StatusTemporaryRedirect)
		return true
	}
	got := runGrants(t, "list", "agent-a")
	require.Equal(t, exitNotDone, got.code)
	require.Contains(t, got.errOut, "status 307")
	require.False(t, reached)
}

// runMain runs this program as a process of its own: what it does with signals and with its environment can't be seen from inside.
func runMain(t *testing.T, env []string, args ...string) (*exec.Cmd, *bytes.Buffer) {
	t.Helper()
	self, err := os.Executable()
	require.NoError(t, err)
	cmd, out := exec.Command(self, args...), &bytes.Buffer{}
	cmd.Env = append(append(os.Environ(), "GRANTS_TEST_RUNS_MAIN=1"), env...)
	cmd.Stdout, cmd.Stderr = out, out
	serving.Lock() // the race detector can't see that the fake API was set up before the other process calls it
	err = cmd.Start()
	serving.Unlock()
	require.NoError(t, err)
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	return cmd, out
}

func TestMain(m *testing.M) {
	if os.Getenv("GRANTS_TEST_RUNS_MAIN") != "" {
		main()
	}
	os.Exit(m.Run())
}

func TestMain_EndsInOrderOnASignal(t *testing.T) {
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGQUIT} {
		t.Run(sig.String(), func(t *testing.T) {
			f := newFakeAPI(t)
			asked := make(chan struct{})
			f.first = func(_ http.ResponseWriter, r *http.Request) bool {
				close(asked)
				<-r.Context().Done()
				return true
			}
			cmd, out := runMain(t, nil, "list", "agent-a")
			<-asked
			require.NoError(t, cmd.Process.Signal(sig))
			_ = cmd.Wait()
			require.Equal(t, exitNotDone, cmd.ProcessState.ExitCode())
			require.Equal(t, "grants: stopped\n", out.String())
		})
	}
}

// A proxy would get to see the token.
func TestMain_UsesNoProxy(t *testing.T) {
	var reached atomic.Bool
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Store(true) }))
	t.Cleanup(proxy.Close)
	newFakeAPI(t)
	cmd, _ := runMain(t, []string{"HTTP_PROXY=" + proxy.URL, "http_proxy=" + proxy.URL, "NO_PROXY=", "no_proxy=",
		"CHUVAR_API_BASE_URL=http://chuvar.invalid"}, "list", "agent-a")
	_ = cmd.Wait()
	require.Equal(t, exitNotDone, cmd.ProcessState.ExitCode())
	require.False(t, reached.Load())
}

// The same as cmd/secrets_test.go checks with the real program.
func TestSettings(t *testing.T) {
	const marker = "MARKERSECRET"
	tokenFile := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(tokenFile, []byte(testToken+"\n"), 0o600))

	newFakeAPI(t, activeGrant("g1", "a"))
	t.Setenv("CHUVAR_API_TOKEN", "")
	t.Setenv("CHUVAR_API_TOKEN_FILE", tokenFile)
	require.Equal(t, 0, runGrants(t, "list", "agent-a").code)

	for name, c := range map[string]struct{ variable, value, says string }{
		"no token":                      {"CHUVAR_API_TOKEN_FILE", "", "CHUVAR_API_TOKEN"},
		"the token instead of its file": {"CHUVAR_API_TOKEN_FILE", marker, "CHUVAR_API_TOKEN_FILE"},
		"the token as the address":      {"CHUVAR_API_BASE_URL", marker, "CHUVAR_API_BASE_URL"},
		"the token as the scheme":       {"CHUVAR_API_BASE_URL", marker + "://127.0.0.1:1", "CHUVAR_API_BASE_URL"},
		"a password in the address":     {"CHUVAR_API_BASE_URL", "http://u:" + marker + "@127.0.0.1:1", "CHUVAR_API_BASE_URL"},
		"a broken address":              {"CHUVAR_API_BASE_URL", "http://" + marker + "%zz", "CHUVAR_API_BASE_URL"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(c.variable, c.value)
			got := runGrants(t, "list", "agent-a")
			require.Equal(t, exitUsage, got.code)
			require.Contains(t, got.errOut, c.says)
			require.NotContains(t, strings.ToUpper(got.out+got.errOut), marker)
		})
	}
	t.Run("a line break in the token", func(t *testing.T) {
		t.Setenv("CHUVAR_API_TOKEN_FILE", "")
		t.Setenv("CHUVAR_API_TOKEN", marker+"\n"+marker)
		got := runGrants(t, "list", "agent-a")
		require.Equal(t, exitNotDone, got.code)
		require.NotContains(t, got.out+got.errOut, marker)
	})
}

func TestParse(t *testing.T) {
	for line, want := range map[string]command{
		"list -- -name": {name: "list", subject: "-name"},
		"list a":        {name: "list", subject: "a"},
	} {
		got, err := parse(strings.Fields(line))
		require.NoError(t, err, line)
		require.Equal(t, want, got, line)
	}
	for _, args := range [][]string{
		{}, {"lst", "a"}, {"list"}, {"list", ""}, {"list", "a", "b"}, {"list", "a", "-all"},
	} {
		f := newFakeAPI(t)
		got := runGrants(t, args...)
		require.Equal(t, exitUsage, got.code, fmt.Sprint(args))
		require.Empty(t, f.requests)
	}
	require.Equal(t, 0, runGrants(t, "help").code)
	require.Equal(t, 0, runGrants(t, "list", "-h").code)
}

func TestLength(t *testing.T) {
	for d, want := range map[time.Duration]string{
		-time.Minute: "under 1m", 59 * time.Second: "under 1m", 61 * time.Second: "1m", 47*time.Hour + 59*time.Minute: "47h 59m", 49 * time.Hour: "2d 1h",
	} {
		require.Equal(t, want, length(d))
	}
}
