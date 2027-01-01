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
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	testToken = "TOKEN-made-up"
	goodCode  = "246810"
)

// serving is held while a fakeAPI handles a request. A client that gave up does not wait for the end of one, so the tests do.
var serving sync.Mutex

// fakeAPI answers as apiserver does for one subject's grants, two to a page.
type fakeAPI struct {
	t      *testing.T
	url    string
	grants []grant // newest first
	used   bool    // goodCode works once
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
	parts := strings.Split(r.URL.Path, "/") // "", api, grants, id, action
	i := slices.IndexFunc(f.grants, func(g grant) bool { return len(parts) == 5 && g.ID == parts[3] })
	switch {
	case r.Method == "POST" && parts[len(parts)-1] == "revoke":
		if r.Header.Get("X-Chuvar-TOTP-Code") != "" {
			f.t.Error("a code was sent along with a revocation, which needs none")
		}
		if i < 0 || f.grants[i].RevokedAt != nil {
			answerError(w, 409, "could not revoke grant — it may not exist or already be revoked")
			return
		}
		f.revoke(i)
		w.WriteHeader(204)
	case r.Method == "POST" && parts[len(parts)-1] == "renew":
		if r.Header.Get("X-Chuvar-TOTP-Code") != goodCode {
			answerError(w, 401, "invalid or expired TOTP code")
			return
		}
		if f.used {
			answerError(w, 401, "this code has been used: wait for the next one, or use a passkey")
			return
		}
		var body renewal
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.TTLSeconds <= 0 {
			answerError(w, 400, "ttl_seconds must be positive")
			return
		}
		if i < 0 || !*f.grants[i].Active || f.grants[i].Depth == "" {
			answerError(w, 409, "could not renew grant — it may not exist, be revoked, or already be expired")
			return
		}
		f.used = true
		f.grants[i].ExpiresAt = in(time.Duration(body.TTLSeconds) * time.Second)
		_ = json.NewEncoder(w).Encode(f.grants[i])
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeAPI) revoke(i int) {
	f.grants[i].RevokedAt, f.grants[i].Active = in(0), new(false)
}

// posts is how many requests could have changed something.
func (f *fakeAPI) posts() (n int) {
	for _, r := range f.requests {
		if strings.HasPrefix(r, "POST") {
			n++
		}
	}
	return n
}

func (f *fakeAPI) state(id string) string {
	for _, g := range f.grants {
		if g.ID == id {
			g.judge(time.Now())
			return g.state
		}
	}
	return "missing"
}

// hangUp ends the connection without an answer.
func hangUp() { panic(http.ErrAbortHandler) }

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

// fakePerson gives one answer, and remembers what was on the screen when asked.
type fakePerson struct {
	away   bool
	answer string
	err    error
	screen *bytes.Buffer
	saw    []string
	hidden bool
	// meanwhile happens while the person thinks.
	meanwhile func()
}

func (p *fakePerson) here() bool { return !p.away }

func (p *fakePerson) ask(_ context.Context, question string, hidden bool) (string, error) {
	p.saw = append(p.saw, p.screen.String()+question)
	p.hidden = hidden
	if p.meanwhile != nil {
		p.meanwhile()
	}
	return p.answer, p.err
}

type result struct {
	code        int
	out, errOut string
}

func runWith(t *testing.T, ctx context.Context, who *fakePerson, args ...string) result {
	t.Helper()
	var out, errOut bytes.Buffer
	who.screen = &errOut
	code := run(ctx, args, who, &out, &errOut)
	serving.Lock()
	defer serving.Unlock()
	// Holds for everything that this program can print.
	for _, secret := range []string{testToken, goodCode} {
		require.NotContains(t, out.String()+errOut.String(), secret)
	}
	return result{code, out.String(), errOut.String()}
}

func runGrants(t *testing.T, who *fakePerson, args ...string) result {
	t.Helper()
	return runWith(t, context.Background(), who, args...)
}

func TestList_ShowsEveryPageAndWhatIsActiveFirst(t *testing.T) {
	endless := activeGrant("g5", "e")
	endless.ExpiresAt = nil
	f := newFakeAPI(t, revokedGrant("g1"), expiredGrant("g2"), activeGrant("g3", "a.b", "c"), revokedGrant("g4"), endless)

	got := runGrants(t, &fakePerson{away: true}, "list", "agent-a")
	require.Equal(t, 0, got.code, got.errOut)
	require.Len(t, f.requests, 6, "two to a page, and everything once more")
	require.Contains(t, got.out, ": 2 active, 1 expired, 2 revoked")
	lines := strings.Split(got.out, "\n")
	require.Regexp(t, `^active +(2h 0m|1h 59m) left, until .* g3 +facts +a\.b, c$`, lines[1])
	require.Regexp(t, `^active +no end +g5 `, lines[2])
	require.Regexp(t, `^revoked +since .* g1 `, lines[3])
	require.Regexp(t, `^expired +since .* g2 `, lines[4])
}

func TestList_WhatEndedJustNowComesAfterWhatIsActive(t *testing.T) {
	justNow := expiredGrant("g1")
	justNow.ExpiresAt = in(-2 * time.Minute)
	newFakeAPI(t, revokedGrant("g0"), justNow, activeGrant("g2", "a"))
	got := runGrants(t, &fakePerson{}, "list", "agent-a")
	require.Regexp(t, `(?s)active [^\n]* g2 .*\nexpired [^\n]* g1 .*\nrevoked [^\n]* g0 `, got.out)
}

func TestList_TimeLeftIsByTheServersClock(t *testing.T) {
	f := newFakeAPI(t, activeGrant("g1", "a"))
	f.first = func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Date", in(-3*time.Hour).UTC().Format(http.TimeFormat))
		return false
	}
	require.Regexp(t, `active +(5h 0m|4h 59m) left`, runGrants(t, &fakePerson{}, "list", "agent-a").out)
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
	got := runGrants(t, &fakePerson{}, "list", "agent-a")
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
			if onLastPage(r) && len(f.grants) == 5 {
				f.grants = append([]grant{activeGrant("n1", "x"), activeGrant("n2", "y"), activeGrant("n3", "z")}, f.grants...)
			}
			return false
		}
		got := runGrants(t, &fakePerson{}, "list", "agent-a")
		require.Equal(t, 0, got.code, got.errOut)
		require.Contains(t, got.out, "8 active")
		for _, id := range []string{"n1", "n2", "n3", "g1", "g5"} {
			require.Equal(t, 1, strings.Count(got.out, " "+id+" "), id)
		}
	})

	t.Run("after everything was revoked", func(t *testing.T) {
		f := newFakeAPI(t, five()...)
		f.first = func(_ http.ResponseWriter, r *http.Request) bool {
			if f.posts() == 5 && onLastPage(r) && len(f.grants) == 5 {
				f.grants = append([]grant{activeGrant("n1", "x")}, f.grants...)
			}
			return false
		}
		got := runGrants(t, &fakePerson{}, "revoke", "agent-a", "-all", "-yes")
		require.Equal(t, exitUnclear, got.code)
		require.Regexp(t, `still has 1 active grant:\n.*\nactive.* n1 `, got.out)
		require.NotContains(t, got.out, "no active grant")
	})

	// created_at is when the transaction began, so one that took long puts its grant below those that were made meanwhile.
	t.Run("further down than the first page", func(t *testing.T) {
		f := newFakeAPI(t, five()...)
		f.first = func(_ http.ResponseWriter, r *http.Request) bool {
			if f.posts() == 5 && onLastPage(r) && len(f.grants) == 5 {
				f.grants = slices.Insert(f.grants, 3, activeGrant("late", "x"))
			}
			return false
		}
		got := runGrants(t, &fakePerson{}, "revoke", "agent-a", "-all", "-yes")
		require.Equal(t, exitUnclear, got.code)
		require.Regexp(t, `still has 1 active grant:\n.*\nactive.* late `, got.out)
		require.NotContains(t, got.out, "no active grant")
	})

	t.Run("without end", func(t *testing.T) {
		for _, args := range [][]string{{"list", "agent-a"}, {"revoke", "agent-a", "-all", "-yes"}} {
			f := newFakeAPI(t, five()...)
			looks := 0
			f.first = func(_ http.ResponseWriter, r *http.Request) bool {
				if r.Method == "GET" && r.URL.Query().Get("cursor") == "" {
					looks++
					// Revoked ones, so that only the changes can be what is wrong.
					id := fmt.Sprint("n", len(f.requests))
					f.grants = append([]grant{revokedGrant(id), revokedGrant(id + "b")}, f.grants...)
				}
				return false
			}
			got := runGrants(t, &fakePerson{}, args...)
			require.Equal(t, exitUnclear, got.code, args)
			require.Contains(t, got.errOut, "kept appearing")
			require.NotContains(t, got.out, "no active grant")
			require.LessOrEqual(t, looks, 20, "ten before revoking and ten after")
		}
	})
}

// What is made while the last pass runs may be behind it already, so the moment that is named is when it began.
func TestGrants_NamesWhenTheLastPassBegan(t *testing.T) {
	for name, c := range map[string]struct {
		takes  time.Duration
		latest time.Duration
	}{
		"at once":     {0, 39 * time.Second},
		"slow answer": {1100 * time.Millisecond, 38 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeAPI(t, revokedGrant("g1"), revokedGrant("g2"), revokedGrant("g3"), revokedGrant("g4"), revokedGrant("g5"))
			base := in(0)
			f.first = func(w http.ResponseWriter, _ *http.Request) bool {
				n := len(f.requests) // three pages, twice
				if n == 4 {
					time.Sleep(c.takes)
				}
				w.Header().Set("Date", base.Add(time.Duration(n)*10*time.Second).UTC().Format(http.TimeFormat))
				return false
			}
			got := runGrants(t, &fakePerson{}, "revoke", "agent-a", "-all")
			require.Equal(t, 0, got.code, got.errOut)
			require.Len(t, f.requests, 6)
			at := namedMoment(t, got.out)
			// Earlier than that only if this machine is slow.
			require.LessOrEqual(t, at.Sub(*base), c.latest)
			require.Greater(t, at.Sub(*base), 30*time.Second)
		})
	}
}

// The date of an answer is from its end. If the second turns while apiserver reads the grants, one that is made right before the turn is
// not in the answer.
func TestGrants_NamesNoMomentThatIsTooLate(t *testing.T) {
	f := newFakeAPI(t, revokedGrant("g1"))
	var asked time.Time
	f.first = func(http.ResponseWriter, *http.Request) bool {
		asked = time.Now()
		time.Sleep(time.Until(asked.Truncate(time.Second).Add(time.Second + 5*time.Millisecond)))
		return false
	}
	got := runGrants(t, &fakePerson{}, "revoke", "agent-a", "-all")
	require.Equal(t, 0, got.code, got.errOut)
	require.Len(t, f.requests, 1)
	at := namedMoment(t, got.out)
	require.False(t, at.After(asked), "%s is after %s", at, asked)
	require.Less(t, asked.Sub(at), 10*time.Second)
}

// A long read has two times: the list covers what was made before its last pass began, but "left" counts from the last answer.
func TestGrants_TimeLeftIsFromTheEndOfALongRead(t *testing.T) {
	for name, c := range map[string]struct {
		args   []string
		screen string // what is there when the person is asked
		out    string
		covers bool
	}{
		"list": {[]string{"list", "agent-a"}, "", `active +1h 0m left`, true},
		"renew": {[]string{"renew", "agent-a", "g3", "-for", "30m"}, `now +1h 0m left(?s:.*)EARLIER(?s:.*)until about UNTIL`,
			`this grant was active: 1h 0m left`, false},
		"revoke -all":      {[]string{"revoke", "agent-a", "-all"}, `active +1h 0m left`, "", false},
		"revoke -all -yes": {[]string{"revoke", "agent-a", "-all", "-yes"}, "", `no active grant when this last looked`, true},
		"revoke":           {[]string{"revoke", "agent-a", "g5"}, "", `still has 1 active grant:\n.*\nactive +1h 0m left`, false},
	} {
		t.Run(name, func(t *testing.T) {
			base := in(0)
			g := activeGrant("g3", "a")
			g.ExpiresAt = new(base.Add(2 * time.Hour))
			f := newFakeAPI(t, revokedGrant("g1"), revokedGrant("g2"), g, revokedGrant("g4"), expiredGrant("g5"))
			gets := 0
			f.first = func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/renew") {
					hangUp()
				}
				if r.Method == "GET" {
					// Three pages, twice, ten minutes each. The last answer is from an hour after base.
					w.Header().Set("Date", base.Add(time.Duration(gets%6+1)*10*time.Minute).UTC().Format(http.TimeFormat))
					gets++
				}
				return false
			}
			who := &fakePerson{}
			if name == "renew" {
				who.answer = goodCode
			}
			got := runGrants(t, who, c.args...)
			require.Zero(t, gets%6)
			if c.screen != "" {
				require.Len(t, who.saw, 1)
				require.Regexp(t, strings.ReplaceAll(c.screen, "UNTIL", regexp.QuoteMeta(clock(base.Add(90*time.Minute)))), who.saw[0])
			}
			require.Regexp(t, c.out, got.out)
			if c.covers {
				at := namedMoment(t, got.out).Sub(*base)
				require.Less(t, at, 40*time.Minute, "the last pass began there")
				require.Greater(t, at, 39*time.Minute)
			}
		})
	}
}

// namedMoment returns the last time of day in the output that has seconds.
func namedMoment(t *testing.T, out string) time.Time {
	t.Helper()
	named := regexp.MustCompile(`\d{4}-\d\d-\d\d \d\d:\d\d:\d\d`).FindAllString(out, -1)
	require.NotEmpty(t, named, out)
	at, err := time.ParseInLocation(time.DateTime, named[len(named)-1], time.Local)
	require.NoError(t, err)
	return at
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
			got := runGrants(t, &fakePerson{}, "list", "agent-a")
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
			f.first = func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method == "POST" {
					w.WriteHeader(204)
				} else {
					_, _ = io.WriteString(w, `{"items":[{"id":"g1","subject":"agent-a","scopes":["a"],"depth":"facts","created_at":"2027-01-01T00:00:00Z",`+fields+`}]}`)
				}
				return true
			}
			got := runGrants(t, &fakePerson{}, "list", "agent-a")
			require.Equal(t, exitUnclear, got.code)
			require.Regexp(t, `(?m)^unclear .* g1 `, got.out)
			require.Contains(t, got.errOut, "does not say")

			for _, args := range [][]string{{"revoke", "agent-a", "-all", "-yes"}, {"revoke", "agent-a", "g1"}} {
				before := f.posts()
				got = runGrants(t, &fakePerson{}, args...)
				require.Equal(t, exitUnclear, got.code, args)
				require.Equal(t, 1, f.posts()-before, "it may work, so it has to go")
				require.Contains(t, got.out, "UNCLEAR  g1")
				require.NotContains(t, got.out, "no active grant")
			}

			who := &fakePerson{answer: goodCode}
			got = runGrants(t, who, "renew", "agent-a", "g1", "-for", "1h")
			require.Equal(t, exitNotDone, got.code)
			require.Contains(t, got.errOut, "nothing was renewed: apiserver does not say")
			require.Empty(t, who.saw)
		})
	}
}

func TestList_ASubjectWithoutGrants(t *testing.T) {
	f := newFakeAPI(t)
	got := runGrants(t, &fakePerson{}, "list", "agent-x")
	require.Len(t, f.requests, 1, "nothing can have come in between the pages of a single one")
	require.Equal(t, 0, got.code)
	require.Contains(t, got.out, "never had one")
}

// Whatever list accepts, revoke -all may act on.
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
			got := runGrants(t, &fakePerson{}, "revoke", "agent-a", "-all", "-yes")
			require.Equal(t, exitNotDone, got.code)
			require.Contains(t, got.errOut, "no usable answer")
			require.Zero(t, f.posts())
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
	require.Equal(t, 0, runGrants(t, &fakePerson{}, "list", odd).code)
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
	check(runGrants(t, &fakePerson{}, "list", evil))
	who := &fakePerson{}
	check(runGrants(t, who, "renew", evil, "g1", "-for", "1h"))
	require.NotRegexp(t, "[\x1b\u009b\u202e\r]", who.saw[0])
	who = &fakePerson{}
	check(runGrants(t, who, "revoke", evil, "-all"))
	require.NotRegexp(t, "[\x1b\u009b\u202e\r]", who.saw[0])
	f.first = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == "POST" {
			answerError(w, 500, evil)
		}
		return r.Method == "POST"
	}
	check(runGrants(t, &fakePerson{}, "revoke", evil, "g1"))
	check(runGrants(t, &fakePerson{}, "revoke", evil, "-all", "-yes"))
	check(runGrants(t, &fakePerson{answer: goodCode}, "renew", evil, "g1", "-for", "1h"))
}

func TestRenew_ShowsTheGrantBeforeItAsksForTheCode(t *testing.T) {
	f := newFakeAPI(t, activeGrant("g1", "other"), activeGrant("g2", "mail.read", "notes"))
	who := &fakePerson{answer: "246 810"} // as the apps show it
	got := runGrants(t, who, "renew", "agent-a", "g2", "-for", "8h")
	require.Equal(t, 0, got.code, got.errOut)
	require.Len(t, who.saw, 1)
	require.True(t, who.hidden)
	for _, want := range []string{"agent-a", "g2", "2: mail.read, notes", "facts", "left, until"} {
		require.Contains(t, who.saw[0], want)
	}
	// Fifty long scopes can push everything above them off the screen.
	lines := strings.Split(who.saw[0], "\n")
	require.Regexp(t, `^agent-a gets the 2 scopes above for 8h 0m from when you type the code, until about 20..-`, lines[len(lines)-2])
	require.NotContains(t, who.saw[0], "EARLIER")
	require.Contains(t, got.out, "Renewed: g2 of agent-a, until ")
	require.WithinDuration(t, time.Now().Add(8*time.Hour), *f.grants[1].ExpiresAt, time.Minute)
	require.WithinDuration(t, time.Now().Add(2*time.Hour), *f.grants[0].ExpiresAt, time.Minute)
}

func TestRenew_SaysWhenItTakesTimeAway(t *testing.T) {
	endless := activeGrant("g2", "b")
	endless.ExpiresAt = nil
	newFakeAPI(t, activeGrant("g1", "a"), endless)
	who := &fakePerson{}
	runGrants(t, who, "renew", "agent-a", "g1", "-for", "1h")
	require.Contains(t, who.saw[0], "EARLIER")
	require.Contains(t, who.saw[0], "gets the 1 scope above for 1h 0m")
	who = &fakePerson{}
	runGrants(t, who, "renew", "agent-a", "g2", "-for", "1h")
	require.Contains(t, who.saw[0], "no end")
}

// The warning goes by apiserver's clock. Its date has no fractions, so a second proves nothing.
func TestRenew_WarnsOnlyOfAnEarlierEnd(t *testing.T) {
	for name, c := range map[string]struct {
		left  time.Duration
		warns bool
	}{
		"ends before":             {30 * time.Minute, false},
		"ends at the same moment": {time.Hour, false},
		"ends in the next second": {time.Hour + time.Second, false},
		"ends two seconds later":  {time.Hour + 2*time.Second, true},
		"ends clearly later":      {2 * time.Hour, true},
	} {
		t.Run(name, func(t *testing.T) {
			now := in(0)
			g := activeGrant("g1", "a")
			g.ExpiresAt = new(now.Add(c.left))
			f := newFakeAPI(t, g)
			f.first = func(w http.ResponseWriter, _ *http.Request) bool {
				w.Header().Set("Date", now.UTC().Format(http.TimeFormat))
				return false
			}
			who := &fakePerson{}
			runGrants(t, who, "renew", "agent-a", "g1", "-for", "1h")
			require.Len(t, who.saw, 1)
			require.Equal(t, c.warns, strings.Contains(who.saw[0], "EARLIER"), who.saw[0])
			require.Contains(t, who.saw[0], "until about "+clock(now.Add(time.Hour)))
		})
	}
}

func TestRenew_WithoutAPersonNothingIsSent(t *testing.T) {
	f := newFakeAPI(t, activeGrant("g1", "a"))
	got := runGrants(t, &fakePerson{away: true, answer: goodCode}, "renew", "agent-a", "g1", "-for", "8h")
	require.Equal(t, exitUsage, got.code)
	require.Contains(t, got.errOut, "at a terminal")
	require.Empty(t, f.requests)
}

func TestRenew_WithoutACodeNothingIsSent(t *testing.T) {
	for name, who := range map[string]*fakePerson{
		"only Enter":       {},
		"the end of input": {err: io.EOF},
		"Ctrl-C":           {err: errStopped},
		"five digits":      {answer: "24681"},
		"not digits":       {answer: "yes!!!"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeAPI(t, activeGrant("g1", "a"))
			got := runGrants(t, who, "renew", "agent-a", "g1", "-for", "8h")
			require.Equal(t, exitNotDone, got.code)
			require.Contains(t, got.errOut, "nothing was renewed")
			require.Equal(t, who.answer != "", strings.Contains(got.errOut, "six digits"), "whoever typed nothing made no mistake")
			require.Len(t, who.saw, 1)
			require.Zero(t, f.posts())
		})
	}
}

func TestRenew_AsksForNoCodeThatCannotHelp(t *testing.T) {
	capability := activeGrant("g4", "git.sign:example.com/x")
	capability.Depth = ""
	f := newFakeAPI(t, revokedGrant("g1"), expiredGrant("g2"), capability)
	for id, says := range map[string]string{"g1": "is revoked", "g2": "is expired", "g3": "no grant with this id", "g4": "not for memories"} {
		who := &fakePerson{answer: goodCode}
		got := runGrants(t, who, "renew", "agent-a", id, "-for", "8h")
		require.Equal(t, exitNotDone, got.code)
		require.Contains(t, got.errOut, says)
		require.Empty(t, who.saw)
	}
	require.Zero(t, f.posts())
}

// Each wrong code counts against the device, and someone who guesses gets no help here.
func TestRenew_TriesACodeOnce(t *testing.T) {
	f := newFakeAPI(t, activeGrant("g1", "a"))
	for answer, says := range map[string]string{"111111": "invalid or expired", goodCode: "has been used"} {
		f.used = true
		before := f.posts()
		who := &fakePerson{answer: answer}
		got := runGrants(t, who, "renew", "agent-a", "g1", "-for", "8h")
		require.Equal(t, exitRefused, got.code)
		require.Contains(t, got.errOut, says)
		require.Contains(t, got.errOut, "nothing was renewed")
		require.Len(t, who.saw, 1)
		require.Equal(t, 1, f.posts()-before)
	}
}

// Nothing was sent, so it is clear that nothing was renewed, whatever is wrong with the list.
func TestRenew_WithAListThatNeverSettles(t *testing.T) {
	f := newFakeAPI(t, activeGrant("g1", "a"), activeGrant("g2", "b"), activeGrant("g3", "c"))
	f.first = func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("cursor") == "" {
			f.grants = append([]grant{activeGrant(fmt.Sprint("n", len(f.requests)), "x")}, f.grants...)
		}
		return false
	}
	who := &fakePerson{answer: goodCode}
	got := runGrants(t, who, "renew", "agent-a", "g1", "-for", "8h")
	require.Equal(t, exitNotDone, got.code)
	require.Contains(t, got.errOut, "nothing was renewed: new grants kept appearing")
	require.Empty(t, who.saw)
	require.Zero(t, f.posts())
}

func TestRenew_SaysWhatIsTrueWhenItDidNotWork(t *testing.T) {
	t.Run("no answer, but carried out", func(t *testing.T) {
		f := newFakeAPI(t, activeGrant("g1", "a"))
		f.first = func(_ http.ResponseWriter, r *http.Request) bool {
			if r.Method == "POST" {
				f.grants[0].ExpiresAt = in(8 * time.Hour)
				hangUp()
			}
			return false
		}
		got := runGrants(t, &fakePerson{answer: goodCode}, "renew", "agent-a", "g1", "-for", "8h")
		require.Equal(t, exitUnclear, got.code)
		require.Contains(t, got.errOut, "not clear")
		require.Regexp(t, `this grant was active: (8h 0m|7h 59m) left`, got.out)
		require.Equal(t, 1, f.posts(), "the code may be used up, so it is not sent again")
	})
	t.Run("Ctrl-C while the answer is awaited", func(t *testing.T) {
		f := newFakeAPI(t, activeGrant("g1", "a"))
		ctx, cancel := context.WithCancel(context.Background())
		f.first = func(_ http.ResponseWriter, r *http.Request) bool {
			if r.Method == "POST" {
				_, _ = io.Copy(io.Discard, r.Body) // only then does the server notice that the client is gone
				cancel()
				<-r.Context().Done()
				hangUp()
			}
			return false
		}
		got := runWith(t, ctx, &fakePerson{answer: goodCode}, "renew", "agent-a", "g1", "-for", "8h")
		require.Equal(t, exitUnclear, got.code)
		require.Contains(t, got.out, "this grant was active")
	})
	t.Run("an answer that says nothing", func(t *testing.T) {
		f := newFakeAPI(t, activeGrant("g1", "a"))
		f.first = func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method == "POST" {
				_, _ = io.WriteString(w, "{}")
			}
			return r.Method == "POST"
		}
		got := runGrants(t, &fakePerson{answer: goodCode}, "renew", "agent-a", "g1", "-for", "8h")
		require.Equal(t, exitUnclear, got.code)
		require.NotContains(t, got.out, "Renewed")
	})
	t.Run("revoked while the person looked for the code", func(t *testing.T) {
		f := newFakeAPI(t, activeGrant("g1", "a"))
		got := runGrants(t, &fakePerson{answer: goodCode, meanwhile: func() { f.revoke(0) }}, "renew", "agent-a", "g1", "-for", "8h")
		require.Equal(t, exitNotDone, got.code)
		require.Contains(t, got.out, "this grant was revoked")
	})
}

func TestRevokeOne(t *testing.T) {
	f := newFakeAPI(t, activeGrant("g1", "a"), activeGrant("g2", "b"), activeGrant("g3", "c"))
	who := &fakePerson{away: true}
	got := runGrants(t, who, "revoke", "agent-a", "g3")
	require.Equal(t, 0, got.code, got.errOut)
	require.Equal(t, "revoked", f.state("g3"))
	require.Equal(t, 1, f.posts())
	require.Contains(t, got.out, "revoked  g3  c")
	require.Contains(t, got.out, "still has 2 active grants", "another grant may cover the same")

	got = runGrants(t, who, "revoke", "agent-a", "g3")
	require.Equal(t, 0, got.code, "safe to repeat")
	require.Contains(t, got.out, "Already revoked")
	require.Equal(t, 1, f.posts())

	got = runGrants(t, who, "revoke", "agent-a", "g9")
	require.Equal(t, exitNotDone, got.code)
	require.Equal(t, 1, f.posts())
	require.Empty(t, who.saw)
}

func TestRevokeOne_StillActive(t *testing.T) {
	f := newFakeAPI(t, activeGrant("g1", "a"))
	f.first = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == "POST" {
			answerError(w, 409, "could not revoke grant")
		}
		return r.Method == "POST"
	}
	got := runGrants(t, &fakePerson{}, "revoke", "agent-a", "g1")
	require.Equal(t, exitUnclear, got.code)
	require.Contains(t, got.out, "STILL ACTIVE  g1  a: apiserver says: could not revoke grant")
}

func TestRevokeAll(t *testing.T) {
	f := newFakeAPI(t, activeGrant("g1", "a"), revokedGrant("g2"), activeGrant("g3", "c"), expiredGrant("g4"), activeGrant("g5", "e"))
	who := &fakePerson{answer: "yes"}
	got := runGrants(t, who, "revoke", "agent-a", "-all")
	require.Equal(t, 0, got.code, got.errOut)
	require.Len(t, who.saw, 1)
	require.Contains(t, who.saw[0], "Revoke 3 active grants of agent-a?")
	require.Regexp(t, `g1 +facts +a\n.*g3 +facts +c\n.*g5 +facts +e\n`, who.saw[0])
	require.NotContains(t, who.saw[0], "g2")
	require.Equal(t, 3, f.posts())
	for _, id := range []string{"g1", "g3", "g5"} {
		require.Equal(t, "revoked", f.state(id))
	}
	require.Regexp(t, `agent-a had no active grant when this last looked. That covers every grant made until 20..-..-.. ..:..:.. `, got.out)

	got = runGrants(t, who, "revoke", "agent-a", "-all")
	require.Equal(t, 0, got.code, "safe to repeat")
	require.Len(t, who.saw, 1)
	require.Equal(t, 3, f.posts())
}

func TestRevokeAll_Question(t *testing.T) {
	for _, answer := range []string{"", "n", "yess"} {
		f := newFakeAPI(t, activeGrant("g1", "a"))
		got := runGrants(t, &fakePerson{answer: answer}, "revoke", "agent-a", "-all")
		require.Equal(t, exitNotDone, got.code)
		require.Contains(t, got.errOut, "nothing was revoked")
		require.Zero(t, f.posts())
	}

	f := newFakeAPI(t, activeGrant("g1", "a"))
	got := runGrants(t, &fakePerson{away: true, answer: "yes"}, "revoke", "agent-a", "-all")
	require.Equal(t, exitUsage, got.code)
	require.Contains(t, got.errOut, "-yes")
	require.Empty(t, f.requests)

	who := &fakePerson{away: true}
	got = runGrants(t, who, "revoke", "-yes", "agent-a", "-all")
	require.Equal(t, 0, got.code, got.errOut)
	require.Empty(t, who.saw)
	require.Equal(t, "revoked", f.state("g1"))
}

// A wrong name must not look like an agent that has been dealt with.
func TestRevokeAll_ASubjectWithoutGrants(t *testing.T) {
	newFakeAPI(t)
	got := runGrants(t, &fakePerson{}, "revoke", "agent-x", "-all", "-yes")
	require.Equal(t, exitNotDone, got.code)
	require.Contains(t, got.errOut, "Is the name right?")
}

func TestRevokeAll_SaysWhatIsStillActive(t *testing.T) {
	four := func() []grant {
		return []grant{activeGrant("g1", "a"), activeGrant("g2", "b"), activeGrant("g3", "c"), activeGrant("g4", "d")}
	}
	isRevoke := func(r *http.Request, ids ...string) bool {
		return r.Method == "POST" && slices.ContainsFunc(ids, func(id string) bool { return strings.Contains(r.URL.Path, "/"+id+"/") })
	}

	t.Run("one fails", func(t *testing.T) {
		f := newFakeAPI(t, four()...)
		f.first = func(w http.ResponseWriter, r *http.Request) bool {
			if isRevoke(r, "g2") {
				answerError(w, 409, "could not revoke grant")
				return true
			}
			return false
		}
		got := runGrants(t, &fakePerson{}, "revoke", "agent-a", "-all", "-yes")
		require.Equal(t, exitUnclear, got.code)
		require.Contains(t, got.out, "STILL ACTIVE  g2  b: apiserver says: could not revoke grant")
		require.Contains(t, got.out, "agent-a still has 1 active grant:")
		require.Equal(t, "revoked", f.state("g4"), "the others are not left out")
		require.Contains(t, got.errOut, "may still have access")
	})

	// Postgres decides whether a grant still works, by its own clock.
	t.Run("one that is over only just now", func(t *testing.T) {
		now := expiredGrant("g2")
		now.ExpiresAt = in(-time.Minute)
		f := newFakeAPI(t, expiredGrant("g1"), now)
		got := runGrants(t, &fakePerson{}, "revoke", "agent-a", "-all", "-yes")
		require.Equal(t, 0, got.code, got.errOut)
		require.Equal(t, 1, f.posts())
		require.Equal(t, "revoked", f.state("g2"))

		f = newFakeAPI(t, expiredGrant("g1"), now)
		f.first = func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method == "POST" {
				answerError(w, 409, "could not revoke grant")
			}
			return r.Method == "POST"
		}
		got = runGrants(t, &fakePerson{}, "revoke", "agent-a", "-all", "-yes")
		require.Equal(t, exitUnclear, got.code)
		require.Contains(t, got.out, "still has 1 grant that may work")
	})

	t.Run("apiserver claims what is not so", func(t *testing.T) {
		f := newFakeAPI(t, four()...)
		f.first = func(w http.ResponseWriter, r *http.Request) bool {
			if isRevoke(r, "g2") {
				w.WriteHeader(204)
				return true
			}
			return false
		}
		got := runGrants(t, &fakePerson{}, "revoke", "agent-a", "-all", "-yes")
		require.Equal(t, exitUnclear, got.code)
		require.Contains(t, got.out, "STILL ACTIVE  g2")
	})

	t.Run("a new grant meanwhile", func(t *testing.T) {
		f := newFakeAPI(t, four()...)
		who := &fakePerson{answer: "yes", meanwhile: func() { f.grants = append([]grant{activeGrant("g0", "new")}, f.grants...) }}
		got := runGrants(t, who, "revoke", "agent-a", "-all")
		require.Equal(t, exitUnclear, got.code)
		require.Regexp(t, `still has 1 active grant:\n.*\nactive.*g0 +facts +new`, got.out)
		require.Equal(t, "active", f.state("g0"), "nobody agreed to this one")
	})

	t.Run("someone else was faster", func(t *testing.T) {
		f := newFakeAPI(t, four()...)
		got := runGrants(t, &fakePerson{answer: "y", meanwhile: func() { f.revoke(1) }}, "revoke", "agent-a", "-all")
		require.Equal(t, 0, got.code, got.errOut)
		require.Contains(t, got.out, "revoked  g2  b")
	})

	t.Run("no answer, but carried out", func(t *testing.T) {
		f := newFakeAPI(t, four()...)
		f.first = func(_ http.ResponseWriter, r *http.Request) bool {
			if isRevoke(r, "g2") {
				f.revoke(1)
				hangUp()
			}
			return false
		}
		got := runGrants(t, &fakePerson{}, "revoke", "agent-a", "-all", "-yes")
		require.Equal(t, 0, got.code, got.errOut)
	})

	t.Run("the server goes down", func(t *testing.T) {
		f := newFakeAPI(t, four()...)
		down := false
		f.first = func(_ http.ResponseWriter, r *http.Request) bool {
			if down = down || isRevoke(r, "g2"); down {
				hangUp()
			}
			return false
		}
		got := runGrants(t, &fakePerson{}, "revoke", "agent-a", "-all", "-yes")
		require.Equal(t, exitUnclear, got.code)
		require.Contains(t, got.out, "revoked  g1  a")
		require.Contains(t, got.out, "NOT KNOWN  g2  b: no usable answer")
		require.Contains(t, got.out, "NOT KNOWN  g4  d: not tried any more")
		require.Contains(t, got.errOut, "may still have access")
		require.Equal(t, 3, f.posts(), "two in a row without an answer are enough")
	})

	t.Run("the token stops working", func(t *testing.T) {
		f := newFakeAPI(t, four()...)
		f.first = func(w http.ResponseWriter, r *http.Request) bool {
			if f.posts() >= 2 {
				answerError(w, 401, "unauthorized")
				return true
			}
			return false
		}
		got := runGrants(t, &fakePerson{}, "revoke", "agent-a", "-all", "-yes")
		require.Equal(t, exitUnclear, got.code, "some may be active, which matters more than why")
		require.Equal(t, 2, f.posts())
	})

	t.Run("Ctrl-C", func(t *testing.T) {
		f := newFakeAPI(t, four()...)
		ctx, cancel := context.WithCancel(context.Background())
		f.first = func(_ http.ResponseWriter, r *http.Request) bool {
			if isRevoke(r, "g2") {
				cancel()
				<-r.Context().Done()
				hangUp()
			}
			return false
		}
		got := runWith(t, ctx, &fakePerson{}, "revoke", "agent-a", "-all", "-yes")
		require.Equal(t, exitUnclear, got.code)
		require.Equal(t, 2, f.posts())
		require.Contains(t, got.out, "revoked  g1  a")
		require.Contains(t, got.out, "STILL ACTIVE  g3  c: not tried any more")
	})

	t.Run("only part of the list can be read", func(t *testing.T) {
		f := newFakeAPI(t, four()...)
		f.first = func(w http.ResponseWriter, r *http.Request) bool {
			if f.posts() == 0 && r.URL.Query().Get("cursor") != "" {
				answerError(w, 500, "could not list grants")
				return true
			}
			return false
		}
		got := runGrants(t, &fakePerson{}, "revoke", "agent-a", "-all", "-yes")
		require.Equal(t, exitUnclear, got.code)
		require.Contains(t, got.errOut, "NOT ALL of agent-a's grants could be read")
		require.Contains(t, got.errOut, "This goes on with 2 active grants.")
		require.Equal(t, "revoked", f.state("g2"))
		require.Contains(t, got.out, "still has 2 active grants")
	})

	t.Run("one is missing from the list afterwards", func(t *testing.T) {
		f := newFakeAPI(t, activeGrant("g1", "a"))
		f.first = func(w http.ResponseWriter, r *http.Request) bool {
			if isRevoke(r, "g1") {
				f.grants = nil
				w.WriteHeader(204)
				return true
			}
			return false
		}
		got := runGrants(t, &fakePerson{}, "revoke", "agent-a", "-all", "-yes")
		require.Equal(t, exitUnclear, got.code)
		require.Contains(t, got.out, "NOT KNOWN  g1")
		require.NotContains(t, got.out, "no active grant")
	})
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
		got := runGrants(t, &fakePerson{}, "list", "agent-a")
		require.Equal(t, exitNotDone, got.code)
		require.Contains(t, got.errOut, "no answer from "+f.url+" within 50ms")
	})
	t.Run("down", func(t *testing.T) {
		t.Setenv("CHUVAR_API_BASE_URL", "http://127.0.0.1:1")
		got := runGrants(t, &fakePerson{}, "revoke", "agent-a", "-all", "-yes")
		require.Equal(t, exitNotDone, got.code)
		require.Contains(t, got.errOut, "nothing was revoked: no usable answer from http://127.0.0.1:1")
	})
}

func TestToken_Refused(t *testing.T) {
	newFakeAPI(t, activeGrant("g1", "a"))
	t.Setenv("CHUVAR_API_TOKEN", "another")
	for _, args := range [][]string{{"list", "agent-a"}, {"revoke", "agent-a", "g1"}, {"revoke", "agent-a", "-all"}, {"renew", "agent-a", "g1", "-for", "1h"}} {
		got := runGrants(t, &fakePerson{}, args...)
		require.Equal(t, exitRefused, got.code, args)
		require.Contains(t, got.errOut, "unauthorized")
	}
}

// The token and the code are for the address that the person configured.
func TestClient_FollowsNoRedirect(t *testing.T) {
	reached := false
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	t.Cleanup(elsewhere.Close)
	f := newFakeAPI(t, activeGrant("g1", "a"))
	f.first = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == "POST" {
			http.Redirect(w, r, elsewhere.URL+r.URL.Path, http.StatusTemporaryRedirect)
		}
		return r.Method == "POST"
	}
	got := runGrants(t, &fakePerson{answer: goodCode}, "renew", "agent-a", "g1", "-for", "1h")
	require.Equal(t, exitUnclear, got.code)
	require.Contains(t, got.errOut, "status 307")
	require.False(t, reached)
}

// Over plain http everyone on the way could read the token and the code.
func TestClient_PlainHTTPOnlyToThisMachine(t *testing.T) {
	for _, address := range []string{"http://localhost:8080", "http://LocalHost", "http://127.0.0.1:8080/chuvar", "http://127.8.9.10", "http://[::1]:8080",
		"https://chuvar.example", "https://192.168.1.5:8443"} {
		_, err := newClient(address, testToken)
		require.NoError(t, err, address)
	}
	for _, address := range []string{"http://chuvar.example:8080", "http://192.168.1.5:8080", "http://[fe80::1]:8080", "http://0.0.0.0:8080", "http://[::]:8080",
		"http://localhost.example", "http://127.0.0.1.example", "HTTP://chuvar.example"} {
		f := newFakeAPI(t, activeGrant("g1", "a"))
		t.Setenv("CHUVAR_API_BASE_URL", address)
		for _, args := range [][]string{{"list", "agent-a"}, {"revoke", "agent-a", "-all", "-yes"}, {"renew", "agent-a", "g1", "-for", "1h"}} {
			who := &fakePerson{answer: goodCode}
			got := runGrants(t, who, args...)
			require.Equal(t, exitUsage, got.code, address)
			require.Contains(t, got.errOut, "CHUVAR_API_BASE_URL has to start with https://")
			require.NotContains(t, got.errOut, strings.TrimPrefix(strings.ToLower(address), "http://"))
			require.Empty(t, who.saw)
		}
		require.Empty(t, f.requests)
	}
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

// The environment must not decide through whom the token and the code go.
func TestMain_UsesNoProxy(t *testing.T) {
	var reached atomic.Bool
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Store(true) }))
	t.Cleanup(proxy.Close)
	newFakeAPI(t)
	cmd, _ := runMain(t, []string{"HTTPS_PROXY=" + proxy.URL, "https_proxy=" + proxy.URL, "NO_PROXY=", "no_proxy=",
		"CHUVAR_API_BASE_URL=https://chuvar.invalid"}, "list", "agent-a")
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
	require.Equal(t, 0, runGrants(t, &fakePerson{}, "list", "agent-a").code)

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
			got := runGrants(t, &fakePerson{}, "list", "agent-a")
			require.Equal(t, exitUsage, got.code)
			require.Contains(t, got.errOut, c.says)
			require.NotContains(t, strings.ToUpper(got.out+got.errOut), marker)
		})
	}
	t.Run("a line break in the token", func(t *testing.T) {
		t.Setenv("CHUVAR_API_TOKEN_FILE", "")
		t.Setenv("CHUVAR_API_TOKEN", marker+"\n"+marker)
		got := runGrants(t, &fakePerson{}, "list", "agent-a")
		require.Equal(t, exitNotDone, got.code)
		require.NotContains(t, got.out+got.errOut, marker)
	})
}

func TestParse(t *testing.T) {
	for line, want := range map[string]command{
		"list a":               {name: "list", subject: "a"},
		"renew a g -for 90m":   {name: "renew", subject: "a", grant: "g", ttl: 90 * time.Minute},
		"renew -for 90m a g":   {name: "renew", subject: "a", grant: "g", ttl: 90 * time.Minute},
		"renew a g -for 8760h": {name: "renew", subject: "a", grant: "g", ttl: 365 * 24 * time.Hour},
		"renew a -for 90m g":   {name: "renew", subject: "a", grant: "g", ttl: 90 * time.Minute},
		"revoke a g":           {name: "revoke", subject: "a", grant: "g"},
		"revoke a -all":        {name: "revoke", subject: "a", all: true},
		"revoke -all a -yes":   {name: "revoke", subject: "a", all: true, yes: true},
		"revoke -all -- -name": {name: "revoke", subject: "-name", all: true},
	} {
		got, err := parse(strings.Fields(line))
		require.NoError(t, err, line)
		require.Equal(t, want, got, line)
	}
	for _, args := range [][]string{
		{}, {"lst", "a"}, {"list"}, {"list", ""}, {"list", "a", "b"}, {"list", "a", "-all"},
		{"revoke", "a"}, {"revoke", "a", ""}, {"revoke", "", "-all"}, {"revoke", "", "g"}, {"revoke", "-all"}, {"revoke", "a", "g", "-all"},
		{"renew", "a", "g"}, {"renew", "a", "-for", "1h"}, {"renew", "a", "g", "-for", "0s"}, {"renew", "a", "g", "-for", "-1h"},
		{"renew", "a", "g", "-for", "1500ms"}, {"renew", "a", "g", "-for", "8761h"}, {"renew", "a", "g", "-for", "1h", "-yes"}, {"renew", "a", "g", "-for", "1h", "-all"},
		{"renew", "a", "g", goodCode, "-for", "1h"},
	} {
		f := newFakeAPI(t)
		got := runGrants(t, &fakePerson{}, args...) // also checks that a code is not repeated
		require.Equal(t, exitUsage, got.code, fmt.Sprint(args))
		require.Empty(t, f.requests)
	}
	require.Contains(t, runGrants(t, &fakePerson{}, "revoke", "a", "g", "-all").errOut, "leave out the grant's id, or -all")
	require.Equal(t, 0, runGrants(t, &fakePerson{}, "help").code)
	require.Equal(t, 0, runGrants(t, &fakePerson{}, "revoke", "-h").code)
}

func TestLength(t *testing.T) {
	for d, want := range map[time.Duration]string{
		-time.Minute: "under 1m", 59 * time.Second: "under 1m", 61 * time.Second: "1m", 47*time.Hour + 59*time.Minute: "47h 59m", 49 * time.Hour: "2d 1h",
	} {
		require.Equal(t, want, length(d))
	}
}
