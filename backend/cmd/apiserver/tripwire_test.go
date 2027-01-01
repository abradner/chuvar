package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/abradner/chuvar/backend/internal/custody"
	"github.com/abradner/chuvar/backend/internal/db"
	"github.com/abradner/chuvar/backend/internal/store"
)

// stoppable is a tripwire that says what it would have exited with.
func stoppable() (*tripwire, chan int) {
	codes := make(chan int, 10)
	w := newTripwire(func(code int) { codes <- code })
	w.hold = func() {} // the test can still be interrupted
	return w, codes
}

func exitCode(t *testing.T, codes chan int) int {
	t.Helper()
	select {
	case code := <-codes:
		return code
	case <-time.After(10 * time.Second):
		t.Fatal("it does not end")
		return 0
	}
}

func TestTripwire_WhatHappensInWhichOrder(t *testing.T) {
	for _, recordFails := range []bool{false, true} {
		w, codes := stoppable()
		var mu sync.Mutex
		var did []string
		note := func(what string) {
			mu.Lock()
			defer mu.Unlock()
			did = append(did, what)
		}
		w.trip("refused_query", "too early")
		w.onStop(func() { note("keys") })
		w.onStop(func() { note("listeners") })
		w.arm(func(_ context.Context, signal, detail string) (string, error) {
			note("record " + signal + " " + detail)
			// What is opened while it stops goes at once.
			w.onStop(func() { note("late key") })
			if recordFails {
				return "", errors.New("no")
			}
			return "id", nil
		})
		w.trip("refused_query", "first")
		w.trip("refused_query", "second")
		want := exitTripped
		if recordFails {
			want = exitNotRecorded
		}
		if code := exitCode(t, codes); code != want {
			t.Errorf("exit code = %d, want %d", code, want)
		}
		if got := strings.Join(did, ", "); got != "keys, listeners, record refused_query first, late key" {
			t.Errorf("did: %s", got)
		}
		w.trip("refused_query", "too late")
		if len(did) != 4 || len(codes) != 0 {
			t.Errorf("after the exit it did: %v", did)
		}
	}

	// Once the exit code is settled, not even an attack can change it, and then the log has to say so.
	w, codes := stoppable()
	w.arm(func(context.Context, string, string) (string, error) { return "id", nil })
	w.stop(reason{err: errors.New("no")})
	if code := exitCode(t, codes); code != exitError {
		t.Errorf("exit code = %d, want %d", code, exitError)
	}
	if w.take(reason{signal: "refused_query"}) {
		t.Error("a trip after the end counts, but nothing deals with it")
	}
}

func appPool(t *testing.T) (owner *pgxpool.Pool, appURL string) {
	t.Helper()
	testStore(t)
	ctx := context.Background()
	owner, err := db.Open(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatalf("db.Open() error = %v", err)
	}
	t.Cleanup(owner.Close)
	const password = "test-only-not-a-deployment-credential"
	exec := func(sql string) {
		if _, err := owner.Exec(ctx, sql); err != nil {
			t.Errorf("%s: %v", sql, err)
		}
	}
	exec(`DELETE FROM tripwire_events`)
	exec(`ALTER ROLE chuvar_app LOGIN PASSWORD '` + password + `'`)
	t.Cleanup(func() {
		exec(`ALTER ROLE chuvar_app NOLOGIN PASSWORD NULL`)
		exec(`DELETE FROM tripwire_events`)
	})
	u, err := url.Parse(os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal("DATABASE_URL is not a URL")
	}
	u.User = url.UserPassword("chuvar_app", password)
	return owner, u.String()
}

func openEvents(t *testing.T, owner *pgxpool.Pool) (signals string) {
	t.Helper()
	if err := owner.QueryRow(context.Background(), `SELECT coalesce(string_agg(signal || ' ' || detail, ', ' ORDER BY id), '') FROM tripwire_events WHERE acknowledged_at IS NULL`).Scan(&signals); err != nil {
		t.Fatalf("reading the events: %v", err)
	}
	return signals
}

// Two reasons to stop, one after the other or the second while the first is being dealt with. The exit code has to say what
// is on record.
func TestTripwire_ExitCodeAndRecordAgree(t *testing.T) {
	owner, appURL := appPool(t)
	ctx := context.Background()
	harmless := func(w *tripwire) { w.stop(reason{err: errors.New("a listener ended")}) }
	serious := func(detail string) func(*tripwire) { return func(w *tripwire) { w.trip("refused_query", detail) } }
	open := func(w *tripwire) { w.stop(reason{err: fmt.Errorf("a look: %w", &db.TrippedError{Total: 1})}) }

	for _, when := range []string{"while it cleans up", "while it settles the first", "after the end"} {
		for name, tc := range map[string]struct {
			first, second func(*tripwire)
			code          int
			events        string
			late          int // the exit code if the second comes after the end
			lateEvents    string
		}{
			"harmless, harmless":        {harmless, harmless, exitError, "", exitError, ""},
			"harmless, serious":         {harmless, serious("a"), exitTripped, "refused_query a", exitError, ""},
			"serious, harmless":         {serious("a"), harmless, exitTripped, "refused_query a", exitTripped, "refused_query a"},
			"serious, serious":          {serious("a"), serious("b"), exitTripped, "refused_query a", exitTripped, "refused_query a"},
			"another's event, serious":  {open, serious("a"), exitTripped, "refused_query a", exitTripped, ""},
			"serious, another's event":  {serious("a"), open, exitTripped, "refused_query a", exitTripped, "refused_query a"},
			"another's event, harmless": {open, harmless, exitTripped, "", exitTripped, ""},
		} {
			for _, reachable := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s, %s, reachable %t", name, when, reachable), func(t *testing.T) {
					if _, err := owner.Exec(ctx, `DELETE FROM tripwire_events`); err != nil {
						t.Fatal(err)
					}
					recorder, err := db.NewTripRecorder(ctx, appURL)
					if err != nil {
						t.Fatal(err)
					}
					defer recorder.Close()
					w, codes := stoppable()
					var once sync.Once
					second := func() { once.Do(func() { tc.second(w) }) }
					w.arm(func(ctx context.Context, signal, detail string) (string, error) {
						if when == "while it settles the first" {
							second()
						}
						if !reachable {
							return "", db.ErrTripNotRecorded
						}
						return recorder.Record(ctx, signal, detail)
					})
					w.settling = func() {
						if when == "while it settles the first" {
							second()
						}
					}
					w.onStop(func() {
						if when == "while it cleans up" {
							second()
						}
					})
					tc.first(w)
					code, events := tc.code, tc.events
					got := exitCode(t, codes)
					if when == "after the end" {
						second()
						code, events = tc.late, tc.lateEvents
					}
					if !reachable && events != "" {
						code, events = exitNotRecorded, ""
					}
					if on := openEvents(t, owner); got != code || on != events {
						t.Errorf("exit code = %d with %q on record, want %d with %q", got, on, code, events)
					}
					if len(codes) != 0 {
						t.Error("it ended twice")
					}
				})
			}
		}
	}
}

func freeAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// running is apiserver in a process of its own, connected as chuvar_app.
type running struct {
	cmd             *exec.Cmd
	out             *lockedBuffer
	reviewer, agent string
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

const mainChildEnv = "CHUVAR_APISERVER_TEST_MAIN_CHILD"

func startMain(t *testing.T, appURL, keyFile string, log ...*os.File) *running {
	t.Helper()
	r := &running{cmd: exec.Command(os.Args[0], "-test.run=^TestMain_StopsAfterARefusedQuery$"), out: &lockedBuffer{}, reviewer: freeAddress(t), agent: freeAddress(t)}
	r.cmd.Env = append(os.Environ(), mainChildEnv+"=1", "DATABASE_URL="+appURL, "DATABASE_URL_FILE=", "HTTP_ADDR="+r.reviewer, "CHUVAR_AGENT_ADDR="+r.agent,
		"CHUVAR_CUSTODY_BACKEND=file", "CHUVAR_CUSTODY_ALLOW_UNSEALED=1", "CHUVAR_CUSTODY_CREATE=", "CHUVAR_CUSTODY_FILE="+keyFile, "REVIEWER_BOOTSTRAP_TOKEN=test-only-token")
	r.cmd.Stdout, r.cmd.Stderr = r.out, r.out
	if log != nil {
		r.cmd.Stdout, r.cmd.Stderr = log[0], log[0]
	}
	if err := r.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.cmd.Process.Kill() }) //nolint:errcheck // it has usually ended
	return r
}

func (r *running) waitFor(t *testing.T, what string, there func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !there(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("waited in vain for %s:\n%s", what, r.out)
		}
	}
}

func (r *running) code(t *testing.T) int {
	t.Helper()
	ended := make(chan error, 1)
	go func() { ended <- r.cmd.Wait() }()
	select {
	case <-ended:
		return r.cmd.ProcessState.ExitCode()
	case <-time.After(20 * time.Second):
		t.Fatalf("it does not end:\n%s", r.out)
		return 0
	}
}

func TestMain_StopsAfterARefusedQuery(t *testing.T) {
	if os.Getenv(mainChildEnv) == "1" {
		main()
		return
	}
	owner, appURL := appPool(t)
	ctx := context.Background()
	exec := func(sql string) {
		t.Helper()
		if _, err := owner.Exec(ctx, sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`TRUNCATE data_keys`)
	keyFile := filepath.Join(t.TempDir(), "master.key")
	raw, err := (&custody.FileBackend{Path: keyFile, AllowCreate: true}).Unseal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	key, err := custody.NewKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	if err := store.New(owner).InitVault(ctx, key, "file", nil); err != nil {
		t.Fatalf("InitVault() error = %v", err)
	}
	ask := func(address string) (int, error) {
		req, _ := http.NewRequest("GET", "http://"+address+"/api/grants?subject=x", nil)
		req.Header.Set("Authorization", "Bearer test-only-token")
		client := http.Client{Timeout: 5 * time.Second}
		res, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		defer res.Body.Close()
		io.Copy(io.Discard, res.Body) //nolint:errcheck // only the status counts
		return res.StatusCode, nil
	}
	serves := func(r *running) func() bool {
		return func() bool { status, err := ask(r.reviewer); return err == nil && status == http.StatusOK }
	}

	t.Run("while it serves", func(t *testing.T) {
		exec(`DELETE FROM tripwire_events`)
		r := startMain(t, appURL, keyFile)
		r.waitFor(t, "an answer", serves(r))
		exec(`REVOKE SELECT ON grants FROM chuvar_app`)
		defer exec(`GRANT SELECT ON grants TO chuvar_app`)
		// The table stays locked for a while, so nothing can be recorded yet.
		tx, err := owner.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx) //nolint:errcheck // it writes nothing
		if _, err := tx.Exec(ctx, `LOCK TABLE tripwire_events`); err != nil {
			t.Fatal(err)
		}
		if status, err := ask(r.reviewer); err == nil && status == http.StatusOK {
			t.Error("it answered without the right to")
		}
		for _, address := range []string{r.reviewer, r.agent} {
			r.waitFor(t, "a closed listener", func() bool {
				conn, err := net.DialTimeout("tcp", address, time.Second)
				if err == nil {
					conn.Close()
				}
				return err != nil
			})
		}
		for _, s := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP} {
			if err := r.cmd.Process.Signal(s); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(300 * time.Millisecond)
		if strings.Contains(r.out.String(), "fatal") {
			t.Errorf("a closed listener is a reason of its own:\n%s", r.out)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if code := r.code(t); code != exitTripped {
			t.Errorf("exit code = %d, want %d:\n%s", code, exitTripped, r.out)
		}
		if got := openEvents(t, owner); got != "refused_query permission denied for table grants" {
			t.Errorf("on record: %q\n%s", got, r.out)
		}
		exec(`GRANT SELECT ON grants TO chuvar_app`)

		// It stays down, with the same code, and serves again once the event is acknowledged.
		r = startMain(t, appURL, keyFile)
		if code := r.code(t); code != exitTripped || !strings.Contains(r.out.String(), "a tripwire stopped chuvar") {
			t.Errorf("the next start: exit code = %d:\n%s", code, r.out)
		}
		exec(`UPDATE tripwire_events SET acknowledged_at = now()`)
		r = startMain(t, appURL, keyFile)
		r.waitFor(t, "an answer", serves(r))
	})

	// Whatever reads the log may have ended, or have stopped reading.
	for _, blocked := range []bool{false, true} {
		t.Run(fmt.Sprintf("without anyone to read the log, blocked %t", blocked), func(t *testing.T) {
			exec(`DELETE FROM tripwire_events`)
			reads, writes, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer writes.Close()
			defer reads.Close()
			r := startMain(t, appURL, keyFile, writes)
			r.waitFor(t, "an answer", serves(r))
			if blocked {
				var n atomic.Int64
				go func() { // until the reader is closed, at the end
					for {
						if _, err := writes.Write([]byte{'.'}); err != nil {
							return
						}
						n.Add(1)
					}
				}()
				for before := int64(-1); before != n.Load(); time.Sleep(200 * time.Millisecond) {
					before = n.Load()
				}
			} else {
				reads.Close()
			}
			exec(`REVOKE SELECT ON grants FROM chuvar_app`)
			defer exec(`GRANT SELECT ON grants TO chuvar_app`)
			go ask(r.reviewer) //nolint:errcheck // it hangs on the log, or loses the connection
			go ask(r.reviewer) //nolint:errcheck // as before
			if code := r.code(t); code != exitTripped {
				t.Errorf("exit code = %d, want %d", code, exitTripped)
			}
			if got := openEvents(t, owner); got != "refused_query permission denied for table grants" {
				t.Errorf("on record: %q", got)
			}
		})
	}

	// Each of these holds the start up at a query, and takes the right to run it away meanwhile.
	for table, right := range map[string]string{"kek_wrappings": "SELECT", "facts": "SELECT", "enrollment_latch": "SELECT"} {
		t.Run("during the start, at "+table, func(t *testing.T) {
			exec(`DELETE FROM tripwire_events`)
			r := startHeldUp(t, owner, appURL, keyFile, table, `REVOKE `+right+` ON `+table+` FROM chuvar_app`)
			defer exec(`GRANT ` + right + ` ON ` + table + ` TO chuvar_app`)
			if code := r.code(t); code != exitTripped {
				t.Errorf("exit code = %d, want %d:\n%s", code, exitTripped, r.out)
			}
			if got := openEvents(t, owner); got != "refused_query permission denied for table "+table {
				t.Errorf("on record: %q\n%s", got, r.out)
			}
			if strings.Contains(r.out.String(), "listening") {
				t.Errorf("it opened a listener:\n%s", r.out)
			}
		})
	}

	t.Run("another records an event during the start", func(t *testing.T) {
		exec(`DELETE FROM tripwire_events`)
		r := startHeldUp(t, owner, appURL, keyFile, "enrollment_latch", `INSERT INTO tripwire_events (signal, detail) VALUES ('test', 'another')`)
		if code := r.code(t); code != exitTripped || strings.Contains(r.out.String(), "listening") {
			t.Errorf("exit code = %d, want %d and no listener:\n%s", code, exitTripped, r.out)
		}
		if got := openEvents(t, owner); got != "test another" {
			t.Errorf("on record: %q", got)
		}
	})
}

// startHeldUp starts apiserver while a table is locked, and runs a statement and lets go once apiserver waits for that table.
func startHeldUp(t *testing.T, owner *pgxpool.Pool, appURL, keyFile, table, statement string) *running {
	t.Helper()
	ctx := context.Background()
	tx, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op once it is committed
	if _, err := tx.Exec(ctx, `LOCK TABLE `+table); err != nil {
		t.Fatal(err)
	}
	r := startMain(t, appURL, keyFile)
	r.waitFor(t, "a query on "+table, func() bool {
		var waits bool
		err := owner.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_locks WHERE relation = $1::regclass AND NOT granted)`, table).Scan(&waits)
		return err == nil && waits
	})
	if _, err := tx.Exec(ctx, statement); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestTripwire_EndsEvenIfSomethingHangs(t *testing.T) {
	defer func(d time.Duration) { stopLimit = d }(stopLimit)
	stopLimit = 2 * time.Second
	for name, tc := range map[string]struct {
		why  reason
		code int
	}{"an attack": {reason{signal: "refused_query"}, exitNotRecorded}, "an error": {reason{err: errors.New("no")}, exitError}} {
		w, codes := stoppable()
		w.arm(func(context.Context, string, string) (string, error) { return "id", nil })
		w.onStop(func() { select {} })
		w.stop(tc.why)
		if code := exitCode(t, codes); code != tc.code {
			t.Errorf("%s: exit code = %d, want %d", name, code, tc.code)
		}
	}
	// Recording has to give up before that.
	w, codes := stoppable()
	w.arm(func(ctx context.Context, _, _ string) (string, error) { <-ctx.Done(); return "", ctx.Err() })
	w.trip("refused_query", "")
	start := time.Now()
	if code := exitCode(t, codes); code != exitNotRecorded || time.Since(start) >= stopLimit {
		t.Errorf("exit code = %d after %s", code, time.Since(start))
	}
}

// Whatever trips before the listeners exist must keep them from ever listening.
func TestRunServers_AfterATrip(t *testing.T) {
	w, codes := stoppable()
	w.arm(func(context.Context, string, string) (string, error) { return "id", nil })
	w.trip("refused_query", "")
	exitCode(t, codes)
	reviewer, agent := &http.Server{Addr: freeAddress(t)}, &http.Server{Addr: freeAddress(t)}
	w.onStop(func() { reviewer.Close(); agent.Close() }) //nolint:errcheck // as in run
	done := make(chan error, 1)
	go func() { done <- runServers(time.Second, "", reviewer, agent) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("it listens after a trip")
	}
}
