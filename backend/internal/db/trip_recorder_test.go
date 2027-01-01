package db

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// quick shortens how long a TripRecorder tries.
func quick(t *testing.T, silent, locked, try time.Duration) {
	t.Helper()
	s, l, r, p := silentTime, lockedTime, tryTime, pauseTime
	t.Cleanup(func() { silentTime, lockedTime, tryTime, pauseTime = s, l, r, p })
	silentTime, lockedTime, tryTime, pauseTime = silent, locked, try, 20*time.Millisecond
}

// recorderAsApp returns a recorder that is connected as apiserver is, and the pool of that role.
func recorderAsApp(t *testing.T, admin *pgxpool.Pool) (*TripRecorder, *pgxpool.Pool) {
	t.Helper()
	app := connectAs(t, admin, "chuvar_app")
	r, err := NewTripRecorder(context.Background(), app.Config().ConnString())
	require.NoError(t, err)
	t.Cleanup(r.Close)
	return r, app
}

func signals(t *testing.T, admin *pgxpool.Pool) []string {
	t.Helper()
	rows, err := admin.Query(context.Background(), `SELECT signal FROM tripwire_events WHERE acknowledged_at IS NULL ORDER BY id`)
	require.NoError(t, err)
	found, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	return found
}

func TestTripRecorder_Records(t *testing.T) {
	ctx := context.Background()
	admin := tripwireDB(t)
	r, app := recorderAsApp(t, admin)
	require.NoError(t, CheckTripwire(ctx, app))
	id, err := r.Record(ctx, "refused_query", "permission denied\x00\xff"+strings.Repeat("ä", 2000))
	require.NoError(t, err)
	requireOpen(t, CheckTripwire(ctx, app), id)
	var detail string
	require.NoError(t, admin.QueryRow(ctx, `SELECT detail FROM tripwire_events`).Scan(&detail))
	require.Equal(t, "permission denied??"+strings.Repeat("ä", 981), detail)
}

// Whoever has apiserver's password can do each of these.
func TestTripRecorder_WhateverIsLeftOnTheRole(t *testing.T) {
	ctx := context.Background()
	for _, setting := range []string{
		"default_transaction_read_only = on", "default_transaction_isolation = 'serializable'", "statement_timeout = 1", "transaction_timeout = 1",
		"lock_timeout = 1", "idle_session_timeout = 1", "idle_in_transaction_session_timeout = 1", "synchronous_commit = off", "search_path = pg_catalog",
		"local_preload_libraries = '/not/allowed'",
	} {
		admin := tripwireDB(t)
		connectAs(t, admin, "chuvar_app").Close()
		execAll(t, admin, `ALTER ROLE chuvar_app SET `+setting)
		func() {
			defer execAll(t, admin, `ALTER ROLE chuvar_app RESET ALL`)
			r, _ := recorderAsApp(t, admin)
			name, _, _ := strings.Cut(setting, " ")
			var value, source string
			require.NoError(t, r.conn.QueryRow(ctx, `SELECT setting, source FROM pg_settings WHERE name = $1`, name).Scan(&value, &source))
			require.Equal(t, "client", source, setting)
			time.Sleep(50 * time.Millisecond)
			_, err := r.Record(ctx, "refused_query", "")
			require.NoError(t, err, setting)
		}()
		require.Equal(t, []string{"refused_query"}, signals(t, admin))
	}
}

// The pool takes these out of the address by itself.
func TestTripRecorder_OptionsForThePool(t *testing.T) {
	address, err := ParseAddress(testDatabaseURL(t))
	require.NoError(t, err)
	options := address.Query()
	options.Set("pool_max_conns", "20")
	address.RawQuery = options.Encode()
	r, err := NewTripRecorder(context.Background(), address.String())
	require.NoError(t, err)
	r.Close()
}

func TestTripRecorder_ErrorsHaveNoAddress(t *testing.T) {
	require.Equal(t, "Postgres refused the login (SQLSTATE 28000)", withoutAddress(&pgconn.PgError{Code: "28000", Message: `no pg_hba.conf entry for host "10.1.2.3"`}))
}

func TestTripRecorder_KeepsTrying(t *testing.T) {
	ctx := context.Background()
	t.Run("the connection was ended", func(t *testing.T) {
		admin := tripwireDB(t)
		r, app := recorderAsApp(t, admin)
		_, err := app.Exec(ctx, `SELECT pg_terminate_backend($1)`, r.conn.PgConn().PID())
		require.NoError(t, err)
		_, err = r.Record(ctx, "refused_query", "")
		require.NoError(t, err)
		require.Equal(t, []string{"refused_query"}, signals(t, admin))
	})
	t.Run("nobody can log in any more", func(t *testing.T) {
		admin := tripwireDB(t)
		r, _ := recorderAsApp(t, admin)
		execAll(t, admin, `ALTER ROLE chuvar_app PASSWORD 'changed' CONNECTION LIMIT 0`)
		defer execAll(t, admin, `ALTER ROLE chuvar_app CONNECTION LIMIT -1`)
		_, err := r.Record(ctx, "refused_query", "")
		require.NoError(t, err)
	})
	t.Run("someone cancels it again and again", func(t *testing.T) {
		admin := tripwireDB(t)
		r, app := recorderAsApp(t, admin)
		holding, err := admin.Begin(ctx) // or it would be too quick to be cancelled
		require.NoError(t, err)
		defer holding.Rollback(ctx) //nolint:errcheck // it writes nothing
		_, err = holding.Exec(ctx, `LOCK TABLE tripwire_events`)
		require.NoError(t, err)
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			for n := 0; ; n++ {
				select {
				case <-stop:
					return
				case <-time.After(20 * time.Millisecond):
					how := []string{"pg_cancel_backend", "pg_terminate_backend"}[n%2]
					_, _ = app.Exec(ctx, `SELECT `+how+`(pid) FROM pg_stat_activity WHERE usename = 'chuvar_app' AND pid <> pg_backend_pid()`)
				}
			}
		})
		done := make(chan error, 1)
		go func() {
			_, err := r.Record(ctx, "refused_query", "")
			done <- err
		}()
		select {
		case err := <-done:
			t.Fatalf("it ended before the table was free: %v", err)
		case <-time.After(500 * time.Millisecond):
		}
		close(stop)
		wg.Wait()
		require.NoError(t, holding.Rollback(ctx))
		require.NoError(t, <-done)
		require.Equal(t, []string{"refused_query"}, signals(t, admin))
	})
	t.Run("an operator is deciding", func(t *testing.T) {
		admin := tripwireDB(t)
		quick(t, 100*time.Millisecond, 10*time.Second, 100*time.Millisecond) // the lock lasts longer than silentTime
		r, app := recorderAsApp(t, admin)
		done := make(chan error, 1)
		require.NoError(t, SetTripwireRecordAside(ctx, testDatabaseURL(t), func(string) error {
			go func() {
				_, err := r.Record(ctx, "refused_query", "")
				done <- err
			}()
			time.Sleep(500 * time.Millisecond)
			return nil
		}))
		require.NoError(t, <-done)
		require.Equal(t, []string{"refused_query"}, signals(t, admin), "not in the new record")
		require.Error(t, CheckTripwire(ctx, app))
	})
}

func TestTripRecorder_GivesUp(t *testing.T) {
	ctx := context.Background()
	t.Run("the table stays locked", func(t *testing.T) {
		admin := tripwireDB(t)
		quick(t, 10*time.Second, 300*time.Millisecond, 50*time.Millisecond)
		r, _ := recorderAsApp(t, admin)
		tx, err := admin.Begin(ctx)
		require.NoError(t, err)
		defer tx.Rollback(ctx) //nolint:errcheck // it writes nothing
		_, err = tx.Exec(ctx, `LOCK TABLE tripwire_events`)
		require.NoError(t, err)
		_, err = r.Record(ctx, "refused_query", "")
		require.ErrorIs(t, err, ErrTripNotRecorded)
		require.ErrorContains(t, err, "lock timeout", "the reason is lost")
	})
	t.Run("Postgres is gone", func(t *testing.T) {
		admin := tripwireDB(t)
		quick(t, 300*time.Millisecond, 10*time.Second, 50*time.Millisecond)
		r, _ := recorderAsApp(t, admin)
		r.Close()
		r.config.Host, r.config.Port, r.config.Fallbacks = "127.0.0.1", 1, nil
		start := time.Now()
		_, err := r.Record(ctx, "refused_query", "")
		require.ErrorIs(t, err, ErrTripNotRecorded)
		require.NotContains(t, err.Error(), "127.0.0.1")
		require.Less(t, time.Since(start), 5*time.Second)
	})
}

// Whatever holds the record has to let go before a recorder gives up, and apiserver ends itself only after that.
func TestTripRecorder_OutlastsTheQuestion(t *testing.T) {
	require.Greater(t, lockedTime, questionTime+2*tripwireTimeout+tryTime)
}

func TestSetTripwireRecordAside_NobodyAnswers(t *testing.T) {
	ctx := context.Background()
	admin := tripwireDB(t)
	id := trip(t, admin, "foreign_connection")
	defer func(d time.Duration) { questionTime = d }(questionTime)
	questionTime = 100 * time.Millisecond
	answer := make(chan struct{})
	defer close(answer)
	err := SetTripwireRecordAside(ctx, testDatabaseURL(t), func(string) error { <-answer; return nil })
	require.ErrorContains(t, err, "nothing was changed: no answer within 100ms")
	requireOpen(t, CheckTripwire(ctx, admin), id)
}

func TestOpenWatched(t *testing.T) {
	ctx := context.Background()
	admin := tripwireDB(t)
	app := connectAs(t, admin, "chuvar_app")
	refused := make(chan string, 10)
	watched, err := OpenWatched(ctx, app.Config().ConnString(), func(m string) { refused <- m })
	require.NoError(t, err)
	defer watched.Close()
	require.NoError(t, CheckRights(ctx, watched))
	require.NoError(t, CheckTripwire(ctx, watched))
	_, err = watched.Exec(ctx, `SELECT 1/0`)
	require.Error(t, err)
	require.Empty(t, refused, "the checks at the start, or another error, count as a refused query")

	_, err = watched.Exec(ctx, `DELETE FROM audit_log`)
	require.Error(t, err)
	require.Equal(t, "permission denied for table audit_log", <-refused)
	// Also where the caller ignores the error, and in a transaction.
	require.NoError(t, pgx.BeginFunc(ctx, watched, func(tx pgx.Tx) error {
		_, _ = tx.Exec(ctx, `SAVEPOINT s`)
		_, _ = tx.Exec(ctx, `TRUNCATE facts`)
		_, err := tx.Exec(ctx, `ROLLBACK TO s`)
		return err
	}))
	require.Equal(t, "permission denied for table facts", <-refused)
	require.Empty(t, refused)

	// With only the role's own password one can set this. Every new connection would then be refused, with the same code.
	execAll(t, app, `ALTER ROLE chuvar_app SET local_preload_libraries = '/not/allowed'`)
	t.Cleanup(func() { execAll(t, admin, `ALTER ROLE chuvar_app RESET ALL`) })
	watched.Reset()
	require.NoError(t, watched.Ping(ctx))
	require.Empty(t, refused, "someone with the password can make it look as if the owner had changed something")

	// As without it: pgx closes the connection after an error that ends the session, and after no other.
	hook := watched.Config().ConnConfig.OnPgError
	require.False(t, hook(nil, &pgconn.PgError{Severity: "FATAL"}))
	require.True(t, hook(nil, &pgconn.PgError{Severity: "ERROR"}))
}

// One that isn't allowed would stop apiserver each time that it runs.
func TestEveryQueryIsAllowed(t *testing.T) {
	ctx := context.Background()
	app := connectAs(t, tripwireDB(t), "chuvar_app")
	files, err := filepath.Glob("../store/sqlcgen/*.sql.go")
	require.NoError(t, err)
	n := 0
	for _, file := range files {
		text, err := os.ReadFile(file)
		require.NoError(t, err)
		for _, m := range regexp.MustCompile("(?s)const (\\w+) = `(.*?)`").FindAllSubmatch(text, -1) {
			n++
			_, err := app.Exec(ctx, `EXPLAIN (GENERIC_PLAN) `+string(m[2]), pgx.QueryExecModeSimpleProtocol)
			require.NoError(t, err, "%s", m[1])
		}
	}
	require.Greater(t, n, 80)
	_, err = app.Exec(ctx, `EXPLAIN (GENERIC_PLAN) DELETE FROM audit_log WHERE id = $1`, pgx.QueryExecModeSimpleProtocol)
	require.ErrorContains(t, err, "permission denied", "this way of asking does not check rights")
}
