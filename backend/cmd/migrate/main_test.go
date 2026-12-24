package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/abradner/chuvar/backend/internal/db"
)

// The operator goes by this message, so it has to be true both ways. Neither fails
// the command: a deploy waits only for the schema.
func TestRun_SaysWhetherOldCopiesAreGone(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set; skipping migrate integration tests")
	}
	const gone, kept = "no copy of a retired key is left", "copies of retired keys may still be in Postgres's files"
	ctx := context.Background()
	var log bytes.Buffer
	normal := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(normal)
	require.NoError(t, run(false))

	pool, err := db.Open(ctx, url)
	require.NoError(t, err)
	defer pool.Close()
	clearTable := func() {
		_, err := pool.Exec(ctx, `TRUNCATE kek_wrappings`)
		require.NoError(t, err)
	}
	clearTable()
	defer clearTable()
	_, err = pool.Exec(ctx, `INSERT INTO kek_wrappings (id, kind, label, wrapped_key) VALUES (gen_random_uuid(), 'custody', 'old', '\x01')`)
	require.NoError(t, err)
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx) //nolint:errcheck // it writes nothing
	_, err = tx.Exec(ctx, `SELECT pg_current_xact_id()`)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `UPDATE kek_wrappings SET wrapped_key = NULL, retired_at = now()`)
	require.NoError(t, err)

	log.Reset()
	require.NoError(t, run(false))
	require.Contains(t, log.String(), kept)
	require.NotContains(t, log.String(), gone)

	require.NoError(t, tx.Rollback(ctx))
	require.Eventually(t, func() bool { // autovacuum can have a transaction open
		log.Reset()
		return run(false) == nil && bytes.Contains(log.Bytes(), []byte(gone)) && !bytes.Contains(log.Bytes(), []byte(kept))
	}, 10*time.Second, 200*time.Millisecond)
}

// Unlike the clean-up above, the operator asked for this one, so it fails unless done.
func TestRun_RewriteSealedNeedsTheDatabaseToItself(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set; skipping migrate integration tests")
	}
	require.NoError(t, run(false))
	pool, err := db.Open(context.Background(), url)
	require.NoError(t, err)
	defer pool.Close()
	require.NoError(t, pool.Ping(context.Background()))
	require.ErrorIs(t, run(true), db.ErrOthersConnected)
	pool.Close()
	require.Eventually(t, func() bool { return run(true) == nil }, 10*time.Second, 200*time.Millisecond)
}

// Should something get past the check at the start, the operator has to hear of it.
func TestRun_LooksAgainAtTheEnd(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set; skipping migrate integration tests")
	}
	ctx := context.Background()
	require.NoError(t, run(false))
	pool, err := db.Open(ctx, url)
	require.NoError(t, err)
	defer pool.Close()
	exec := func(sql string) {
		t.Helper()
		_, err := pool.Exec(ctx, sql)
		require.NoError(t, err)
	}
	defer exec(`DROP EVENT TRIGGER IF EXISTS appears; DROP SCHEMA IF EXISTS elsewhere CASCADE; DROP TABLE IF EXISTS public.appeared`)
	// The owner's own event trigger stands in for it: the migration sets it off.
	exec(`CREATE SCHEMA elsewhere;
		CREATE FUNCTION elsewhere.appear() RETURNS event_trigger LANGUAGE plpgsql AS $$ BEGIN
			IF to_regclass('public.appeared') IS NULL THEN CREATE TABLE public.appeared (); ALTER TABLE public.appeared OWNER TO chuvar_agent; END IF; END $$;
		ALTER TABLE data_keys DROP COLUMN id;
		UPDATE schema_migrations SET version = 20261222180000;
		CREATE EVENT TRIGGER appears ON ddl_command_end WHEN TAG IN ('ALTER TABLE') EXECUTE FUNCTION elsewhere.appear()`)
	err = run(false)
	require.ErrorIs(t, err, db.ErrPlanted)
	require.ErrorContains(t, err, "SOMETHING CHANGED WHILE THIS RAN")
	require.ErrorContains(t, err, "table public.appeared belongs to chuvar_agent")
}

// Nor may the alarm be lost when the work itself goes wrong afterwards.
func TestRun_LooksAgainWhenAMigrationFails(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set; skipping migrate integration tests")
	}
	ctx := context.Background()
	require.NoError(t, run(false))
	pool, err := db.Open(ctx, url)
	require.NoError(t, err)
	defer pool.Close()
	exec := func(sql string) {
		t.Helper()
		_, err := pool.Exec(ctx, sql)
		require.NoError(t, err)
	}
	var latest int64
	require.NoError(t, pool.QueryRow(ctx, `SELECT version FROM schema_migrations`).Scan(&latest))
	defer func() {
		exec(`DROP EVENT TRIGGER IF EXISTS appears; DROP SCHEMA IF EXISTS elsewhere CASCADE; DROP TABLE IF EXISTS public.appeared;
			ALTER TABLE schema_migrations DROP CONSTRAINT IF EXISTS never_done`)
		_, err := pool.Exec(ctx, `UPDATE schema_migrations SET version = $1, dirty = false`, latest)
		require.NoError(t, err)
		require.NoError(t, run(false))
	}()
	// The migration goes through, and then cannot be marked as done.
	exec(`CREATE SCHEMA elsewhere;
		CREATE FUNCTION elsewhere.appear() RETURNS event_trigger LANGUAGE plpgsql AS $$ BEGIN
			IF to_regclass('public.appeared') IS NULL THEN CREATE TABLE public.appeared (); ALTER TABLE public.appeared OWNER TO chuvar_agent;
				ALTER TABLE schema_migrations ADD CONSTRAINT never_done CHECK (dirty) NOT VALID; END IF; END $$;
		ALTER TABLE data_keys DROP COLUMN id;
		UPDATE schema_migrations SET version = 20261222180000;
		CREATE EVENT TRIGGER appears ON ddl_command_end WHEN TAG IN ('ALTER TABLE') EXECUTE FUNCTION elsewhere.appear()`)
	err = run(false)
	require.ErrorContains(t, err, "SOMETHING CHANGED WHILE THIS RAN")
	require.ErrorContains(t, err, "table public.appeared belongs to chuvar_agent")
	require.ErrorContains(t, err, "never_done")
}

// What was there before is no sign of a break-in, whatever made the command stop before it began.
func TestRun_NoFalseAlarmWhenNothingRan(t *testing.T) {
	address := os.Getenv("DATABASE_URL")
	if address == "" {
		t.Skip("DATABASE_URL not set; skipping migrate integration tests")
	}
	ctx := context.Background()
	require.NoError(t, run(false))
	pool, err := db.Open(ctx, address)
	require.NoError(t, err)
	defer pool.Close()
	exec := func(sql string) {
		t.Helper()
		_, err := pool.Exec(ctx, sql)
		require.NoError(t, err)
	}
	drop := `DROP TABLE IF EXISTS public.theirs; DROP ROLE IF EXISTS chuvar_test_migrate`
	exec(drop)
	defer exec(drop)
	exec(`CREATE ROLE chuvar_test_migrate LOGIN PASSWORD 'test'; CREATE TABLE public.theirs (); ALTER TABLE public.theirs OWNER TO chuvar_test_migrate`)

	as, err := pgx.ParseConfig(address)
	require.NoError(t, err)
	as.User, as.Password = "chuvar_test_migrate", "test"
	other, err := pgx.ConnectConfig(ctx, as)
	require.NoError(t, err)
	defer other.Close(ctx) //nolint:errcheck // nothing left to save
	_, err = other.Exec(ctx, `BEGIN; SELECT 1`)
	require.NoError(t, err)

	err = run(false) // this takes as long as it waits for open transactions
	require.ErrorContains(t, err, "transaction open for a while")
	require.NotContains(t, err.Error(), "SOMETHING CHANGED")
}

func TestBoth(t *testing.T) {
	failed, unknown := errors.New("a migration failed"), errors.New("the last look failed")
	require.NoError(t, both(nil, nil))
	require.Equal(t, failed, both(failed, nil))
	require.Equal(t, unknown, both(nil, unknown))
	require.EqualError(t, both(failed, unknown), "the last look failed; and before that: a migration failed")
}
