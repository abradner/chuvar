package main

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"testing"
	"time"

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
