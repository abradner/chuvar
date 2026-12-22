package db

import (
	"context"
	"errors"
	"testing"

	"github.com/golang-migrate/migrate/v4"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

const beforeNoStatisticsVersion = 20261222160000

// Every sealed column is named like one of these.
const sealedColumnNames = `(attname LIKE '%\_enc' OR attname = 'wrapped_key')`

// ANALYZE copies values into pg_statistic, where they would outlive their row.
func TestSealedColumnsAreNeverSampled(t *testing.T) {
	url := testDatabaseURL(t)
	ctx := context.Background()
	require.NoError(t, Migrate(url))
	pool, err := Open(ctx, url)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	m, closeFn, err := migrator(url)
	require.NoError(t, err)
	t.Cleanup(closeFn)
	if err := m.Migrate(beforeNoStatisticsVersion); !errors.Is(err, migrate.ErrNoChange) {
		require.NoError(t, err)
	}
	t.Cleanup(func() { require.NoError(t, Migrate(url)) })

	exec := func(query string) {
		t.Helper()
		_, err := pool.Exec(ctx, query)
		require.NoError(t, err)
	}
	names := func(query string) []string {
		t.Helper()
		rows, err := pool.Query(ctx, query)
		require.NoError(t, err)
		out, err := pgx.CollectRows(rows, pgx.RowTo[string])
		require.NoError(t, err)
		return out
	}
	sampled := func() []string {
		t.Helper()
		return names(`SELECT tablename || '.' || attname FROM pg_stats WHERE schemaname = 'public' AND ` + sealedColumnNames)
	}

	const clearTables = `TRUNCATE facts, staged_diffs, grant_requests, reviewer_tokens, data_keys, kek_wrappings CASCADE`
	exec(clearTables)
	t.Cleanup(func() { exec(clearTables) })
	exec(`WITH d AS (INSERT INTO staged_diffs (subject, content, proposed_scopes, status, content_enc)
			VALUES ('a', 'x', '{home}', 'committed', '\x01') RETURNING id)
		INSERT INTO facts (content, source_staged_diff_id, content_enc, summary_enc, embedding_enc) SELECT 'x', id, '\x01', '\x01', '\x01' FROM d`)
	exec(`INSERT INTO grant_requests (subject, requested_scopes, justification, depth, kind, justification_enc)
		VALUES ('a', '{home}', 'x', 'facts', 'memory', '\x01')`)
	exec(`INSERT INTO reviewer_tokens (label, token_hash, totp_secret_enc) VALUES ('a', '\x01', '\x01')`)
	exec(`INSERT INTO data_keys (purpose, wrapped_key) VALUES ('secrets', '\x01')`)
	require.NoError(t, insertWrapping(ctx, pool))

	exec(`ANALYZE`)
	require.Len(t, sampled(), 8, "without the migration there is something to clear")
	require.NoError(t, Migrate(url))
	require.Empty(t, sampled(), "the migration left samples behind")
	exec(`ANALYZE`)
	require.Empty(t, sampled())
	// Also a column that has no value here, such as one added later.
	require.Empty(t, names(`SELECT attrelid::regclass || '.' || attname FROM pg_attribute JOIN pg_class c ON c.oid = attrelid
		WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p') AND NOT attisdropped
		AND attstattarget IS DISTINCT FROM 0 AND `+sealedColumnNames),
		"give this column SET STATISTICS 0 in its migration")
}
