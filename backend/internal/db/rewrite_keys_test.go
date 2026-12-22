package db

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// lockedKey stands for a retired key's old row: long enough not to occur by chance.
const lockedKey = `\x5265746972656420627574207374696c6c206f6e20746865206469736b21`

// retiredKey leaves an old locked key in the files of kek_wrappings and pg_statistic,
// as retiring one did before sealed columns were kept out of the statistics. It
// calls beforeRetiring just before.
func retiredKey(t *testing.T, beforeRetiring func(pool *pgxpool.Pool)) (*pgxpool.Pool, string) {
	t.Helper()
	url := testDatabaseURL(t)
	ctx := context.Background()
	require.NoError(t, Migrate(url))
	pool, err := Open(ctx, url)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	exec := func(stmts ...string) {
		t.Helper()
		for _, stmt := range stmts {
			_, err := pool.Exec(ctx, stmt)
			require.NoError(t, err, stmt)
		}
	}
	// Autovacuum would sometimes clean up first.
	exec(`ALTER TABLE kek_wrappings SET (autovacuum_enabled = false)`)
	t.Cleanup(func() { exec(`TRUNCATE kek_wrappings`, `ALTER TABLE kek_wrappings RESET (autovacuum_enabled)`) })
	for attempt := 0; ; attempt++ {
		exec(`TRUNCATE kek_wrappings`,
			`INSERT INTO kek_wrappings (id, kind, label, wrapped_key) VALUES (gen_random_uuid(), 'custody', 'old', '`+lockedKey+`'),
				(gen_random_uuid(), 'custody', 'another', '\x00')`, // one value alone is not sampled
			`ALTER TABLE kek_wrappings ALTER COLUMN wrapped_key SET STATISTICS DEFAULT`,
			`ANALYZE kek_wrappings`,
			`ALTER TABLE kek_wrappings ALTER COLUMN wrapped_key SET STATISTICS 0`)
		if beforeRetiring != nil {
			beforeRetiring(pool)
		}
		exec(`SELECT pg_clear_attribute_stats('public', 'kek_wrappings', 'wrapped_key', false)`,
			`UPDATE kek_wrappings SET wrapped_key = NULL, retired_at = now()`)
		if onDisk(t, pool, "kek_wrappings") && onDisk(t, pool, "pg_statistic") {
			return pool, url
		}
		require.Less(t, attempt, 5, "nothing to remove, so the test would prove nothing")
	}
}

func onDisk(t *testing.T, pool *pgxpool.Pool, table string) (found bool) {
	t.Helper()
	ctx := context.Background()
	_, err := pool.Exec(ctx, `CHECKPOINT`)
	require.NoError(t, err)
	require.NoError(t, pool.QueryRow(ctx, `SELECT position('`+lockedKey+`'::bytea IN pg_read_binary_file(pg_relation_filepath($1::text::regclass))) > 0`, table).Scan(&found))
	return found
}

// requireRewritten allows for autovacuum having a transaction open now and then.
func requireRewritten(t *testing.T, url string) {
	t.Helper()
	var err error
	for range 10 {
		if err = RewriteKeyTables(context.Background(), url); err == nil {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	require.NoError(t, err)
}

func TestRewriteKeyTables_RemovesRetiredKeysFromTheFiles(t *testing.T) {
	pool, url := retiredKey(t, nil)
	requireRewritten(t, url)
	require.False(t, onDisk(t, pool, "kek_wrappings"))
	require.False(t, onDisk(t, pool, "pg_statistic"))
}

// What keeps the old row alive need not be reading it, or even be in this database.
func TestRewriteKeyTables_SaysWhenOldRowsRemain(t *testing.T) {
	const write, read = `SELECT pg_current_xact_id()`, `SELECT 1 FROM pg_class`
	for name, tt := range map[string]struct {
		database, stmt string
		isolation      pgx.TxIsoLevel
	}{
		"a reader with an old snapshot": {"", read, pgx.RepeatableRead},
		"an idle writer":                {"", write, pgx.ReadCommitted},
		"a writer in another database":  {"postgres", write, pgx.ReadCommitted},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			u, err := ParseAddress(testDatabaseURL(t))
			require.NoError(t, err)
			if tt.database != "" {
				u.Path = "/" + tt.database
			}
			other, err := Open(ctx, u.String())
			require.NoError(t, err)
			t.Cleanup(other.Close)
			var tx pgx.Tx
			end := func() {
				if tx != nil {
					_ = tx.Rollback(ctx) // read-only, or ended already
				}
			}
			t.Cleanup(end)
			pool, dsn := retiredKey(t, func(*pgxpool.Pool) {
				end()
				var err error
				tx, err = other.BeginTx(ctx, pgx.TxOptions{IsoLevel: tt.isolation})
				require.NoError(t, err)
				_, err = tx.Exec(ctx, tt.stmt)
				require.NoError(t, err)
			})
			file := func() (path string) {
				require.NoError(t, pool.QueryRow(ctx, `SELECT pg_relation_filepath('pg_statistic')`).Scan(&path))
				return path
			}
			before := file()
			err = RewriteKeyTables(ctx, dsn)
			require.ErrorIs(t, err, ErrOldRowsKept)
			require.ErrorContains(t, err, "kek_wrappings")
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) { // autovacuum can get in between, see explain
				require.NotEqual(t, before, file(), "the last table was not tried")
			}
			require.True(t, onDisk(t, pool, "kek_wrappings"), "nothing was kept, so the warning is wrong")
			end()
			requireRewritten(t, dsn)
			require.False(t, onDisk(t, pool, "kek_wrappings"))
		})
	}
}

// A running chuvar must not be held up, whatever else has the table.
func TestRewriteKeyTables_GivesUpOnATableInUse(t *testing.T) {
	pool, url := retiredKey(t, nil)
	ctx := context.Background()
	defer func(d time.Duration) { rewriteLockTimeout = d }(rewriteLockTimeout)
	rewriteLockTimeout = 100 * time.Millisecond
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx) //nolint:errcheck // read-only
	_, err = tx.Exec(ctx, `LOCK TABLE kek_wrappings IN ACCESS SHARE MODE`)
	require.NoError(t, err)
	limited, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	require.ErrorContains(t, RewriteKeyTables(limited, url), "lock timeout")
}

func TestRewriteKeyTables_NeedsTheOwner(t *testing.T) {
	pool, _ := retiredKey(t, nil)
	service := connectAs(t, pool, "chuvar_app").Config().ConnString()
	require.ErrorIs(t, RewriteKeyTables(context.Background(), service), ErrNotOwner)

	// These settings hide the warning that a table was skipped.
	u, err := ParseAddress(service)
	require.NoError(t, err)
	q := u.Query()
	q.Set("client_min_messages", "error")
	u.RawQuery = q.Encode()
	require.ErrorIs(t, RewriteKeyTables(context.Background(), u.String()), errNoReport)

	// Nor may the count of one table stand in for that of the next.
	_, err = pool.Exec(context.Background(), `GRANT MAINTAIN ON kek_wrappings, data_keys TO chuvar_app`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := pool.Exec(context.Background(), `REVOKE MAINTAIN ON kek_wrappings, data_keys FROM chuvar_app`)
		require.NoError(t, err)
	})
	err = RewriteKeyTables(context.Background(), u.String())
	require.ErrorIs(t, err, errNoReport)
	require.ErrorContains(t, err, "pg_statistic")
}

// Postgres warns on every connection once the system's C library is newer than the
// one the database was made with, as after an update of its image.
func TestRewriteKeyTables_IgnoresOtherWarnings(t *testing.T) {
	pool, url := retiredKey(t, nil)
	ctx := context.Background()
	exec := func(stmt string, args ...any) {
		_, err := pool.Exec(ctx, stmt, args...)
		require.NoError(t, err, stmt)
	}
	const set = `UPDATE pg_database SET datcollversion = $1 WHERE datname = current_database()`
	var version *string
	require.NoError(t, pool.QueryRow(ctx, `SELECT datcollversion FROM pg_database WHERE datname = current_database()`).Scan(&version))
	if version == nil {
		t.Skip("this database's collation has no version, so nothing can warn about it")
	}
	exec(set, "older")
	t.Cleanup(func() { exec(set, *version) })
	var warned bool
	cfg, err := pgx.ParseConfig(url)
	require.True(t, err == nil, "cannot read DATABASE_URL") // the error may quote it
	cfg.OnNotice = func(_ *pgconn.PgConn, n *pgconn.Notice) { warned = warned || n.SeverityUnlocalized == "WARNING" }
	conn, err := pgx.ConnectConfig(ctx, cfg)
	require.NoError(t, err)
	require.NoError(t, conn.Close(ctx))
	require.True(t, warned, "no warning, so this proves nothing")

	requireRewritten(t, url)
	require.False(t, onDisk(t, pool, "kek_wrappings"))
}

func TestVacuumReport(t *testing.T) {
	info := func(detail string) *pgconn.Notice {
		return &pgconn.Notice{SeverityUnlocalized: "INFO", Detail: detail}
	}
	warning := &pgconn.Notice{SeverityUnlocalized: "WARNING", Message: "permission denied"}
	started := info("")
	for name, tt := range map[string]struct {
		notices []*pgconn.Notice
		want    error
	}{
		"none kept":                       {[]*pgconn.Notice{started, info("0 dead row versions cannot be removed yet.\nCPU: 12 s")}, nil},
		"some kept":                       {[]*pgconn.Notice{started, info("3 dead row versions cannot be removed yet.\nCPU: 0 s")}, ErrOldRowsKept},
		"ten kept":                        {[]*pgconn.Notice{info("10 dead row versions cannot be removed yet.")}, ErrOldRowsKept},
		"kept, and then none":             {[]*pgconn.Notice{info("1 x"), info("0 x")}, ErrOldRowsKept},
		"the number comes last":           {[]*pgconn.Notice{info("Rows that cannot be removed yet: 2.\nCPU: 0 s")}, ErrOldRowsKept},
		"another warning":                 {[]*pgconn.Notice{warning, info("0 dead row versions cannot be removed yet.")}, nil},
		"skipped":                         {[]*pgconn.Notice{started, warning}, ErrNotOwner},
		"skipped without a warning":       {nil, errNoReport},
		"started, and then nothing":       {[]*pgconn.Notice{started}, errNoReport},
		"no number":                       {[]*pgconn.Notice{info("no dead row versions")}, errNoReport},
		"a number, but from another kind": {[]*pgconn.Notice{{SeverityUnlocalized: "LOG", Detail: "0 dead row versions"}}, errNoReport},
	} {
		t.Run(name, func(t *testing.T) {
			var r vacuumReport
			for _, n := range tt.notices {
				r.add(n)
			}
			require.ErrorIs(t, r.result(), tt.want)
		})
	}
}

func TestExplain(t *testing.T) {
	require.NoError(t, explain(nil))
	require.ErrorContains(t, explain(&pgconn.PgError{Code: "55P03"}), "in use")
	corrupted := explain(&pgconn.PgError{Code: "XX001", Message: "missing chunk"})
	require.ErrorIs(t, corrupted, ErrOldRowsKept)
	require.ErrorContains(t, corrupted, "may be damaged")
	require.ErrorContains(t, corrupted, "missing chunk")
}

func TestRewriteKeyTables_KnowsEveryKeyTable(t *testing.T) {
	pool, _ := retiredKey(t, nil)
	rows, err := pool.Query(context.Background(), `SELECT 'public.' || c.relname FROM pg_attribute JOIN pg_class c ON c.oid = attrelid
		WHERE relnamespace = 'public'::regnamespace AND relkind = 'r' AND NOT attisdropped AND attname = 'wrapped_key'`)
	require.NoError(t, err)
	want, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	require.ElementsMatch(t, append(want, "pg_catalog.pg_statistic"), keyTables)
}

func TestRewriteSealedTables(t *testing.T) {
	pool, url := retiredKey(t, nil)
	ctx := context.Background()
	defer func(d time.Duration) { rewriteLockTimeout = d }(rewriteLockTimeout)
	rewriteLockTimeout = 500 * time.Millisecond
	_, err := pool.Exec(ctx, `INSERT INTO grant_requests (subject, requested_scopes, justification, depth, kind, justification_enc)
		VALUES ('a', '{home}', 'x', 'facts', 'memory', '`+lockedKey+`')`)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `DELETE FROM grant_requests`)
	require.NoError(t, err)
	require.True(t, onDisk(t, pool, "grant_requests"), "nothing to remove, so this proves nothing")

	require.ErrorIs(t, RewriteSealedTables(ctx, url), ErrOthersConnected, "the test's own pool is connected")
	pool.Reset()
	require.Eventually(t, func() bool { return RewriteSealedTables(ctx, url) == nil }, 10*time.Second, 200*time.Millisecond,
		"autovacuum can have a transaction open, but not for this long")
	require.False(t, onDisk(t, pool, "grant_requests"))
	require.False(t, onDisk(t, pool, "kek_wrappings"))
}

// A table that gets a sealed column later has to be rewritten too.
func TestRewriteSealedTables_KnowsEveryTable(t *testing.T) {
	pool, _ := retiredKey(t, nil)
	rows, err := pool.Query(context.Background(), `SELECT DISTINCT 'public.' || c.relname FROM pg_attribute JOIN pg_class c ON c.oid = attrelid
		WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p') AND NOT attisdropped AND `+sealedColumnNames)
	require.NoError(t, err)
	want, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	require.ElementsMatch(t, append(want, "pg_catalog.pg_statistic"), append(append([]string{}, keyTables...), sealedTables...))
}
