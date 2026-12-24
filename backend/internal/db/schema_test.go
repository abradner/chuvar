package db

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func testDatabaseURL(t *testing.T) string {
	t.Helper()
	// Not named url: that would shadow the net/url package this file imports.
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("DATABASE_URL not set; skipping schema integration tests (see docker-compose.yml)")
	}
	return dsn
}

func TestLatestEmbeddedVersion(t *testing.T) {
	v, err := latestEmbeddedVersion()
	require.NoError(t, err)
	// The init migration's timestamp is the floor; anything lower means the
	// filename parse silently matched something it shouldn't have.
	require.GreaterOrEqual(t, v, uint(20260722234814))
}

func TestCheckSchema_PassesOnAMigratedDatabase(t *testing.T) {
	url := testDatabaseURL(t)
	require.NoError(t, Migrate(url))

	ctx := context.Background()
	pool, err := Open(ctx, url)
	require.NoError(t, err)
	defer pool.Close()

	require.NoError(t, CheckSchema(ctx, pool), "CheckSchema rejected a freshly migrated database")
}

// The whole point of the split: CheckSchema must not change anything. Steps the
// schema back, confirms CheckSchema neither advances it nor clears the shortfall,
// then restores — an assertion the earlier version of this test claimed to make
// but didn't, because it only ever ran against an already-current database.
func TestCheckSchema_DoesNotMigrate(t *testing.T) {
	url := testDatabaseURL(t)
	require.NoError(t, Migrate(url))

	m, closeFn, err := migrator(url)
	require.NoError(t, err)
	require.NoError(t, m.Steps(-1))
	behind, _, err := m.Version()
	closeFn()
	require.NoError(t, err)

	ctx := context.Background()
	pool, err := Open(ctx, url)
	require.NoError(t, err)
	defer pool.Close()

	err = CheckSchema(ctx, pool)
	require.ErrorIs(t, err, ErrSchemaNotCurrent, "a behind database should not pass")
	require.ErrorContains(t, err, "cmd/migrate", "the refusal should say how to fix it")

	m2, closeFn2, err := migrator(url)
	require.NoError(t, err)
	after, _, err := m2.Version()
	closeFn2()
	require.NoError(t, err)
	require.Equal(t, behind, after, "CheckSchema advanced the schema version")

	require.NoError(t, Migrate(url), "restoring the schema after the test")
}

// CheckSchema must issue no DDL. Going through golang-migrate would create
// schema_migrations just by constructing the migrator, which is why this reads
// the table directly — this test is the regression guard for that.
func TestCheckSchema_CreatesNoTablesOnAVirginDatabase(t *testing.T) {
	ctx := context.Background()
	probeURL := emptyDatabase(t)
	probe, err := Open(ctx, probeURL)
	require.NoError(t, err)
	defer probe.Close()

	err = CheckSchema(ctx, probe)
	require.ErrorIs(t, err, ErrSchemaNotCurrent)
	require.ErrorContains(t, err, "never been migrated")

	var tables int
	require.NoError(t, probe.QueryRow(ctx,
		"SELECT count(*) FROM pg_tables WHERE schemaname = 'public'").Scan(&tables))
	require.Zero(t, tables, "CheckSchema created %d table(s); it must issue no DDL", tables)
}

// emptyDatabase makes a database for one test, and returns its address.
func emptyDatabase(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	adminURL := testDatabaseURL(t)
	admin, err := Open(ctx, adminURL)
	require.NoError(t, err)
	t.Cleanup(admin.Close)

	const scratch = "chuvar_checkschema_probe"
	_, _ = admin.Exec(ctx, "DROP DATABASE IF EXISTS "+scratch)
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+scratch); err != nil {
		t.Skipf("cannot create a scratch database (%v)", err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS "+scratch)
	})

	// Swap the database name by parsing, not by replacing a hard-coded substring:
	// a DATABASE_URL pointing at any other database name would make the replace a
	// no-op, and the test would run against the migrated admin database instead
	// of a virgin one — gutting the invariant it exists to guard.
	u, err := ParseAddress(adminURL)
	require.NoError(t, err)
	u.Path = "/" + scratch
	return u.String()
}

// Older versions kept chuvar's tables in a schema named after the role, if there was one.
func TestOpen_RefusesWhenChuvarsTablesAreElsewhere(t *testing.T) {
	ctx := context.Background()
	url := emptyDatabase(t)
	owner, err := open(ctx, url)
	require.NoError(t, err)
	t.Cleanup(owner.Close)
	refused := func(schema string) {
		t.Helper()
		_, err := Open(ctx, url)
		require.ErrorIs(t, err, ErrElsewhere)
		require.ErrorContains(t, err, schema)
		err = Migrate(url)
		require.ErrorIs(t, err, ErrElsewhere)
		require.ErrorIs(t, err, ErrNothingDone)
		var there int
		require.NoError(t, owner.QueryRow(ctx, `SELECT count(*) FROM pg_class WHERE relnamespace = 'public'::regnamespace`).Scan(&there))
		require.Zero(t, there)
	}
	accepted := func(warning string) {
		t.Helper()
		var log bytes.Buffer
		before := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
		defer slog.SetDefault(before)
		pool, err := Open(ctx, url)
		require.NoError(t, err)
		pool.Close()
		if warning == "" {
			require.Empty(t, log.String())
		}
		require.Contains(t, log.String(), warning)
	}
	const warning = `another schema has tables like chuvar's`

	// Another program's tables are not chuvar's, whatever keeps its version.
	execAll(t, owner, `CREATE SCHEMA "Old"`, `CREATE TABLE "Old".schema_migrations (version bigint, dirty boolean)`, `CREATE TABLE "Old".facts ()`)
	accepted("")
	execAll(t, owner, `DROP SCHEMA "Old" CASCADE`, `CREATE SCHEMA "Old"`)
	first, err := migrationsFS.ReadFile("migrations/20260722234814_init.up.sql")
	require.NoError(t, err)
	execAll(t, owner, `CREATE EXTENSION vector SCHEMA "Old"`, `SET search_path = "Old"; `+string(first)+`; RESET search_path`)
	refused(`"Old"`)

	// Otherwise whoever can make a schema could keep chuvar from starting.
	execAll(t, owner, `CREATE ROLE chuvar_test_other`)
	t.Cleanup(func() {
		execAll(t, owner, `DROP OWNED BY chuvar_test_other CASCADE`, `DROP ROLE chuvar_test_other`)
	})
	execAll(t, owner, `ALTER TABLE "Old".facts OWNER TO chuvar_test_other`)
	accepted(warning)
	execAll(t, owner, `ALTER TABLE "Old".facts OWNER TO CURRENT_USER`)
	refused(`"Old"`)

	// The other one can be a copy, or the one that was in use.
	execAll(t, owner, `CREATE TABLE public.facts ()`)
	accepted(warning)
	execAll(t, owner, `DROP SCHEMA "Old" CASCADE`)
	accepted("")
}
