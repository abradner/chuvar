package db

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

const kekWrappingsVersion = 20261222120000

func insertWrapping(ctx context.Context, db interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}) error {
	_, err := db.Exec(ctx, `INSERT INTO kek_wrappings (id, kind, label, wrapped_key) VALUES (gen_random_uuid(), 'custody', 'test', '\x00')`)
	return err
}

// atKEKWrappings leaves the schema at the kek_wrappings migration, and puts it
// back to the latest version, with the table empty, when the test ends.
func atKEKWrappings(t *testing.T) (*pgxpool.Pool, *migrate.Migrate) {
	t.Helper()
	url := testDatabaseURL(t)
	require.NoError(t, Migrate(url))
	pool, err := Open(context.Background(), url)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	m, closeFn, err := migrator(url)
	require.NoError(t, err)
	t.Cleanup(closeFn)
	// Back to this migration, if there are later ones by now.
	if err := m.Migrate(kekWrappingsVersion); !errors.Is(err, migrate.ErrNoChange) {
		require.NoError(t, err)
	}
	t.Cleanup(func() { require.NoError(t, Migrate(url)) })
	return pool, m
}

// requireRefused checks that a rollback was refused and lost nothing, then
// empties the table.
func requireRefused(t *testing.T, pool *pgxpool.Pool, m *migrate.Migrate, err error) {
	t.Helper()
	ctx := context.Background()
	require.ErrorContains(t, err, "the vault is initialised")
	var n int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM kek_wrappings`).Scan(&n))
	require.Equal(t, 1, n)
	// The refused step leaves the schema marked dirty at the older version.
	require.NoError(t, m.Force(kekWrappingsVersion))
	_, err = pool.Exec(ctx, `TRUNCATE kek_wrappings`)
	require.NoError(t, err)
}

// Rolling the table back while it holds keys would destroy everything sealed.
func TestKEKWrappingsDownMigration_RefusesWhileKeysExist(t *testing.T) {
	pool, m := atKEKWrappings(t)
	require.NoError(t, insertWrapping(context.Background(), pool))
	requireRefused(t, pool, m, m.Steps(-1))
	require.NoError(t, m.Steps(-1))
}

// `vault init` can be half way through when the rollback starts. The rollback has
// to wait for it before deciding that there are no keys.
func TestKEKWrappingsDownMigration_WaitsForAnInitInProgress(t *testing.T) {
	pool, m := atKEKWrappings(t)
	ctx := context.Background()
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx) //nolint:errcheck // no-op once committed
	_, err = tx.Exec(ctx, `LOCK TABLE kek_wrappings IN SHARE ROW EXCLUSIVE MODE`)
	require.NoError(t, err)
	require.NoError(t, insertWrapping(ctx, tx))

	done := make(chan error, 1)
	go func() { done <- m.Steps(-1) }()
	require.Eventually(t, func() bool {
		var waiting bool
		err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE relation = 'kek_wrappings'::regclass AND NOT granted)`).Scan(&waiting)
		return err == nil && waiting
	}, 20*time.Second, 20*time.Millisecond, "the rollback never waited")
	require.NoError(t, tx.Commit(ctx))
	requireRefused(t, pool, m, <-done)
}
