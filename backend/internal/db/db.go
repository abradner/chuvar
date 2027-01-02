// Package db owns the Postgres connection pool and schema migrations. Postgres+pgvector
// is the sole canonical store (AGENTS.md §3.2) — every other package talks to Postgres
// through here rather than opening its own connection.
package db

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"strconv"
	"strings"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/pgx/v5" // registers the "pgx5" driver scheme
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgerrcode"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// searchPath is where chuvar's tables are. By default a schema named after the role would come first, and the address
// or a setting on the role could name others.
const searchPath = "public"

// setOptions leaves out the options that are for the migrations' library (x-...), which Postgres would refuse.
// local_preload_libraries is one that a role can set for itself, and with a library that isn't allowed every new connection
// fails. What is asked for here comes before that.
func setOptions(cfg *pgx.ConnConfig) {
	maps.DeleteFunc(cfg.RuntimeParams, func(name, _ string) bool { return strings.HasPrefix(name, "x-") })
	cfg.RuntimeParams["search_path"] = searchPath
	cfg.RuntimeParams["local_preload_libraries"] = ""
}

// Open connects to Postgres and returns a ready-to-use pool. It does not run
// migrations — call Migrate separately so callers can control when schema changes
// happen (e.g. skip it in tests that manage their own schema state).
//
// It returns ErrPlanted if someone but the owner has or can make things in public, and ErrElsewhere if chuvar's
// tables are in another schema. Every program of chuvar's connects here, so none runs anything on such a database.
func Open(ctx context.Context, databaseURL string) (*pgxpool.Pool, error) {
	return openChecked(ctx, databaseURL)
}

func openChecked(ctx context.Context, databaseURL string, options ...func(*pgx.ConnConfig)) (*pgxpool.Pool, error) {
	pool, err := open(ctx, databaseURL, options...)
	if err != nil {
		return nil, err
	}
	err = checkPlanted(ctx, pool)
	if err == nil {
		err = checkElsewhere(ctx, pool)
	}
	if err != nil {
		pool.Close()
		return nil, err
	}
	return pool, nil
}

// open connects without that check.
func open(ctx context.Context, databaseURL string, options ...func(*pgx.ConnConfig)) (*pgxpool.Pool, error) {
	if err := checkAddress(databaseURL); err != nil {
		return nil, err
	}
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, ErrAddress
	}
	setOptions(cfg.ConnConfig)
	for _, option := range options {
		option(cfg.ConnConfig)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("db: creating connection pool: %w", redactPassword(err, databaseURL))
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("db: pinging database: %w", redactPassword(err, databaseURL))
	}
	return pool, nil
}

// ConnectLike opens one connection more than pool has, for a caller that keeps it and closes it. It goes to the same address
// with the same settings, so it looks only in public, whatever the role's own settings say by now. pool has to come from
// Open, which has checked the database: there is no check here, just as when the pool opens another connection later.
//
// Hooks set on the pool itself, such as BeforeConnect and AfterConnect, do not run for this connection. There are none
// today; one that every connection needs has to be called here as well.
func ConnectLike(ctx context.Context, pool *pgxpool.Pool) (*pgx.Conn, error) {
	cfg := pool.Config().ConnConfig
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("db: opening another connection: %w", redactPassword(err, cfg.ConnString()))
	}
	return conn, nil
}

// ErrSchemaNotCurrent reports a database whose schema is behind the migrations
// embedded in this binary, or has never been migrated at all.
var ErrSchemaNotCurrent = errors.New("db: schema is not current")

// CheckSchema verifies the database is migrated up to the latest embedded
// migration, applying nothing.
//
// This exists so a process can depend on the schema without holding the
// authority to change it. cmd/mcpserver is spawned by an agent host, inside
// the agent's own process tree; a process in that position asserting DDL
// authority on every boot is exactly the ambient authority the trust boundary
// forbids (AGENTS.md §3.0). It reads the schema version and refuses to start if
// the answer is wrong, rather than fixing it.
//
// Failing to start is the point. A stale schema is an operator problem, and an
// agent-side process silently repairing it is how a migration ends up applied
// by whoever happened to launch a tool first.
//
// It reads golang-migrate's bookkeeping table with a plain SELECT rather than
// going through the migrate library. That is not incidental: constructing a
// migrate instance calls the driver's ensureVersionTable, which issues
// CREATE TABLE IF NOT EXISTS schema_migrations — so the library route performs
// DDL just by looking, which is precisely what this function exists to avoid.
// Verified against a virgin database: it created the table, then reported no
// migrations applied.
//
// The cost is a coupling to golang-migrate's table shape (version bigint, dirty
// boolean). That shape is stable and documented, and paying a small coupling to
// avoid doing DDL from an agent-side process is the right trade.
func CheckSchema(ctx context.Context, pool *pgxpool.Pool) error {
	latest, err := latestEmbeddedVersion()
	if err != nil {
		return err
	}

	var current int64
	var dirty bool
	err = pool.QueryRow(ctx, `SELECT version, dirty FROM schema_migrations LIMIT 1`).Scan(&current, &dirty)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		// Table exists but is empty: migrate created the bookkeeping row's home
		// and nothing has been applied, or everything was rolled back.
		return fmt.Errorf("%w: database has no migrations applied (latest is %d); "+
			"run `go run ./cmd/migrate`", ErrSchemaNotCurrent, latest)
	case err != nil:
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == pgerrcode.UndefinedTable {
			return fmt.Errorf("%w: database has never been migrated (latest is %d); "+
				"run `go run ./cmd/migrate`", ErrSchemaNotCurrent, latest)
		}
		return fmt.Errorf("db: reading schema version: %w", err)
	}

	if dirty {
		return fmt.Errorf("%w: schema is marked dirty at version %d — a previous migration "+
			"failed part-way and needs manual resolution (see docs/operations.md)", ErrSchemaNotCurrent, current)
	}
	if current < int64(latest) {
		return fmt.Errorf("%w: database is at version %d, this binary expects %d; "+
			"run `go run ./cmd/migrate`", ErrSchemaNotCurrent, current, latest)
	}
	// current > latest is deliberately allowed: that's an older binary against a
	// newer schema, which happens mid-rollout and is not this check's call to
	// veto. Migrations are additive by convention (AGENTS.md §6), so the older
	// binary's queries still work.
	return nil
}

// latestEmbeddedVersion returns the highest migration version compiled into this
// binary, read from the embedded filenames rather than the migrate source
// driver — the driver's cursor is owned by the migrator instance, and borrowing
// it to enumerate would mean opening a second connection just to count files.
func latestEmbeddedVersion() (uint, error) {
	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return 0, fmt.Errorf("db: reading embedded migrations: %w", err)
	}
	var latest uint
	for _, e := range entries {
		name := e.Name()
		idx := strings.IndexByte(name, '_')
		if idx <= 0 {
			continue
		}
		v, err := strconv.ParseUint(name[:idx], 10, 64)
		if err != nil {
			continue
		}
		if uint(v) > latest {
			latest = uint(v)
		}
	}
	if latest == 0 {
		return 0, errors.New("db: no embedded migrations found")
	}
	return latest, nil
}

// migrator builds a migrate instance over the embedded migrations. The returned
// close function releases both the source and the database handle.
func migrator(databaseURL string) (*migrate.Migrate, func(), error) {
	source, err := iofs.New(migrationsFS, "migrations")
	if err != nil {
		return nil, nil, fmt.Errorf("db: loading embedded migrations: %w", err)
	}

	pgx5URL, err := toPgx5URL(databaseURL)
	if err != nil {
		return nil, nil, err
	}

	m, err := migrate.NewWithSourceInstance("iofs", source, pgx5URL)
	if err != nil {
		// Close the source we opened; m.Close() would have owned it on success.
		source.Close() //nolint:errcheck // nothing useful to do with this error
		return nil, nil, fmt.Errorf("db: initializing migrator: %w", redactPassword(err, databaseURL))
	}
	return m, func() { m.Close() }, nil
}

// ErrNothingDone means that Migrate stopped before it changed or ran anything.
var ErrNothingDone = errors.New("db: nothing was changed")

// Migrate applies all pending up-migrations embedded in this package. Safe to call
// on every process start: a no-op if the schema is already current.
//
// Callers hold DDL authority by calling this. That is appropriate for
// cmd/apiserver and cmd/migrate, which run inside the trust boundary; it is not
// appropriate for cmd/mcpserver — see CheckSchema.
func Migrate(databaseURL string) error {
	if _, err := ParseAddress(databaseURL); err != nil {
		return fmt.Errorf("%w: %w", ErrNothingDone, err)
	}
	// The migrations' library connects by itself.
	pool, err := Open(context.Background(), databaseURL)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNothingDone, err)
	}
	pool.Close()
	m, closeFn, err := migrator(databaseURL)
	if err != nil {
		return err
	}
	defer closeFn()

	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("db: applying migrations: %w", err)
	}
	return nil
}

// toPgx5URL rewrites a postgres:// or postgresql:// URL to the pgx5:// scheme that
// the golang-migrate pgx/v5 driver (imported for its side-effecting init/
// registration above) expects, with the same search path as Open.
func toPgx5URL(databaseURL string) (string, error) {
	u, err := ParseAddress(databaseURL)
	if err != nil {
		return "", err
	}
	u.Scheme = "pgx5"
	options := u.Query()
	options.Set("search_path", searchPath)
	u.RawQuery = options.Encode()
	return u.String(), nil
}

// WarnIfOverprivileged logs a warning when the connection holds more authority
// than the service needs — superuser, or the ability to reshape the schema at
// runtime.
//
// The least-privilege roles (chuvar_app, chuvar_agent) are created by migration
// but deliberately arrive NOLOGIN and passwordless: a credential belongs to a
// deployment, not to a public repository. That leaves a gap between the roles
// existing and anything using them, and a gap nobody can see is one nobody
// closes — the same reason the custody backend announces DOOR WEDGED OPEN
// rather than quietly being unsealed.
//
// A warning rather than a refusal, on purpose. This describes deployment
// posture, not an authorization decision: refusing would break every existing
// setup at the moment of upgrade, which is how a security control gets reverted
// instead of adopted. It becomes an error once the roles are the documented
// default (see docs/operations.md).
func WarnIfOverprivileged(ctx context.Context, pool *pgxpool.Pool, service string) {
	var role string
	var superuser bool
	if err := pool.QueryRow(ctx,
		`SELECT current_user, rolsuper FROM pg_roles WHERE rolname = current_user`,
	).Scan(&role, &superuser); err != nil {
		// Never fatal: this is an advisory check, and a deployment that has
		// locked down pg_roles shouldn't fail to boot over it.
		slog.Debug("db: could not determine connection privileges", "error", err)
		return
	}

	if superuser {
		slog.Warn("db: connected as a SUPERUSER — this service can bypass every database-level "+
			"control, including the least-privilege roles this deployment already has. "+
			"Grant LOGIN to chuvar_app/chuvar_agent and connect as those instead "+
			"(docs/operations.md, \"Least-privilege database roles\")",
			"service", service, "role", role)
		return
	}

	// A login of the operator's own may switch to the owner without having its rights yet.
	var owner bool
	if err := pool.QueryRow(ctx, trusted+` SELECT EXISTS (SELECT FROM pg_roles JOIN trusted USING (oid) WHERE rolname IN (current_user, session_user))`).Scan(&owner); err == nil && owner {
		slog.Warn("db: connected as the owner of the database, or as a role that may become the owner or a superuser. Whoever has its password can do "+
			`everything (docs/operations.md, "Least-privilege database roles")`, "service", service, "role", role)
		return
	}

	// Not superuser, but can it still create tables? That is the DDL half, and
	// it is worth naming separately: a role can be non-super and still own the
	// schema.
	var canCreate bool
	if err := pool.QueryRow(ctx,
		`SELECT has_schema_privilege(current_user, 'public', 'CREATE')`,
	).Scan(&canCreate); err == nil && canCreate {
		slog.Warn("db: connection can CREATE in schema public — this service holds DDL authority "+
			"it does not need at runtime", "service", service, "role", role)
	}
}
