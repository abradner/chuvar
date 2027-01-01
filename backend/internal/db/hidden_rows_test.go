package db

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"testing"

	"github.com/golang-migrate/migrate/v4"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

const (
	hiddenRowsVersion  = 20261224100000
	beforeKEKWrappings = 20261222000000
	hideFromOwner      = ` ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY`
	giveKeysAway       = `ALTER TABLE kek_wrappings OWNER TO CURRENT_USER; ALTER TABLE kek_wrappings ENABLE ROW LEVEL SECURITY; GRANT ALL ON kek_wrappings TO chuvar_test_owner`
	enrolADevice       = `INSERT INTO reviewer_tokens (label, token_hash, totp_secret_enc) VALUES ('test', '\x01', '\x02')`
)

// ownersDatabase makes a migrated database of its own, because a rollback that fails leaves one that no other test can
// use. It belongs to a role that is no superuser, as with a company that hosts Postgres. The pool is a superuser's, who
// sees every row. The migrations' library is connected as the owner.
func ownersDatabase(t *testing.T) (*pgxpool.Pool, *migrate.Migrate) {
	t.Helper()
	ctx := context.Background()
	server := adminPool(t)
	// The migrations take over only roles that carry the name of the database that they run in.
	comments := map[string]string{"chuvar_app": "", "chuvar_agent": "", "chuvar_broker": ""}
	for role := range comments {
		var comment string
		require.NoError(t, server.QueryRow(ctx, `SELECT quote_literal(shobj_description(to_regrole($1), 'pg_authid'))`, role).Scan(&comment))
		require.NotContains(t, comment, "chuvar_test_rollback", "left by a run that was killed: write the name of the main test database there")
		comments[role] = comment
	}
	putBack := func() {
		for role, comment := range comments {
			execAll(t, server, `COMMENT ON ROLE `+role+` IS `+comment)
		}
	}
	drop := func() {
		execAll(t, server, `DROP DATABASE IF EXISTS chuvar_test_rollback WITH (FORCE)`, `DROP ROLE IF EXISTS chuvar_test_owner`)
	}
	drop()
	t.Cleanup(drop)
	t.Cleanup(putBack)
	execAll(t, server, `CREATE ROLE chuvar_test_owner`, `CREATE DATABASE chuvar_test_rollback`)
	there := func(address string) string {
		u, err := url.Parse(address)
		require.NoError(t, err)
		u.Path = "/chuvar_test_rollback"
		return u.String()
	}
	for role := range comments {
		execAll(t, server, `COMMENT ON ROLE `+role+` IS 'chuvar-role for database chuvar_test_rollback'`)
	}
	require.NoError(t, Migrate(there(testDatabaseURL(t))))
	putBack()
	admin, err := Open(ctx, there(testDatabaseURL(t)))
	require.NoError(t, err)
	t.Cleanup(admin.Close)
	execAll(t, admin, `DO $$ DECLARE t regclass; BEGIN
		FOR t IN SELECT oid FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind = 'r' LOOP EXECUTE format('ALTER TABLE %s OWNER TO chuvar_test_owner', t); END LOOP;
		ALTER FUNCTION public.chuvar_notify_grant_revoked() OWNER TO chuvar_test_owner; ALTER DATABASE chuvar_test_rollback OWNER TO chuvar_test_owner; END $$`)
	m, closeFn, err := migrator(there(connectAs(t, server, "chuvar_test_owner").Config().ConnString()))
	require.NoError(t, err)
	t.Cleanup(closeFn)
	goTo(t, m, hiddenRowsVersion)
	return admin, m
}

func goTo(t *testing.T, m *migrate.Migrate, version uint) {
	t.Helper()
	if err := m.Migrate(version); !errors.Is(err, migrate.ErrNoChange) {
		require.NoError(t, err)
	}
}

// All the way back through the library, as an outside tool does it, and what people do when it fails.
func TestRollBack_RefusesWhileThereAreKeys(t *testing.T) {
	ctx := context.Background()
	hide := `ALTER TABLE kek_wrappings` + hideFromOwner
	for name, prepare := range map[string]func(t *testing.T, admin *pgxpool.Pool, m *migrate.Migrate){
		"visible": func(*testing.T, *pgxpool.Pool, *migrate.Migrate) {},
		"hidden":  func(t *testing.T, admin *pgxpool.Pool, _ *migrate.Migrate) { execAll(t, admin, hide) },
		"hidden before the update, and its down file is skipped": func(t *testing.T, admin *pgxpool.Pool, m *migrate.Migrate) {
			goTo(t, m, tripwireEventsVersion)
			execAll(t, admin, hide)
			goTo(t, m, hiddenRowsVersion)
			require.NoError(t, m.Force(tripwireEventsVersion))
		},
	} {
		t.Run(name, func(t *testing.T) {
			admin, m := ownersDatabase(t)
			require.NoError(t, insertWrapping(ctx, admin))
			prepare(t, admin, m)
			requireKeys := func() {
				t.Helper()
				var n int
				require.NoError(t, admin.QueryRow(ctx, `SELECT count(*) FROM kek_wrappings`).Scan(&n))
				require.Equal(t, 1, n)
			}

			goTo(t, m, tripwireEventsVersion) // works with keys
			require.ErrorContains(t, m.Migrate(beforeKEKWrappings), "the vault is initialised")
			requireKeys()
			require.NoError(t, m.Force(kekWrappingsVersion))
			require.ErrorContains(t, m.Steps(-1), "the vault is initialised")
			requireKeys()

			version, dirty, err := m.Version()
			require.NoError(t, err)
			require.True(t, dirty)
			require.NoError(t, m.Force(int(version)))
			require.NoError(t, m.Steps(-1))
			requireKeys()
		})
	}
	// The older file would find none in it, and may drop it all the same: the schema belongs to the owner of the database.
	t.Run("in someone else's table", func(t *testing.T) {
		admin, m := ownersDatabase(t)
		require.NoError(t, insertWrapping(ctx, admin))
		execAll(t, admin, giveKeysAway)
		require.ErrorContains(t, m.Migrate(beforeKEKWrappings), "row-level security")
		// The guide's way out leads to the older file's own refusal.
		execAll(t, admin, `ALTER TABLE kek_wrappings OWNER TO chuvar_test_owner`, fmt.Sprintf(`UPDATE public.schema_migrations SET version = %d, dirty = false`, hiddenRowsVersion))
		require.ErrorContains(t, m.Migrate(beforeKEKWrappings), "the vault is initialised")
		var n int
		require.NoError(t, admin.QueryRow(ctx, `SELECT count(*) FROM kek_wrappings`).Scan(&n))
		require.Equal(t, 1, n)
	})
	t.Run("none", func(t *testing.T) {
		admin, m := ownersDatabase(t)
		execAll(t, admin, hide)
		goTo(t, m, beforeKEKWrappings)
		var gone bool
		require.NoError(t, admin.QueryRow(ctx, `SELECT to_regclass('public.kek_wrappings') IS NULL`).Scan(&gone))
		require.True(t, gone)
	})
}

func isLatched(t *testing.T, admin *pgxpool.Pool) (latched bool) {
	t.Helper()
	require.NoError(t, admin.QueryRow(context.Background(), `SELECT EXISTS (SELECT FROM enrollment_latch)`).Scan(&latched))
	return latched
}

func TestMigrate_LatchesHiddenEnrolments(t *testing.T) {
	for name, c := range map[string]struct {
		prepare []string
		latched bool
		refusal string
	}{
		"a hidden device": {prepare: []string{enrolADevice, `ALTER TABLE reviewer_tokens` + hideFromOwner}, latched: true},
		"a hidden passkey": {prepare: []string{`WITH r AS (INSERT INTO reviewer_tokens (label, token_hash) VALUES ('test', '\x01') RETURNING id)
			INSERT INTO webauthn_credentials (reviewer_token_id, label, credential_id, public_key, attestation_type) SELECT id, 'test', '\x01', '\x02', 'none' FROM r`,
			`ALTER TABLE webauthn_credentials` + hideFromOwner}, latched: true},
		"the latch hidden too": {prepare: []string{enrolADevice, `ALTER TABLE reviewer_tokens` + hideFromOwner, `ALTER TABLE enrollment_latch` + hideFromOwner}, latched: true},
		"a visible device":     {prepare: []string{enrolADevice}, latched: true},
		"none":                 {prepare: []string{`INSERT INTO reviewer_tokens (label, token_hash) VALUES ('test', '\x01')`, `ALTER TABLE reviewer_tokens` + hideFromOwner}},
		"a device that someone else's table hides": {prepare: []string{enrolADevice, `ALTER TABLE reviewer_tokens OWNER TO CURRENT_USER`,
			`ALTER TABLE reviewer_tokens ENABLE ROW LEVEL SECURITY`, `GRANT SELECT ON reviewer_tokens TO chuvar_test_owner`}, latched: true, refusal: "row-level security"},
		"a device in someone else's table":     {prepare: []string{enrolADevice, `ALTER TABLE reviewer_tokens OWNER TO CURRENT_USER`}, latched: true, refusal: "permission denied for table reviewer_tokens"},
		"keys that someone else's table hides": {prepare: []string{enrolADevice, giveKeysAway}, latched: true, refusal: "row-level security"},
		"a device that the owner may not show": {prepare: []string{enrolADevice, `ALTER TABLE reviewer_tokens OWNER TO CURRENT_USER`,
			`ALTER TABLE reviewer_tokens` + hideFromOwner}, latched: true, refusal: "must be owner of table reviewer_tokens"},
	} {
		t.Run(name, func(t *testing.T) {
			admin, m := ownersDatabase(t)
			goTo(t, m, tripwireEventsVersion)
			execAll(t, admin, c.prepare...)
			err := m.Migrate(hiddenRowsVersion)
			if c.refusal != "" {
				// Nothing is changed, and the guide's way out works.
				require.ErrorContains(t, err, c.refusal)
				require.False(t, isLatched(t, admin))
				execAll(t, admin, `ALTER TABLE reviewer_tokens OWNER TO chuvar_test_owner`, `ALTER TABLE kek_wrappings OWNER TO chuvar_test_owner`,
					fmt.Sprintf(`UPDATE public.schema_migrations SET version = %d, dirty = false`, tripwireEventsVersion))
				err = m.Migrate(hiddenRowsVersion)
			}
			require.NoError(t, err)
			require.Equal(t, c.latched, isLatched(t, admin))
		})
	}
}
