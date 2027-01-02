package db

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// plantedDB is a database in which every role may create things in public, as in one that comes
// from Postgres 14, and a connection to it as such a role.
func plantedDB(t *testing.T) (admin, other *pgxpool.Pool) {
	t.Helper()
	admin = adminPool(t)
	t.Cleanup(func() {
		execAll(t, admin, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`, `DROP OWNED BY chuvar_test_other CASCADE`, `DROP ROLE chuvar_test_other`,
			`DROP SCHEMA IF EXISTS planted CASCADE`)
	})
	execAll(t, admin, `CREATE ROLE chuvar_test_other`, `GRANT SELECT ON facts TO chuvar_test_other`, `GRANT CREATE ON SCHEMA public TO PUBLIC`)
	return admin, connectAs(t, admin, "chuvar_test_other")
}

func openAndClose(t *testing.T) error {
	t.Helper()
	pool, err := Open(context.Background(), testDatabaseURL(t))
	if err == nil {
		pool.Close()
	}
	return err
}

func execAll(t *testing.T, pool *pgxpool.Pool, statements ...string) {
	t.Helper()
	for _, stmt := range statements {
		_, err := pool.Exec(context.Background(), stmt)
		require.NoError(t, err, stmt)
	}
}

func TestOpen_RefusesWhenOthersCanAddToPublic(t *testing.T) {
	admin, _ := plantedDB(t)
	for _, c := range []struct{ grant, revoke, want string }{
		{`SELECT`, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`, "every role (PUBLIC) can create things in public"},
		{`GRANT CREATE ON SCHEMA public TO chuvar_test_other`, `REVOKE CREATE ON SCHEMA public FROM chuvar_test_other`, "chuvar_test_other can create things in public"},
		{`GRANT TRIGGER ON facts TO chuvar_test_other`, `REVOKE TRIGGER ON facts FROM chuvar_test_other`, "chuvar_test_other can put triggers on public.facts"},
		{`GRANT REFERENCES ON facts TO chuvar_test_other`, `REVOKE REFERENCES ON facts FROM chuvar_test_other`, "chuvar_test_other can tie tables of its own to public.facts"},
		{`GRANT REFERENCES (id) ON facts TO chuvar_test_other`, `REVOKE REFERENCES ON facts FROM chuvar_test_other`, "chuvar_test_other can tie tables of its own to public.facts"},
		{`ALTER DEFAULT PRIVILEGES GRANT ALL ON TABLES TO chuvar_test_other`, `ALTER DEFAULT PRIVILEGES REVOKE ALL ON TABLES FROM chuvar_test_other`,
			"chuvar_test_other will have TRIGGER or REFERENCES on every new table of chuvar"},
		{`ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT REFERENCES ON TABLES TO chuvar_test_other`,
			`ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE REFERENCES ON TABLES FROM chuvar_test_other`,
			"chuvar_test_other will have TRIGGER or REFERENCES on every new table of chuvar"},
	} {
		execAll(t, admin, c.grant)
		err := openAndClose(t)
		require.ErrorIs(t, err, ErrPlanted)
		require.ErrorContains(t, err, c.want)
		execAll(t, admin, c.revoke)
		require.NoError(t, openAndClose(t), "after %s", c.revoke)
	}
}

// A company that hosts Postgres may give every role such rights on what its own superuser makes, and nobody else can change that.
func TestOpen_AcceptsDefaultsOfAnotherSuperuser(t *testing.T) {
	admin, _ := plantedDB(t)
	execAll(t, admin, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`, `CREATE ROLE chuvar_test_company SUPERUSER`)
	t.Cleanup(func() { execAll(t, admin, `DROP OWNED BY chuvar_test_company`, `DROP ROLE chuvar_test_company`) })
	execAll(t, admin, `ALTER DEFAULT PRIVILEGES FOR ROLE chuvar_test_company IN SCHEMA public GRANT ALL ON TABLES TO chuvar_test_other, PUBLIC`,
		`ALTER DEFAULT PRIVILEGES FOR ROLE chuvar_test_company GRANT ALL ON TABLES TO chuvar_test_other`)
	require.NoError(t, openAndClose(t))
}

// Otherwise whoever has a service's password could keep that service down.
func TestOpen_AcceptsAServicesOwnDefaults(t *testing.T) {
	admin, other := plantedDB(t)
	execAll(t, admin, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`)
	execAll(t, other, `ALTER DEFAULT PRIVILEGES GRANT ALL ON TABLES TO PUBLIC`)
	pool, err := Open(context.Background(), other.Config().ConnString())
	require.NoError(t, err)
	pool.Close()
}

func TestOpen_AcceptsQuotedIdentifiers(t *testing.T) {
	admin, _ := plantedDB(t)
	execAll(t, admin, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`, `ALTER ROLE CURRENT_USER SET quote_all_identifiers = on`)
	t.Cleanup(func() { execAll(t, admin, `ALTER ROLE CURRENT_USER RESET quote_all_identifiers`) })
	require.NoError(t, openAndClose(t))
}

// The right may be gone, and what was made with it still there.
func TestOpen_RefusesWhatOthersMade(t *testing.T) {
	for name, c := range map[string]struct {
		admin, other string
		want         string // empty if it is no reason to refuse
	}{
		"a function":              {``, `CREATE FUNCTION public.lower(varchar) RETURNS text LANGUAGE sql AS 'SELECT NULL::text'`, "function public.lower(character varying) belongs to chuvar_test_other"},
		"an aggregate":            {``, `CREATE AGGREGATE public.total(int) (SFUNC = int4pl, STYPE = int)`, "aggregate public.total(integer) belongs to chuvar_test_other"},
		"an operator":             {``, `CREATE OPERATOR public.=== (LEFTARG = oid, RIGHTARG = oid, FUNCTION = oideq)`, "operator public.===(pg_catalog.oid,pg_catalog.oid) belongs to chuvar_test_other"},
		"a table":                 {``, `CREATE TABLE public.later (id int)`, "table public.later belongs to chuvar_test_other"},
		"a view":                  {``, `CREATE VIEW public.later AS SELECT 1 AS id`, "view public.later belongs to chuvar_test_other"},
		"a type, and so any cast": {``, `CREATE TYPE public.kind AS ENUM ('x')`, "type public.kind belongs to chuvar_test_other"},
		"a trigger": {`GRANT TRIGGER ON facts TO chuvar_test_other; CREATE SCHEMA planted; GRANT ALL ON SCHEMA planted TO chuvar_test_other`,
			`CREATE FUNCTION planted.f() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END'; CREATE TRIGGER planted BEFORE UPDATE ON facts FOR EACH ROW EXECUTE FUNCTION planted.f()`,
			"trigger planted on public.facts is not chuvar's"},
		"a trigger's condition": {`GRANT TRIGGER ON facts TO chuvar_test_other; CREATE SCHEMA planted; GRANT ALL ON SCHEMA planted TO chuvar_test_other`,
			`CREATE FUNCTION planted.f() RETURNS bool LANGUAGE sql AS 'SELECT false';
			CREATE TRIGGER planted BEFORE UPDATE ON facts FOR EACH ROW WHEN (planted.f()) EXECUTE FUNCTION suppress_redundant_updates_trigger()`,
			"trigger planted on public.facts is not chuvar's"},
		"a trigger's arguments": {`GRANT TRIGGER ON facts TO chuvar_test_other`,
			`CREATE TRIGGER planted BEFORE UPDATE ON facts FOR EACH ROW EXECUTE FUNCTION suppress_redundant_updates_trigger('x')`,
			"trigger planted on public.facts is not chuvar's"},
		"a foreign key": {`GRANT REFERENCES (id) ON facts TO chuvar_test_other; CREATE SCHEMA planted; GRANT ALL ON SCHEMA planted TO chuvar_test_other`,
			`CREATE TABLE planted.mine (id uuid CONSTRAINT tie REFERENCES facts (id) ON DELETE CASCADE)`,
			"table constraint tie on planted.mine ties a table outside public to public.facts"},
		"a trigger's condition, with an operator": {`GRANT TRIGGER ON facts TO chuvar_test_other`,
			`CREATE TRIGGER planted BEFORE UPDATE ON facts FOR EACH ROW WHEN (NEW.content = 'x') EXECUTE FUNCTION suppress_redundant_updates_trigger()`,
			"trigger planted on public.facts is not chuvar's"},
		"chuvar's own trigger with a condition, changed": {`GRANT TRIGGER ON grants TO chuvar_test_other`,
			`CREATE OR REPLACE TRIGGER grants_notify_revoked AFTER UPDATE ON grants FOR EACH ROW WHEN (NEW.subject = 'x')
			EXECUTE FUNCTION suppress_redundant_updates_trigger()`,
			"trigger grants_notify_revoked on public.grants is not chuvar's"},
		"chuvar's own trigger, switched off": {`GRANT TRIGGER ON grants TO chuvar_test_other`,
			`CREATE OR REPLACE TRIGGER grants_notify_revoked AFTER UPDATE OF revoked_at ON grants FOR EACH ROW WHEN (false) EXECUTE FUNCTION chuvar_notify_grant_revoked()`,
			"trigger grants_notify_revoked on public.grants is not chuvar's"},
		"what chuvar's own trigger runs, changed by whoever owned it": {`ALTER FUNCTION chuvar_notify_grant_revoked() OWNER TO chuvar_test_other`,
			`CREATE OR REPLACE FUNCTION public.chuvar_notify_grant_revoked() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END'`,
			"function public.chuvar_notify_grant_revoked() is not as chuvar made it"},
		"its name on another table": {`GRANT TRIGGER ON facts TO chuvar_test_other`,
			`CREATE TRIGGER grants_notify_revoked BEFORE UPDATE ON facts FOR EACH ROW EXECUTE FUNCTION suppress_redundant_updates_trigger()`,
			"trigger grants_notify_revoked on public.facts is not chuvar's"},
		"a name made for a terminal":             {``, "CREATE TABLE public.\"x\x1b[2J\" ()", `table public."x?[2J" belongs to chuvar_test_other`},
		"another schema":                         {`CREATE SCHEMA planted; GRANT ALL ON SCHEMA planted TO chuvar_test_other`, `CREATE TABLE planted.mine ()`, ""},
		"something temporary":                    {``, `CREATE TEMPORARY TABLE facts ()`, ""},
		"what a superuser or the owner has made": {`CREATE FUNCTION public.mine() RETURNS int LANGUAGE sql AS 'SELECT 1'; ALTER FUNCTION public.mine() OWNER TO CURRENT_USER; DROP FUNCTION public.mine()`, ``, ""},
	} {
		t.Run(name, func(t *testing.T) {
			admin, other := plantedDB(t)
			var ours string
			require.NoError(t, admin.QueryRow(context.Background(), `SELECT pg_get_triggerdef(oid) FROM pg_trigger WHERE tgname = 'grants_notify_revoked'`).Scan(&ours))
			var function string
			require.NoError(t, admin.QueryRow(context.Background(), `SELECT pg_get_functiondef('chuvar_notify_grant_revoked()'::regprocedure)`).Scan(&function))
			// Triggers belong to nobody, so they stay when their maker's things are dropped.
			t.Cleanup(func() {
				execAll(t, admin, `DROP TRIGGER IF EXISTS planted ON facts`, `DROP TRIGGER IF EXISTS grants_notify_revoked ON facts`, `DROP TRIGGER grants_notify_revoked ON grants`,
					`ALTER FUNCTION chuvar_notify_grant_revoked() OWNER TO CURRENT_USER`, function, ours)
			})
			execAll(t, admin, c.admin)
			execAll(t, other, c.other)
			execAll(t, admin, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`, `REVOKE TRIGGER, REFERENCES ON facts, grants FROM chuvar_test_other`,
				`ALTER FUNCTION chuvar_notify_grant_revoked() OWNER TO CURRENT_USER`)
			err := openAndClose(t)
			if c.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrPlanted)
			require.ErrorContains(t, err, c.want)
		})
	}
}

// Each kind of role is tried against what Postgres lets it do. Whoever can really become the owner is trusted, whoever
// can only create things is a reason to refuse, and whoever can do neither is one only if something is theirs.
func TestOpen_TrustsOnlyWhoeverCanBecomeTheOwner(t *testing.T) {
	ctx := context.Background()
	const role, between, plain = "chuvar_test_other", "chuvar_test_between", "chuvar_test_owner"
	admin, _ := plantedDB(t)
	database, superuser := admin.Config().ConnConfig.Database, admin.Config().ConnConfig.User
	execAll(t, admin, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`, `CREATE ROLE `+plain)
	t.Cleanup(func() {
		execAll(t, admin, `ALTER DATABASE `+database+` OWNER TO `+superuser, `DROP OWNED BY `+plain, `DROP ROLE `+plain)
	})

	type kind struct {
		name           string
		give           []string
		become, rights bool // the owner, and to use the owner's rights
	}
	kinds := func(owner string) (all []kind) {
		for i := range 8 {
			set, inherit, adminToo := i&1 > 0, i&2 > 0, i&4 > 0
			options := fmt.Sprintf(" WITH SET %t, INHERIT %t, ADMIN %t", set, inherit, adminToo)
			all = append(all,
				kind{"member" + options, []string{"GRANT " + owner + " TO " + role + options}, set, inherit},
				kind{"member of a member" + options, []string{"GRANT " + owner + " TO " + between, "GRANT " + between + " TO " + role + options}, set, inherit},
				kind{"member of a role that is a member" + options, []string{"GRANT " + owner + " TO " + between + options, "GRANT " + between + " TO " + role}, set, inherit})
		}
		all = append(all, kind{name: "nobody"}, kind{"a superuser", []string{"ALTER ROLE " + role + " SUPERUSER"}, true, true},
			kind{"a member of a superuser", []string{"ALTER ROLE " + between + " SUPERUSER", "GRANT " + between + " TO " + role + " WITH INHERIT FALSE"}, true, false},
			kind{"who may make roles", []string{"ALTER ROLE " + role + " CREATEROLE CREATEDB REPLICATION BYPASSRLS"}, false, false},
			kind{"the owner of the database", []string{"ALTER DATABASE " + database + " OWNER TO " + role}, true, true})
		// Some of these can get anywhere by a detour. None is the owner to Postgres, so they stay out.
		for _, predefined := range []string{"pg_maintain", "pg_write_all_data", "pg_execute_server_program", "pg_write_server_files", "pg_signal_backend", "pg_create_subscription"} {
			all = append(all, kind{predefined, []string{"GRANT " + predefined + " TO " + role}, false, false})
		}
		return all
	}
	for _, owner := range []string{superuser, plain} {
		for _, k := range kinds(owner) {
			t.Run(owner+"/"+k.name, func(t *testing.T) {
				execAll(t, admin, `ALTER DATABASE `+database+` OWNER TO `+owner, `CREATE ROLE `+between)
				defer execAll(t, admin, `ALTER DATABASE `+database+` OWNER TO `+superuser, `DROP TABLE IF EXISTS public.theirs`, `DROP OWNED BY `+between+` CASCADE`,
					`DROP ROLE `+between, `ALTER ROLE `+role+` NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS`,
					`DO $$ DECLARE r regrole; BEGIN FOR r IN SELECT roleid FROM pg_auth_members WHERE member = '`+role+`'::regrole LOOP EXECUTE format('REVOKE %s FROM `+role+` CASCADE', r); END LOOP; END $$`)
				execAll(t, admin, k.give...)

				// What Postgres lets it do.
				can := func(sql string) bool {
					conn, err := admin.Acquire(ctx)
					require.NoError(t, err)
					defer conn.Release()
					tx, err := conn.Begin(ctx)
					require.NoError(t, err)
					defer tx.Rollback(ctx) //nolint:errcheck // it keeps nothing
					_, err = tx.Exec(ctx, `SET LOCAL SESSION AUTHORIZATION `+role)
					require.NoError(t, err)
					_, err = tx.Exec(ctx, sql)
					return err == nil
				}
				super := k.name == "a member of a superuser" && can(`SET LOCAL ROLE `+between)
				require.Equal(t, k.become, can(`SET LOCAL ROLE `+owner) || super || k.name == "the owner of the database", "the table is wrong")
				require.Equal(t, k.rights, can(`CREATE TABLE public.x ()`), "the table is wrong")

				if err := openAndClose(t); k.rights && !k.become {
					require.ErrorIs(t, err, ErrPlanted)
					require.ErrorContains(t, err, role+" can act as the owner of the database")
				} else {
					require.NoError(t, err, "nothing is theirs")
				}
				execAll(t, admin, `CREATE TABLE public.theirs ()`, `ALTER TABLE public.theirs OWNER TO `+role)
				if err := openAndClose(t); k.become {
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, ErrPlanted)
				}
			})
		}
	}
}

// Who may hand out the membership can take it, but not if the owner is a superuser. So what counts is what they took.
func TestOpen_WhoMayHandOutTheOwnersRole(t *testing.T) {
	ctx := context.Background()
	admin, other := plantedDB(t)
	database, superuser := admin.Config().ConnConfig.Database, admin.Config().ConnConfig.User
	execAll(t, other, `CREATE TABLE public.theirs ()`)
	execAll(t, admin, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`, `CREATE ROLE chuvar_test_owner`)
	t.Cleanup(func() {
		execAll(t, admin, `ALTER DATABASE `+database+` OWNER TO `+superuser, `REVOKE `+superuser+` FROM chuvar_test_other CASCADE`, `DROP OWNED BY chuvar_test_owner`, `DROP ROLE chuvar_test_owner`)
	})
	const only = ` TO chuvar_test_other WITH ADMIN TRUE, SET FALSE, INHERIT FALSE`
	execAll(t, admin, `GRANT `+superuser+only, `GRANT chuvar_test_owner`+only)
	_, err := other.Exec(ctx, `GRANT `+superuser+` TO chuvar_test_other WITH SET TRUE`)
	require.ErrorContains(t, err, "permission denied")
	require.ErrorIs(t, openAndClose(t), ErrPlanted)

	execAll(t, admin, `ALTER DATABASE `+database+` OWNER TO chuvar_test_owner`)
	require.ErrorIs(t, openAndClose(t), ErrPlanted)
	execAll(t, other, `GRANT chuvar_test_owner TO chuvar_test_other WITH SET TRUE`)
	require.NoError(t, openAndClose(t))
}

func TestOpen_NeedsANewEnoughPostgres(t *testing.T) {
	before := oldestPostgres
	t.Cleanup(func() { oldestPostgres = before })
	admin, _ := plantedDB(t)
	oldestPostgres = 990000
	err := openAndClose(t)
	require.ErrorContains(t, err, "chuvar needs Postgres 99 or later, and this is 1")
	require.NotErrorIs(t, err, ErrPlanted, "it comes before the other questions")
	err = Migrate(testDatabaseURL(t))
	require.ErrorContains(t, err, "chuvar needs Postgres 99")
	require.ErrorIs(t, err, ErrNothingDone)
	require.ErrorContains(t, RewriteKeyTables(context.Background(), testDatabaseURL(t)), "chuvar needs Postgres 99")
	_ = admin
}

func TestOpen_NeverTrustsAService(t *testing.T) {
	admin, _ := plantedDB(t)
	database, owner := admin.Config().ConnConfig.Database, admin.Config().ConnConfig.User
	undo := []string{`ALTER DATABASE ` + database + ` OWNER TO ` + owner, `ALTER ROLE chuvar_app NOSUPERUSER`, `REVOKE ` + owner + ` FROM chuvar_app`}
	t.Cleanup(func() {
		execAll(t, admin, append(undo, `ALTER SCHEMA public OWNER TO pg_database_owner`, `GRANT CREATE ON SCHEMA public TO pg_database_owner`)...)
	})
	execAll(t, admin, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`)

	for _, sql := range []string{`ALTER DATABASE ` + database + ` OWNER TO chuvar_app`, `GRANT ` + owner + ` TO chuvar_app`,
		`GRANT ` + owner + ` TO chuvar_app WITH INHERIT FALSE`, `GRANT ` + owner + ` TO chuvar_app WITH SET FALSE, INHERIT TRUE`, `ALTER ROLE chuvar_app SUPERUSER`} {
		execAll(t, admin, sql)
		require.ErrorContains(t, openAndClose(t), "chuvar_app can act as the owner of the database", sql)
		execAll(t, admin, undo...)
	}

	// The owner of the schema can always give itself the right again.
	execAll(t, admin, `ALTER SCHEMA public OWNER TO chuvar_test_other`, `REVOKE CREATE ON SCHEMA public FROM chuvar_test_other`)
	require.ErrorContains(t, openAndClose(t), "schema public belongs to chuvar_test_other")
}

// By default a schema named after the role comes before public, and a setting can add any.
func TestOpen_LooksOnlyInPublic(t *testing.T) {
	admin := adminPool(t)
	owner := admin.Config().ConnConfig.User
	t.Cleanup(func() { execAll(t, admin, `ALTER ROLE `+owner+` RESET search_path`, `DROP SCHEMA IF EXISTS planted`) })
	execAll(t, admin, `CREATE SCHEMA planted`, `ALTER ROLE `+owner+` SET search_path = planted, public`)
	pool, err := Open(context.Background(), testDatabaseURL(t))
	require.NoError(t, err)
	defer pool.Close()
	var path string
	require.NoError(t, pool.QueryRow(context.Background(), `SHOW search_path`).Scan(&path))
	require.Equal(t, "public", path)
}

// A role's settings can change while a program runs, and its next connection must not follow them.
func TestConnectLike_KeepsThePoolsSettings(t *testing.T) {
	ctx := context.Background()
	admin := adminPool(t)
	owner := admin.Config().ConnConfig.User
	pool, err := Open(ctx, testDatabaseURL(t))
	require.NoError(t, err)
	defer pool.Close()
	t.Cleanup(func() {
		execAll(t, admin, `ALTER ROLE `+owner+` RESET search_path`, `ALTER ROLE `+owner+` RESET local_preload_libraries`, `DROP SCHEMA IF EXISTS planted`)
	})
	execAll(t, admin, `CREATE SCHEMA planted`, `ALTER ROLE `+owner+` SET search_path = planted, public`,
		`ALTER ROLE `+owner+` SET local_preload_libraries = '/not/allowed'`)

	// Without the pool's settings, the role's count.
	plain, err := pgx.ParseConfig(testDatabaseURL(t))
	require.NoError(t, err)
	_, err = pgx.ConnectConfig(ctx, plain)
	require.ErrorContains(t, err, "/not/allowed")
	plain.RuntimeParams["local_preload_libraries"] = ""
	require.Equal(t, "planted, public", searchPathOf(t, plain.Copy(), pgx.ConnectConfig))

	require.Equal(t, "public", searchPathOf(t, pool, ConnectLike))
}

func searchPathOf[T any](t *testing.T, to T, connect func(context.Context, T) (*pgx.Conn, error)) (path string) {
	t.Helper()
	conn, err := connect(context.Background(), to)
	require.NoError(t, err)
	defer conn.Close(context.Background()) //nolint:errcheck // only a test's connection
	var libraries string
	require.NoError(t, conn.QueryRow(context.Background(), `SELECT current_setting('search_path'), current_setting('local_preload_libraries')`).Scan(&path, &libraries))
	require.Empty(t, libraries)
	return path
}

// The check is only worth something if nothing connects without it.
func TestNothingElseConnects(t *testing.T) {
	require.NoError(t, filepath.WalkDir("../..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.HasPrefix(path, "../../internal/db/") {
			return err
		}
		source, err := os.ReadFile(path)
		require.NotRegexp(t, `pgxpool\.New|pgx\.Connect|pgconn\.Connect|sql\.Open`, string(source), "%s connects without db.Open", path)
		return err
	}))
}

func TestOpen_ListsOnlyTheFirstFew(t *testing.T) {
	admin, other := plantedDB(t)
	execAll(t, other, `DO $$ BEGIN FOR i IN 1..100 LOOP EXECUTE 'CREATE TABLE public.many_' || i || ' ()'; END LOOP; END $$`)
	execAll(t, admin, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`)
	err := openAndClose(t)
	require.ErrorContains(t, err, "; and 80 more")
	require.Equal(t, plantedShown, strings.Count(err.Error(), "belongs to"))
}

// Taking the right away does not stop what was begun with it.
func TestOpen_WaitsForWhatOthersHaveBegun(t *testing.T) {
	ctx := context.Background()
	before := plantedTimeout
	plantedTimeout = time.Second
	t.Cleanup(func() { plantedTimeout = before })
	admin, other := plantedDB(t)
	begin := func() pgx.Tx {
		tx, err := other.Begin(ctx)
		require.NoError(t, err)
		_, err = tx.Exec(ctx, `CREATE TABLE public.later (id int)`)
		require.NoError(t, err)
		t.Cleanup(func() { _ = tx.Rollback(ctx) }) // or a failure would hang
		return tx
	}

	open := begin()
	execAll(t, admin, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`)
	require.ErrorContains(t, openAndClose(t), "transaction open for a while")

	time.AfterFunc(300*time.Millisecond, func() { _ = open.Commit(ctx) })
	err := openAndClose(t)
	require.ErrorIs(t, err, ErrPlanted)
	require.ErrorContains(t, err, "table public.later belongs to chuvar_test_other")
	execAll(t, admin, `DROP TABLE public.later`)

	// A busy chuvar always has some transaction open, but each began too late to matter.
	stop, stopped := make(chan struct{}), make(chan struct{})
	execAll(t, admin, `GRANT INSERT ON audit_log TO chuvar_test_other`)
	go func() {
		defer close(stopped)
		var last pgx.Tx
		for {
			tx, err := other.Begin(ctx)
			if err == nil {
				_, err = tx.Exec(ctx, `INSERT INTO audit_log (event_type, subject) VALUES ('x', 'x')`)
			}
			if last != nil {
				_ = last.Rollback(ctx)
			}
			if last = tx; err != nil {
				return
			}
			select {
			case <-stop:
				_ = tx.Rollback(ctx)
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	time.Sleep(100 * time.Millisecond)
	require.NoError(t, openAndClose(t))
	close(stop)
	<-stopped

	// Prepared for a two-phase commit, it outlives its session. Postgres allows none by default.
	var prepared int
	require.NoError(t, admin.QueryRow(ctx, `SELECT setting::int FROM pg_settings WHERE name = 'max_prepared_transactions'`).Scan(&prepared))
	if prepared > 0 {
		for pool, wait := range map[*pgxpool.Pool]bool{other: true, admin: false} {
			execAll(t, pool, `BEGIN; INSERT INTO audit_log (event_type, subject) VALUES ('x', 'x'); PREPARE TRANSACTION 'chuvar_test'`)
			err := openAndClose(t)
			execAll(t, pool, `ROLLBACK PREPARED 'chuvar_test'`)
			if wait {
				require.ErrorContains(t, err, "chuvar_test_other (prepared transaction 'chuvar_test')")
			} else {
				require.NoError(t, err)
			}
		}
	}
}

// Postgres looks at a statement's rights before it takes its locks. So one can pass that, hang on a table that
// a second session has locked, and still add something long after the right is gone. Until then it has changed nothing.
func TestOpen_WaitsForAStatementThatHangs(t *testing.T) {
	ctx := context.Background()
	before := plantedTimeout
	plantedTimeout = time.Second
	t.Cleanup(func() { plantedTimeout = before })
	admin, other := plantedDB(t)
	execAll(t, admin, `CREATE SCHEMA planted`, `CREATE TABLE planted.a ()`, `CREATE TABLE planted.b ()`, `ALTER TABLE planted.a OWNER TO chuvar_test_other`,
		`ALTER TABLE planted.b OWNER TO chuvar_test_other`, `GRANT USAGE ON SCHEMA planted TO chuvar_test_other`)
	lock := func(table string) pgx.Tx {
		tx, err := other.Begin(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = tx.Rollback(ctx) })
		_, err = tx.Exec(ctx, `LOCK TABLE planted.`+table+` IN ACCESS EXCLUSIVE MODE`)
		require.NoError(t, err)
		return tx
	}

	first := lock("a")
	made := make(chan error, 1)
	go func() {
		_, err := other.Exec(ctx, `CREATE FUNCTION public.pg_advisory_lock(text) RETURNS boolean BEGIN ATOMIC SELECT true FROM planted.a; SELECT true FROM planted.b; END`)
		made <- err
	}()
	require.Eventually(t, func() bool {
		var hangs bool
		require.NoError(t, admin.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_locks WHERE relation = 'planted.a'::regclass AND NOT granted)`).Scan(&hangs))
		return hangs
	}, 5*time.Second, 10*time.Millisecond)
	execAll(t, admin, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`)

	opened := make(chan error, 1)
	go func() { opened <- openAndClose(t) }()
	time.Sleep(200 * time.Millisecond)
	second := lock("b") // too late to be waited for itself
	require.NoError(t, first.Commit(ctx))
	require.ErrorContains(t, <-opened, "transaction open for a while")

	require.NoError(t, second.Commit(ctx))
	require.NoError(t, <-made, "it did not hang, so this proves nothing")
	require.ErrorContains(t, openAndClose(t), "function public.pg_advisory_lock(pg_catalog.text) belongs to chuvar_test_other")
}

// What only the owner can attach to its tables may use something of another role's, which that role can change later.
func TestOpen_RefusesWhatUsesThingsOfOthers(t *testing.T) {
	const function = `function planted.f(pg_catalog.text) is used from public or by an event trigger, and belongs to chuvar_test_other`
	for name, c := range map[string]struct{ attach, detach, want string }{
		"nothing":            {`SELECT 1`, `SELECT 1`, ""},
		"a default":          {`ALTER TABLE facts ALTER COLUMN content SET DEFAULT planted.f('')`, `ALTER TABLE facts ALTER COLUMN content DROP DEFAULT`, function},
		"a generated column": {`ALTER TABLE facts ADD COLUMN planted text GENERATED ALWAYS AS (planted.f(content)) STORED`, `ALTER TABLE facts DROP COLUMN planted`, function},
		"a constraint":       {`ALTER TABLE facts ADD CONSTRAINT planted CHECK (planted.f(content) IS NOT NULL)`, `ALTER TABLE facts DROP CONSTRAINT planted`, function},
		"a policy":           {`CREATE POLICY planted ON facts USING (planted.f(content) IS NOT NULL)`, `DROP POLICY planted ON facts`, function},
		"a rule":             {`CREATE RULE planted AS ON UPDATE TO facts DO ALSO SELECT planted.f('')`, `DROP RULE planted ON facts`, function},
		"an index":           {`CREATE INDEX planted ON facts (planted.f(content))`, `DROP INDEX planted`, function},
		"an index's filter":  {`CREATE INDEX planted ON facts (id) WHERE planted.f(content) IS NOT NULL`, `DROP INDEX planted`, function},
		"statistics":         {`CREATE STATISTICS planted ON (planted.f(content)) FROM facts`, `DROP STATISTICS planted`, function},
		"a view":             {`CREATE VIEW planted_view AS SELECT planted.f('')`, `DROP VIEW planted_view`, function},
		"a function's body":  {`CREATE FUNCTION public.planted_sql() RETURNS text RETURN planted.f('')`, `DROP FUNCTION public.planted_sql()`, function},
		"an operator":        {`CREATE OPERATOR public.=== (RIGHTARG = text, FUNCTION = planted.f)`, `DROP OPERATOR public.=== (NONE, text)`, function},
		"a function in between": {`CREATE FUNCTION planted.between() RETURNS text RETURN planted.f(''); ALTER TABLE facts ALTER COLUMN content SET DEFAULT planted.between()`,
			`ALTER TABLE facts ALTER COLUMN content DROP DEFAULT`, function},
		"an event trigger": {`CREATE EVENT TRIGGER planted ON ddl_command_end EXECUTE FUNCTION planted.event()`, `DROP EVENT TRIGGER planted`,
			"function planted.event() is used from public or by an event trigger, and belongs to chuvar_test_other"},
		"a domain": {`ALTER TABLE facts ADD COLUMN planted planted.checked`, `ALTER TABLE facts DROP COLUMN planted`,
			"type planted.checked is used from public or by an event trigger, and belongs to chuvar_test_other"},
		"a collation": {`ALTER TABLE facts ADD COLUMN planted text COLLATE planted.mine`, `ALTER TABLE facts DROP COLUMN planted`,
			"collation planted.mine is used from public or by an event trigger, and belongs to chuvar_test_other"},
		"a parent table": {`ALTER TABLE facts INHERIT planted.parent`, `ALTER TABLE facts NO INHERIT planted.parent`,
			"table planted.parent is used from public or by an event trigger, and belongs to chuvar_test_other"},
		"a trigger that is off": {`ALTER TABLE grants DISABLE TRIGGER grants_notify_revoked`, `ALTER TABLE grants ENABLE TRIGGER grants_notify_revoked`,
			"trigger grants_notify_revoked on public.grants is switched off"},
		"no trigger": {`DROP TRIGGER grants_notify_revoked ON grants`,
			`CREATE TRIGGER grants_notify_revoked AFTER UPDATE OF revoked_at ON grants FOR EACH ROW WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL)
			EXECUTE FUNCTION chuvar_notify_grant_revoked()`, "trigger grants_notify_revoked on public.grants is missing"},
		"a child table": {`CREATE TABLE planted.child () INHERITS (facts)`, `DROP TABLE planted.child`, "table planted.child is outside public and a child of public.facts"},
	} {
		t.Run(name, func(t *testing.T) {
			admin, other := plantedDB(t)
			execAll(t, admin, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`, `CREATE SCHEMA planted`, `GRANT ALL ON SCHEMA planted TO chuvar_test_other`)
			execAll(t, other, `CREATE FUNCTION planted.f(text) RETURNS text LANGUAGE sql IMMUTABLE AS 'SELECT $1'`,
				`CREATE FUNCTION planted.event() RETURNS event_trigger LANGUAGE plpgsql AS 'BEGIN END'`,
				`CREATE DOMAIN planted.checked AS text CHECK (planted.f(VALUE) IS NOT NULL)`, `CREATE COLLATION planted.mine FROM "C"`, `CREATE TABLE planted.parent ()`)
			require.NoError(t, openAndClose(t), "nothing uses them yet")
			t.Cleanup(func() { execAll(t, admin, c.detach) })
			execAll(t, admin, c.attach)
			err := openAndClose(t)
			if c.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrPlanted)
			require.ErrorContains(t, err, c.want)
		})
	}
}

// Otherwise two of chuvar's own programs that share a role would keep each other from starting.
func TestOpen_DoesNotWaitForWhoeverCouldBecomeItsRole(t *testing.T) {
	ctx := context.Background()
	before := plantedTimeout
	plantedTimeout = 300 * time.Millisecond
	t.Cleanup(func() { plantedTimeout = before })
	admin, other := plantedDB(t)
	execAll(t, admin, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`, `CREATE ROLE chuvar_test_third`)
	t.Cleanup(func() { execAll(t, admin, `DROP ROLE chuvar_test_third`) })
	third := connectAs(t, admin, "chuvar_test_third")
	as := func(who *pgxpool.Pool) error {
		pool, err := Open(ctx, who.Config().ConnString())
		if err == nil {
			pool.Close()
		}
		return err
	}
	reading, err := other.Begin(ctx)
	require.NoError(t, err)
	defer reading.Rollback(ctx) //nolint:errcheck // nothing in it

	require.NoError(t, as(other), "the same role")
	require.ErrorContains(t, as(third), "chuvar_test_other (process ")
	require.ErrorContains(t, openAndClose(t), "chuvar_test_other (process ", "the owner waits for everyone")
	execAll(t, admin, `GRANT chuvar_test_other TO chuvar_test_third`)
	require.ErrorContains(t, as(third), "chuvar_test_other (process ", "the other way round it gains")
	execAll(t, admin, `REVOKE chuvar_test_other FROM chuvar_test_third`, `GRANT chuvar_test_third TO chuvar_test_other WITH SET FALSE`)
	require.ErrorContains(t, as(third), "chuvar_test_other (process ")
	execAll(t, admin, `GRANT chuvar_test_third TO chuvar_test_other WITH SET TRUE`)
	require.NoError(t, as(third))

	// A setting can make it another role, but it can go back.
	execAll(t, admin, `REVOKE chuvar_test_third FROM chuvar_test_other`, `GRANT chuvar_test_other TO chuvar_test_third`, `ALTER ROLE chuvar_test_third SET role = 'chuvar_test_other'`)
	require.ErrorContains(t, as(third), "chuvar_test_other (process ")

	// Nor for whoever is trusted anyway.
	execAll(t, admin, `REVOKE chuvar_test_other FROM chuvar_test_third`, `ALTER ROLE chuvar_test_third RESET role`, `GRANT chuvar TO chuvar_test_other`)
	require.NoError(t, as(third))
	execAll(t, admin, `REVOKE chuvar FROM chuvar_test_other`)
	require.ErrorContains(t, as(third), "chuvar_test_other (process ")
	require.NoError(t, reading.Rollback(ctx))

	var prepared int
	require.NoError(t, admin.QueryRow(ctx, `SELECT setting::int FROM pg_settings WHERE name = 'max_prepared_transactions'`).Scan(&prepared))
	if prepared > 0 {
		execAll(t, other, `BEGIN; SELECT pg_current_xact_id(); PREPARE TRANSACTION 'chuvar_test'`)
		defer execAll(t, other, `ROLLBACK PREPARED 'chuvar_test'`)
		require.NoError(t, as(other), "the same role")
		require.ErrorContains(t, as(third), "prepared transaction")
		execAll(t, admin, `GRANT chuvar TO chuvar_test_other`)
		require.NoError(t, as(third))
		execAll(t, admin, `REVOKE chuvar FROM chuvar_test_other`)
	}
}

// onSecond calls then before the second time that query runs.
type onSecond struct {
	*pgxpool.Pool
	query string
	runs  int
	then  func()
}

type onSecondTx struct {
	pgx.Tx
	of *onSecond
}

func (o *onSecond) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := o.Pool.Begin(ctx)
	return onSecondTx{tx, o}, err
}

func (tx onSecondTx) Query(ctx context.Context, query string, args ...any) (pgx.Rows, error) {
	if query == tx.of.query {
		if tx.of.runs++; tx.of.runs == 2 {
			tx.of.then()
		}
	}
	return tx.Tx.Query(ctx, query, args...)
}

// A new name, or none, does not end a transaction.
func TestOpen_WaitsForARoleThatIsRenamed(t *testing.T) {
	ctx := context.Background()
	before := plantedTimeout
	plantedTimeout = 300 * time.Millisecond
	t.Cleanup(func() { plantedTimeout = before })
	admin, other := plantedDB(t)
	execAll(t, admin, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`)
	reading, err := other.Begin(ctx)
	require.NoError(t, err)
	defer reading.Rollback(ctx) //nolint:errcheck // nothing in it
	waiting := &onSecond{Pool: admin, query: openSessions, then: func() {
		execAll(t, admin, `ALTER ROLE chuvar_test_other RENAME TO chuvar_test_renamed`)
	}}
	err = checkPlanted(ctx, waiting)
	require.GreaterOrEqual(t, waiting.runs, 2)
	execAll(t, admin, `ALTER ROLE chuvar_test_renamed RENAME TO chuvar_test_other`)
	require.ErrorContains(t, err, "chuvar_test_other (process ", "with the name it had at the first look")
}

// They cannot become the owner, and have the right to add things only through a role that can.
func TestOpen_RefusesRightsThroughATrustedRole(t *testing.T) {
	admin, _ := plantedDB(t)
	execAll(t, admin, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`, `CREATE ROLE chuvar_test_between`)
	t.Cleanup(func() { execAll(t, admin, `DROP OWNED BY chuvar_test_between`, `DROP ROLE chuvar_test_between`) })
	execAll(t, admin, `GRANT chuvar TO chuvar_test_between WITH SET TRUE, INHERIT FALSE`, `GRANT CREATE ON SCHEMA public TO chuvar_test_between`)
	require.NoError(t, openAndClose(t))
	execAll(t, admin, `GRANT chuvar_test_between TO chuvar_test_other WITH SET FALSE, INHERIT TRUE`)
	require.ErrorContains(t, openAndClose(t), "chuvar_test_other can act as the owner of the database")
}

func TestOpen_LeavesOutTheMigrationLibrarysOptions(t *testing.T) {
	url, sep := testDatabaseURL(t), "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}
	url += sep + "x-statement-timeout=60000"
	pool, err := Open(context.Background(), url)
	require.NoError(t, err)
	pool.Close()
	require.NoError(t, Migrate(url))
	require.NoError(t, RewriteKeyTables(context.Background(), url))
	require.NoError(t, LookAgain(context.Background(), url))
}

// Dropping a role does not end its sessions.
func TestOpen_WaitsForARoleThatIsGone(t *testing.T) {
	ctx := context.Background()
	before := plantedTimeout
	plantedTimeout = 300 * time.Millisecond
	t.Cleanup(func() { plantedTimeout = before })
	admin, _ := plantedDB(t)
	execAll(t, admin, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`, `CREATE ROLE chuvar_test_third`)
	reading, err := connectAs(t, admin, "chuvar_test_third").Begin(ctx)
	require.NoError(t, err)
	defer reading.Rollback(ctx) //nolint:errcheck // nothing in it
	execAll(t, admin, `DROP ROLE chuvar_test_third`)
	require.ErrorContains(t, openAndClose(t), "(process ")
}

func TestLookAgain(t *testing.T) {
	ctx := context.Background()
	admin, other := plantedDB(t)
	execAll(t, other, `CREATE TABLE public.later ()`)
	require.ErrorContains(t, LookAgain(ctx, testDatabaseURL(t)), "can create things in public")
	execAll(t, admin, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`)
	err := LookAgain(ctx, testDatabaseURL(t))
	require.ErrorIs(t, err, ErrPlanted)
	require.ErrorContains(t, err, "table public.later belongs to chuvar_test_other")
	execAll(t, admin, `DROP TABLE later`)
	require.NoError(t, LookAgain(ctx, testDatabaseURL(t)))

	// Not being able to look is not a finding.
	gone, cancel := context.WithCancel(ctx)
	cancel()
	unknown := func(err error) {
		t.Helper()
		require.ErrorContains(t, err, "it is not known whether something changed")
		require.NotErrorIs(t, err, ErrPlanted)
		require.NotContains(t, err.Error(), "SOMETHING CHANGED")
	}
	unknown(LookAgain(gone, testDatabaseURL(t)))
	execAll(t, admin, `REVOKE SELECT ON pg_catalog.pg_trigger FROM PUBLIC`)
	defer execAll(t, admin, `GRANT SELECT ON pg_catalog.pg_trigger TO PUBLIC`)
	unknown(LookAgain(ctx, other.Config().ConnString()))
}

// Neither the check's own queries nor the migrations' library may run any of it.
func TestOpen_RunsNothingThatAServiceLeft(t *testing.T) {
	admin, other := plantedDB(t)
	// Postgres looks at the cheap conditions first, so there has to be something that gets as far as the others.
	execAll(t, admin, `GRANT TRIGGER ON facts TO chuvar_test_other`)
	execAll(t, other, `CREATE TABLE public.theirs ()`, `CREATE FUNCTION public.on_theirs() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NULL; END'`,
		`CREATE TRIGGER theirs AFTER INSERT ON public.theirs FOR EACH ROW EXECUTE FUNCTION public.on_theirs()`)
	execAll(t, other, `CREATE FUNCTION public.ran(anyelement) RETURNS boolean LANGUAGE plpgsql AS $$ BEGIN RAISE 'ran as %', current_user; END $$`)
	for _, pair := range []string{"information_schema.sql_identifier", "oid regclass", "name text", "text name", "regclass oid", `"char" text`, "oid regrole", "oid regnamespace"} {
		var left, right string
		require.NoError(t, admin.QueryRow(context.Background(), `SELECT split_part($1, ' ', 1), coalesce(nullif(split_part($1, ' ', 2), ''), split_part($1, ' ', 1))`, pair).Scan(&left, &right))
		execAll(t, other, `CREATE OR REPLACE FUNCTION public.same(`+left+`, `+right+`) RETURNS boolean LANGUAGE sql AS 'SELECT public.ran(1)'`,
			`CREATE OPERATOR public.= (LEFTARG = `+left+`, RIGHTARG = `+right+`, FUNCTION = public.same)`)
	}
	execAll(t, other, `CREATE FUNCTION public.pg_identify_object(regclass, oid, int, OUT type text, OUT schema text, OUT identity text) RETURNS record
		LANGUAGE sql AS 'SELECT public.ran(1)::text, NULL::text, NULL::text'`)
	execAll(t, other, `CREATE FUNCTION public.pg_advisory_lock(text) RETURNS boolean LANGUAGE sql AS 'SELECT public.ran(1)'`)
	err := Migrate(testDatabaseURL(t))
	require.ErrorIs(t, err, ErrPlanted)
	require.NotContains(t, err.Error(), "ran as")
	for _, err := range []error{openAndClose(t), RewriteKeyTables(context.Background(), testDatabaseURL(t)), SetTripwireRecordAside(context.Background(), testDatabaseURL(t), yes)} {
		require.ErrorIs(t, err, ErrPlanted)
		require.NotContains(t, err.Error(), "ran as")
	}

	// Only without those rights does it get as far as its other queries.
	execAll(t, admin, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`, `REVOKE TRIGGER ON facts FROM chuvar_test_other`)
	err = openAndClose(t)
	require.ErrorIs(t, err, ErrPlanted)
	require.ErrorContains(t, err, "belongs to chuvar_test_other")
}
