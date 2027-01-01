package db

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

var errUndo = errors.New("undo")

// undone runs fn as the owner in a transaction that is taken back.
func undone(t *testing.T, admin *pgxpool.Pool, fn func(ctx context.Context, tx pgx.Tx)) {
	t.Helper()
	ctx := context.Background()
	require.ErrorIs(t, pgx.BeginFunc(ctx, admin, func(tx pgx.Tx) error {
		fn(ctx, tx)
		return errUndo
	}), errUndo)
}

// byGuide takes a right away as the guide tells the operator to, going by its line alone.
func byGuide(t *testing.T, line string) string {
	t.Helper()
	line, note, _ := strings.Cut(line, " (")
	if who, column, ok := strings.Cut(note, ") on "); ok { // that was a column
		line, note = line+" ("+who+") on "+column, ""
		if before, after, ok := strings.Cut(line, " (granted"); ok {
			line, note = before, "granted"+after
		}
	}
	who, what, ok := strings.Cut(line, ": ")
	require.True(t, ok, line)
	what = strings.TrimSuffix(strings.TrimSuffix(what, " WITH GRANT OPTION"), " WITH ADMIN OPTION")
	var statement string
	if role, ok := strings.CutPrefix(what, "member of the role "); ok {
		statement = "REVOKE " + role + " FROM " + who + " CASCADE"
	} else if right, kinds, ok := strings.Cut(what, " on all "); ok {
		kinds, schema, _ := strings.Cut(kinds, " still to be made")
		maker := strings.TrimSuffix(strings.TrimPrefix(note, "when "), " makes them)")
		statement = "ALTER DEFAULT PRIVILEGES FOR ROLE " + maker + schema + " REVOKE " + right + " ON " + kinds + " FROM " + who
	} else if strings.Contains(what, " on ") {
		statement = "REVOKE " + what + " FROM " + who + " CASCADE"
	} else {
		statement = "ALTER ROLE " + who + " NO" + what
	}
	if _, giver, ok := strings.Cut(note, "granted by "); ok {
		statement = "SET ROLE " + strings.TrimSuffix(giver, ")") + "; " + statement + "; RESET ROLE"
	}
	return statement
}

// A migration that changes what apiserver's role can do has to say so in the file. To
// write it anew: UPDATE_RIGHTS=1 go test ./internal/db -run TestApiserverRights
func TestApiserverRights(t *testing.T) {
	undone(t, tripwireDB(t), func(ctx context.Context, tx pgx.Tx) {
		all, err := rights(ctx, tx)
		require.NoError(t, err)
		var file strings.Builder
		for _, r := range all {
			require.Equal(t, "chuvar_app", r.Who, "%s", r)
			file.WriteString(r.Text + "\n")
		}
		if os.Getenv("UPDATE_RIGHTS") != "" {
			require.NoError(t, os.WriteFile("apiserver_rights.txt", []byte(file.String()), 0o644))
			return
		}
		require.Equal(t, apiserverRights, file.String())
	})
}

// It would start, and stop at the first query that needs the right.
func TestCheckRights_Missing(t *testing.T) {
	ctx := context.Background()
	admin := tripwireDB(t)
	app := connectAs(t, admin, "chuvar_app")
	require.NoError(t, CheckRights(ctx, app))
	for takeAway, want := range map[string]string{
		`REVOKE INSERT ON audit_log FROM chuvar_app`: "INSERT on table public.audit_log",
		`ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE SELECT ON TABLES FROM chuvar_app; REVOKE UPDATE ON facts FROM chuvar_app`: "SELECT on all tables still to be made in schema public; UPDATE on table public.facts",
	} {
		execAll(t, admin, takeAway)
		for _, pool := range []*pgxpool.Pool{app, admin} {
			err := CheckRights(ctx, pool)
			require.ErrorIs(t, err, ErrMissingRights)
			require.ErrorContains(t, err, want)
		}
		// What is too much weighs more.
		execAll(t, admin, `GRANT DELETE ON audit_log TO chuvar_app`)
		require.ErrorIs(t, CheckRights(ctx, app), ErrTooManyRights)
		_, _, err := ResetRights(ctx, testDatabaseURL(t))
		require.NoError(t, err)
		require.NoError(t, CheckRights(ctx, app))
	}
	// Neither -reset-rights nor this binary can help an apiserver that is older than the database.
	latest, err := latestEmbeddedVersion()
	require.NoError(t, err)
	execAll(t, admin, `REVOKE INSERT ON audit_log FROM chuvar_app`, `UPDATE schema_migrations SET version = version + 1`)
	err = CheckRights(ctx, app)
	execAll(t, admin, fmt.Sprintf(`UPDATE schema_migrations SET version = %d`, latest), `GRANT INSERT ON audit_log TO chuvar_app`)
	require.ErrorIs(t, err, ErrMissingRights)
	require.ErrorContains(t, err, "older than the database")

	// The way out is another one if the record itself is broken.
	execAll(t, admin, `DROP TABLE tripwire_events`)
	require.NoError(t, CheckRights(ctx, app))
	require.ErrorIs(t, CheckTripwire(ctx, app), ErrTripwireRecord)
}

// Every way that Postgres has of giving a role a right, and those that are none.
func TestExcessRights(t *testing.T) {
	admin := tripwireDB(t)
	owner := admin.Config().ConnConfig.User
	for name, tc := range map[string]struct {
		sql  string
		want []string
	}{
		"nothing": {`SELECT`, nil},
		"on a table": {`GRANT UPDATE, DELETE ON audit_log TO chuvar_app`,
			[]string{"chuvar_app: DELETE on table public.audit_log", "chuvar_app: UPDATE on table public.audit_log"}},
		"on a column":                   {`GRANT UPDATE (label) ON reviewer_tokens TO chuvar_app`, []string{"chuvar_app: UPDATE (label) on table public.reviewer_tokens"}},
		"on a column of a table it has": {`GRANT UPDATE (content) ON facts TO chuvar_app`, nil},
		"to hand on":                    {`GRANT SELECT ON facts TO chuvar_app WITH GRANT OPTION`, []string{"chuvar_app: SELECT on table public.facts WITH GRANT OPTION"}},
		"to hand on for a column":       {`GRANT UPDATE (content) ON facts TO chuvar_app WITH GRANT OPTION`, []string{"chuvar_app: UPDATE (content) on table public.facts WITH GRANT OPTION"}},
		"through PUBLIC":                {`GRANT TRUNCATE ON facts TO PUBLIC`, []string{"PUBLIC: TRUNCATE on table public.facts"}},
		"on another schema's table":     {`CREATE SCHEMA other; CREATE TABLE other.t (); GRANT SELECT ON other.t TO chuvar_app`, []string{"chuvar_app: SELECT on table other.t"}},
		"on a table of Postgres's own":  {`GRANT SELECT ON pg_authid TO chuvar_app`, []string{"chuvar_app: SELECT on table pg_catalog.pg_authid"}},
		"on a column of Postgres's own": {`GRANT SELECT (rolpassword) ON pg_authid TO PUBLIC`, []string{"PUBLIC: SELECT (rolpassword) on table pg_catalog.pg_authid"}},
		"on a new table, by default":    {`CREATE TABLE "a ""copy""" ()`, []string{`chuvar_app: DELETE on table public."a ""copy"""`, `chuvar_app: INSERT on table public."a ""copy"""`, `chuvar_app: SELECT on table public."a ""copy"""`, `chuvar_app: UPDATE on table public."a ""copy"""`}},
		"on a sequence":                 {`CREATE SEQUENCE s; REVOKE ALL ON s FROM chuvar_app; GRANT UPDATE ON s TO chuvar_app`, []string{"chuvar_app: UPDATE on sequence public.s"}},
		"function with others' rights":  {`CREATE FUNCTION f() RETURNS void SECURITY DEFINER LANGUAGE sql AS 'SELECT'`, []string{"PUBLIC: EXECUTE on routine public.f() (it runs with the rights of " + owner + ")"}},
		"such a function, kept back":    {`CREATE FUNCTION f() RETURNS void SECURITY DEFINER LANGUAGE sql AS 'SELECT'; REVOKE ALL ON FUNCTION f() FROM PUBLIC`, nil},
		"function with its own rights":  {`CREATE FUNCTION f() RETURNS void LANGUAGE sql AS 'SELECT'; GRANT EXECUTE ON FUNCTION f() TO chuvar_app`, nil},
		"function Postgres keeps back":  {`GRANT EXECUTE ON FUNCTION pg_read_file(text) TO chuvar_app`, []string{"chuvar_app: EXECUTE on routine pg_catalog.pg_read_file(pg_catalog.text)"}},
		"to hand on what all may do":    {`CREATE FUNCTION f() RETURNS void LANGUAGE sql AS 'SELECT'; GRANT EXECUTE ON FUNCTION f() TO chuvar_app WITH GRANT OPTION`, []string{"chuvar_app: EXECUTE on routine public.f() WITH GRANT OPTION"}},
		"such a function, by name": {`CREATE FUNCTION f() RETURNS void SECURITY DEFINER LANGUAGE sql AS 'SELECT'; REVOKE ALL ON FUNCTION f() FROM PUBLIC; GRANT EXECUTE ON FUNCTION f() TO chuvar_app`,
			[]string{"chuvar_app: EXECUTE on routine public.f() (it runs with the rights of " + owner + ")"}},
		"granted by someone else": {`CREATE ROLE chuvar_test_other; GRANT USAGE ON SCHEMA public TO chuvar_test_other; GRANT DELETE ON audit_log TO chuvar_test_other WITH GRANT OPTION; SET LOCAL ROLE chuvar_test_other; GRANT DELETE ON audit_log TO chuvar_app; RESET ROLE`,
			[]string{"chuvar_app: DELETE on table public.audit_log (granted by chuvar_test_other)"}},
		"hidden by an extension": {`GRANT DELETE ON audit_log TO PUBLIC; ALTER EXTENSION vector ADD TABLE audit_log`, []string{"PUBLIC: DELETE on table public.audit_log"}},
		"in information_schema":  {`CREATE VIEW information_schema.v AS SELECT * FROM pg_authid; GRANT SELECT ON information_schema.v TO PUBLIC`, []string{"PUBLIC: SELECT on table information_schema.v"}},
		"as the owner of the database": {`DO $$ BEGIN EXECUTE format('ALTER DATABASE %I OWNER TO chuvar_app', current_database()); END $$`,
			[]string{"chuvar_app: owner of database " + admin.Config().ConnConfig.Database}},
		"names in quotes":                {`SET LOCAL quote_all_identifiers = on`, nil},
		"connected as an owner":          {`CREATE ROLE chuvar_test_owner CREATEDB; DO $$ BEGIN EXECUTE format('ALTER DATABASE %I OWNER TO chuvar_test_owner', current_database()); END $$; SET LOCAL ROLE chuvar_test_owner`, nil},
		"in the schema":                  {`GRANT CREATE ON SCHEMA public TO PUBLIC`, []string{"PUBLIC: CREATE on schema public"}},
		"in the database":                {`DO $$ BEGIN EXECUTE format('GRANT CREATE ON DATABASE %I TO chuvar_app', current_database()); END $$`, []string{"chuvar_app: CREATE on database " + admin.Config().ConnConfig.Database}},
		"connecting, by name":            {`DO $$ BEGIN EXECUTE format('GRANT CONNECT ON DATABASE %I TO chuvar_app', current_database()); END $$`, nil},
		"on a setting":                   {`GRANT SET ON PARAMETER session_replication_role TO chuvar_app`, []string{"chuvar_app: SET on parameter session_replication_role"}},
		"on a large object":              {`SELECT lo_create(4711); GRANT SELECT ON LARGE OBJECT 4711 TO chuvar_app`, []string{"chuvar_app: SELECT on large object 4711"}},
		"on a tablespace":                {`GRANT CREATE ON TABLESPACE pg_default TO chuvar_app`, []string{"chuvar_app: CREATE on tablespace pg_default"}},
		"on a foreign server":            {`CREATE FOREIGN DATA WRAPPER w; CREATE SERVER s FOREIGN DATA WRAPPER w; GRANT USAGE ON FOREIGN SERVER s TO chuvar_app`, []string{"chuvar_app: USAGE on foreign server s"}},
		"on a foreign data wrapper":      {`CREATE FOREIGN DATA WRAPPER w; GRANT USAGE ON FOREIGN DATA WRAPPER w TO chuvar_app`, []string{"chuvar_app: USAGE on foreign data wrapper w"}},
		"on tables to come":              {`ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT TRUNCATE ON TABLES TO chuvar_app`, []string{"chuvar_app: TRUNCATE on all tables still to be made in schema public (when " + owner + " makes them)"}},
		"on tables to come, for PUBLIC":  {`ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO PUBLIC`, []string{"PUBLIC: SELECT on all tables still to be made (when " + owner + " makes them)"}},
		"on tables to come of a host's":  {`CREATE ROLE chuvar_test_host SUPERUSER; ALTER DEFAULT PRIVILEGES FOR ROLE chuvar_test_host GRANT SELECT ON TABLES TO PUBLIC`, nil},
		"as a member":                    {`GRANT pg_write_all_data TO chuvar_app`, []string{"chuvar_app: member of the role pg_write_all_data (granted by " + owner + ")"}},
		"as a member who has to switch":  {`GRANT pg_write_all_data TO chuvar_app WITH INHERIT FALSE`, []string{"chuvar_app: member of the role pg_write_all_data (granted by " + owner + ")"}},
		"as the owner":                   {`CREATE SCHEMA other; CREATE TABLE other.t (); REVOKE ALL ON other.t FROM PUBLIC; ALTER TABLE other.t OWNER TO chuvar_app; REVOKE ALL ON other.t FROM chuvar_app`, []string{"chuvar_app: owner of table other.t"}},
		"as the owner, for everyone":     {`CREATE SCHEMA other; CREATE TABLE other.t (); ALTER TABLE other.t OWNER TO chuvar_app; GRANT SELECT ON other.t TO PUBLIC`, []string{"chuvar_app: owner of table other.t"}},
		"as the owner of a function":     {`CREATE FUNCTION f() RETURNS void LANGUAGE sql AS 'SELECT'; ALTER FUNCTION f() OWNER TO chuvar_app`, []string{"chuvar_app: owner of function public.f()"}},
		"as a superuser":                 {`ALTER ROLE chuvar_app SUPERUSER`, []string{"chuvar_app: SUPERUSER"}},
		"as a maker of roles":            {`ALTER ROLE chuvar_app CREATEROLE CREATEDB REPLICATION BYPASSRLS`, []string{"chuvar_app: BYPASSRLS", "chuvar_app: CREATEDB", "chuvar_app: CREATEROLE", "chuvar_app: REPLICATION"}},
		"an extension's own for PUBLIC":  {`CREATE SCHEMA ext; CREATE EXTENSION pg_stat_statements SCHEMA ext`, nil},
		"the schema made again":          {`GRANT USAGE ON SCHEMA public TO PUBLIC`, nil},
		"what any role may do by itself": {`SET LOCAL ROLE chuvar_app; SELECT lo_create(4712); GRANT SELECT ON LARGE OBJECT 4712 TO PUBLIC; CREATE TEMP TABLE t (); GRANT ALL ON t TO PUBLIC; CREATE FUNCTION pg_temp.f() RETURNS void SECURITY DEFINER LANGUAGE sql AS 'SELECT'; ALTER DEFAULT PRIVILEGES GRANT ALL ON TABLES TO PUBLIC; RESET ROLE`, nil},
		"what another role may do":       {`SET LOCAL ROLE chuvar_broker; SELECT lo_create(4712); GRANT SELECT ON LARGE OBJECT 4712 TO PUBLIC; CREATE TEMP TABLE t (); GRANT ALL ON t TO PUBLIC; CREATE FUNCTION pg_temp.f() RETURNS void SECURITY DEFINER LANGUAGE sql AS 'SELECT'; ALTER DEFAULT PRIVILEGES GRANT ALL ON TABLES TO PUBLIC; RESET ROLE`, nil},
		"on what another role has": {`CREATE SCHEMA other AUTHORIZATION chuvar_broker; SET LOCAL ROLE chuvar_broker; CREATE TABLE other.t (); GRANT SELECT ON other.t TO PUBLIC; RESET ROLE`,
			[]string{"PUBLIC: SELECT on table other.t (it belongs to chuvar_broker)"}},
		"what it has, for PUBLIC too":        {`GRANT SELECT ON data_keys TO PUBLIC`, []string{"PUBLIC: SELECT on table public.data_keys"}},
		"by default as it has, for PUBLIC":   {`ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO PUBLIC`, []string{"PUBLIC: SELECT on all tables still to be made in schema public (when " + owner + " makes them)"}},
		"kept back in information_schema":    {`GRANT SELECT ON information_schema._pg_user_mappings TO PUBLIC`, []string{"PUBLIC: SELECT on table information_schema._pg_user_mappings"}},
		"what everyone may read there":       {`GRANT SELECT ON information_schema.tables TO chuvar_app`, nil},
		"kept back there, by name":           {`GRANT SELECT ON information_schema._pg_foreign_servers TO chuvar_app`, []string{"chuvar_app: SELECT on table information_schema._pg_foreign_servers"}},
		"an extension's with others' rights": {`CREATE FUNCTION f() RETURNS void SECURITY DEFINER LANGUAGE sql AS 'SELECT'; ALTER EXTENSION vector ADD FUNCTION f()`, nil},
		"to hand on a role":                  {`GRANT pg_monitor TO chuvar_app WITH ADMIN OPTION`, []string{"chuvar_app: member of the role pg_monitor WITH ADMIN OPTION (granted by " + owner + ")"}},
	} {
		t.Run(name, func(t *testing.T) {
			undone(t, admin, func(ctx context.Context, tx pgx.Tx) {
				_, err := tx.Exec(ctx, tc.sql)
				require.NoError(t, err)
				got, err := excessRights(ctx, tx)
				require.NoError(t, err)
				require.ElementsMatch(t, tc.want, texts(got))

				for _, r := range got {
					if strings.Contains(r.Text, "owner of") {
						return
					}
					statement := byGuide(t, r.String())
					if r.Resetable {
						require.NotContains(t, r.Note, "granted by", "only a superuser may become any role")
						statement = r.revoke()
					}
					_, err := tx.Exec(ctx, statement)
					require.NoError(t, err, statement)
				}
				got, err = excessRights(ctx, tx)
				require.NoError(t, err)
				require.Empty(t, texts(got), "the statements that it names do not take the rights away")
			})
		})
	}
}

func TestCheckRights(t *testing.T) {
	ctx := context.Background()
	admin := tripwireDB(t)
	app := connectAs(t, admin, "chuvar_app")
	require.NoError(t, CheckRights(ctx, app))
	require.NoError(t, CheckRights(ctx, admin), "the owner gets WarnIfOverprivileged")

	t.Cleanup(func() { execAll(t, app, `ALTER DEFAULT PRIVILEGES REVOKE ALL ON TABLES FROM PUBLIC`) })
	execAll(t, app, `ALTER DEFAULT PRIVILEGES GRANT ALL ON TABLES TO PUBLIC`)
	require.NoError(t, CheckRights(ctx, app), "any role may say that of its own tables")

	t.Cleanup(func() { execAll(t, admin, `REVOKE DELETE ON audit_log FROM chuvar_app`) })
	execAll(t, admin, `GRANT DELETE ON audit_log TO chuvar_app`)
	for _, pool := range []*pgxpool.Pool{app, admin} {
		err := CheckRights(ctx, pool)
		require.ErrorIs(t, err, ErrTooManyRights)
		require.ErrorContains(t, err, "chuvar_app: DELETE on table public.audit_log")
	}
}

// A login of the operator's own that is a member of chuvar_app is fine. What it has besides is not.
func TestCheckRights_LooksAtTheRoleConnectedAs(t *testing.T) {
	ctx := context.Background()
	admin := tripwireDB(t)
	drop := func() {
		execAll(t, admin, `DO $$ BEGIN IF to_regrole('chuvar_test_login') IS NOT NULL THEN DROP OWNED BY chuvar_test_login; DROP ROLE chuvar_test_login; END IF; END $$`)
	}
	drop()
	t.Cleanup(drop)
	execAll(t, admin, `CREATE ROLE chuvar_test_login`, `GRANT chuvar_app TO chuvar_test_login`)
	login := connectAs(t, admin, "chuvar_test_login")
	require.NoError(t, CheckRights(ctx, login))
	execAll(t, admin, `GRANT chuvar_app TO chuvar_test_login WITH ADMIN OPTION`)
	require.ErrorContains(t, CheckRights(ctx, login), "chuvar_test_login: member of the role chuvar_app WITH ADMIN OPTION")
	execAll(t, admin, `REVOKE ADMIN OPTION FOR chuvar_app FROM chuvar_test_login`)
	execAll(t, admin, `GRANT TRUNCATE ON facts TO chuvar_test_login`)
	require.ErrorContains(t, CheckRights(ctx, login), "chuvar_test_login: TRUNCATE on table public.facts")

	// The first login keeps what it has when a setting makes it another role.
	execAll(t, admin, `ALTER ROLE chuvar_test_login SET role = 'chuvar_app'`)
	u, err := url.Parse(login.Config().ConnString())
	require.NoError(t, err)
	switched, err := Open(ctx, u.String())
	require.NoError(t, err)
	defer switched.Close()
	var current string
	require.NoError(t, switched.QueryRow(ctx, `SELECT current_user`).Scan(&current))
	require.Equal(t, "chuvar_app", current)
	require.ErrorContains(t, CheckRights(ctx, switched), "chuvar_test_login: TRUNCATE on table public.facts")
}

func TestCheckRights_AnOlderBinaryLeavesNewTablesAlone(t *testing.T) {
	ctx := context.Background()
	admin := tripwireDB(t)
	app := connectAs(t, admin, "chuvar_app")
	revoke := []string{`REVOKE DELETE ON audit_log FROM chuvar_app`, `REVOKE pg_read_all_data FROM chuvar_app`, `REVOKE SELECT ON pg_authid FROM chuvar_app`}
	t.Cleanup(func() {
		execAll(t, admin, append(revoke, `DROP TABLE IF EXISTS made_later`, `UPDATE schema_migrations SET dirty = false, version = version - 1 WHERE version % 10 = 1`)...)
	})
	execAll(t, admin, `CREATE TABLE made_later ()`)
	require.ErrorContains(t, CheckRights(ctx, app), "made_later")
	execAll(t, admin, `UPDATE schema_migrations SET version = version + 1`)
	require.NoError(t, CheckRights(ctx, app))
	for grant, want := range map[string]string{
		`GRANT DELETE ON audit_log TO chuvar_app`: "DELETE on table public.audit_log",
		`GRANT pg_read_all_data TO chuvar_app`:    "member of the role pg_read_all_data",
		`GRANT SELECT ON pg_authid TO chuvar_app`: "SELECT on table pg_catalog.pg_authid",
	} {
		execAll(t, admin, grant)
		err := CheckRights(ctx, app)
		require.ErrorContains(t, err, want)
		require.NotContains(t, err.Error(), "made_later")
		execAll(t, admin, revoke...)
	}
	_, _, err := ResetRights(ctx, testDatabaseURL(t))
	require.ErrorContains(t, err, "use the matching one")
	execAll(t, admin, `UPDATE schema_migrations SET dirty = true, version = version - 1`)
	_, _, err = ResetRights(ctx, testDatabaseURL(t))
	require.ErrorContains(t, err, "use the matching one")
	execAll(t, admin, `UPDATE schema_migrations SET dirty = false`)
}

func TestResetRights(t *testing.T) {
	ctx := context.Background()
	admin := tripwireDB(t)
	app := connectAs(t, admin, "chuvar_app")
	undo := func() {
		execAll(t, admin, `REVOKE pg_read_all_data FROM chuvar_app`, `REVOKE SELECT ON pg_authid FROM chuvar_app`, `DROP TABLE IF EXISTS facts_copy`,
			`GRANT USAGE ON SCHEMA public TO PUBLIC`)
	}
	t.Cleanup(undo)
	reset := func() (taken, left []string, err error) { return ResetRights(ctx, testDatabaseURL(t)) }
	requireAsMigrated := func() {
		t.Helper()
		require.NoError(t, CheckRights(ctx, app))
		undone(t, admin, func(ctx context.Context, tx pgx.Tx) {
			all, err := rights(ctx, tx)
			require.NoError(t, err)
			require.Len(t, all, len(intendedRights()), "a right that apiserver needs is gone")
		})
	}

	// Restored over a database that was migrated: every table is made anew, and gets the default.
	execAll(t, admin, `GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO chuvar_app`,
		`GRANT UPDATE (label) ON reviewer_tokens TO PUBLIC`, `CREATE TABLE facts_copy AS SELECT * FROM facts`)
	_, _, err := ResetRights(ctx, app.Config().ConnString())
	require.ErrorIs(t, err, errNotToGive)
	require.ErrorIs(t, CheckRights(ctx, app), ErrTooManyRights)
	taken, left, err := reset()
	require.NoError(t, err)
	require.Empty(t, left)
	require.Contains(t, taken, "chuvar_app: DELETE on table public.audit_log")
	require.Contains(t, taken, "chuvar_app: SELECT on table public.facts_copy")
	require.Contains(t, taken, "PUBLIC: UPDATE (label) on table public.reviewer_tokens")
	requireAsMigrated()

	// Restored into an empty database without any rights.
	execAll(t, admin, `REVOKE ALL ON ALL TABLES IN SCHEMA public FROM chuvar_app`, `REVOKE ALL ON SCHEMA public FROM chuvar_app, PUBLIC`,
		`ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM chuvar_app`, `ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM chuvar_app`)
	taken, _, err = reset()
	require.NoError(t, err)
	require.Empty(t, taken)
	requireAsMigrated()

	execAll(t, admin, `GRANT USAGE ON SCHEMA public TO PUBLIC`)

	// Handed on.
	execAll(t, admin, `GRANT DELETE ON audit_log TO chuvar_app WITH GRANT OPTION`, `GRANT UPDATE (label) ON reviewer_tokens TO chuvar_app WITH GRANT OPTION`)
	execAll(t, app, `GRANT DELETE ON audit_log TO chuvar_agent`, `GRANT UPDATE (label) ON reviewer_tokens TO chuvar_broker WITH GRANT OPTION`)
	taken, _, err = reset()
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"chuvar_app: DELETE on table public.audit_log WITH GRANT OPTION", "chuvar_app: UPDATE (label) on table public.reviewer_tokens WITH GRANT OPTION",
		"chuvar_agent: DELETE on table public.audit_log (granted by chuvar_app)", "chuvar_broker: UPDATE (label) on table public.reviewer_tokens WITH GRANT OPTION (granted by chuvar_app)"}, taken)
	var agent bool
	require.NoError(t, admin.QueryRow(ctx, `SELECT has_table_privilege('chuvar_agent', 'audit_log', 'DELETE')`).Scan(&agent))
	require.False(t, agent)

	// What a person has to judge stays, and is not said to be gone. The rest is done.
	execAll(t, admin, `GRANT pg_read_all_data TO chuvar_app`, `GRANT SELECT ON pg_authid TO chuvar_app`, `GRANT DELETE ON audit_log TO chuvar_app`)
	// So does what is not chuvar_app's.
	execAll(t, admin, `GRANT SELECT ON enrollment_latch TO chuvar_agent WITH GRANT OPTION`)
	t.Cleanup(func() { execAll(t, admin, `REVOKE SELECT ON enrollment_latch FROM chuvar_agent CASCADE`) })
	execAll(t, connectAs(t, admin, "chuvar_agent"), `GRANT SELECT ON enrollment_latch TO chuvar_broker`)
	taken, left, err = reset()
	require.Equal(t, []string{"chuvar_app: DELETE on table public.audit_log"}, taken)
	require.ErrorIs(t, err, ErrTooManyRights)
	require.NotContains(t, err.Error(), "audit_log")
	require.ErrorContains(t, CheckRights(ctx, app), "chuvar_app: member of the role pg_read_all_data")
	require.Len(t, left, 2)
	for _, line := range left {
		execAll(t, admin, byGuide(t, line))
	}
	_, _, err = reset()
	require.NoError(t, err)
	requireAsMigrated()
}

// The owner of the database need not own every table in it. Postgres only warns then, and apiserver would stay without what it needs.
func TestResetRights_SaysWhenItCannotGiveARight(t *testing.T) {
	ctx := context.Background()
	admin := tripwireDB(t)
	owner, database := admin.Config().ConnConfig.User, admin.Config().ConnConfig.Database
	t.Cleanup(func() {
		execAll(t, admin, `ALTER DATABASE `+database+` OWNER TO `+owner, `ALTER TABLE schema_migrations OWNER TO `+owner, `GRANT INSERT ON facts TO chuvar_app`, `REVOKE INSERT ON facts FROM PUBLIC`, `REVOKE ALL ON SCHEMA public FROM chuvar_test_owner`,
			`DROP OWNED BY chuvar_test_owner`, `DROP ROLE chuvar_test_owner`)
	})
	execAll(t, admin, `CREATE ROLE chuvar_test_owner`, `ALTER DATABASE `+database+` OWNER TO chuvar_test_owner`, `GRANT ALL ON SCHEMA public TO chuvar_test_owner WITH GRANT OPTION`, `GRANT SELECT ON ALL TABLES IN SCHEMA public TO chuvar_test_owner WITH GRANT OPTION`, `ALTER TABLE schema_migrations OWNER TO chuvar_test_owner`,
		`REVOKE INSERT ON facts FROM chuvar_app`, `GRANT INSERT ON facts TO PUBLIC`)
	_, _, err := ResetRights(ctx, connectAs(t, admin, "chuvar_test_owner").Config().ConnString())
	require.ErrorIs(t, err, errNotToGive)
	require.ErrorContains(t, err, "INSERT on table public.facts")
	// Postgres refuses, instead of only warning, where the caller has no right at all.
	execAll(t, admin, `REVOKE ALL ON facts FROM chuvar_test_owner`)
	_, _, err = ResetRights(ctx, connectAs(t, admin, "chuvar_test_owner").Config().ConnString())
	require.ErrorIs(t, err, errNotToGive)
	require.ErrorContains(t, err, "on table public.facts")
}

// The role has what it should then, and more: that is for a person to judge, not a right that could not be given.
func TestResetRights_LeavesARightToHandOnByDefault(t *testing.T) {
	ctx := context.Background()
	admin := tripwireDB(t)
	const defaults = `ALTER DEFAULT PRIVILEGES IN SCHEMA public `
	t.Cleanup(func() {
		execAll(t, admin, defaults+`REVOKE SELECT ON TABLES FROM chuvar_app`, defaults+`GRANT SELECT ON TABLES TO chuvar_app`, `REVOKE DELETE ON audit_log FROM chuvar_app`)
	})
	execAll(t, admin, defaults+`GRANT SELECT ON TABLES TO chuvar_app WITH GRANT OPTION`, `GRANT DELETE ON audit_log TO chuvar_app`)
	taken, left, err := ResetRights(ctx, testDatabaseURL(t))
	require.ErrorIs(t, err, ErrTooManyRights)
	require.Equal(t, []string{"chuvar_app: DELETE on table public.audit_log"}, taken)
	require.Len(t, left, 1)
	require.Contains(t, left[0], "chuvar_app: SELECT on all tables still to be made in schema public WITH GRANT OPTION")

	execAll(t, admin, byGuide(t, left[0]))
	_, _, err = ResetRights(ctx, testDatabaseURL(t))
	require.NoError(t, err)
	require.NoError(t, CheckRights(ctx, connectAs(t, admin, "chuvar_app")))
}

func TestResetRights_SaysWhenItCannotOpenTheSchema(t *testing.T) {
	ctx := context.Background()
	admin := tripwireDB(t)
	owner, database := admin.Config().ConnConfig.User, admin.Config().ConnConfig.Database
	tables := func(to string) string {
		return `DO $$ DECLARE t regclass; BEGIN FOR t IN SELECT oid FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind = 'r' LOOP
			EXECUTE format('ALTER TABLE %s OWNER TO ` + to + `', t); END LOOP; END $$`
	}
	t.Cleanup(func() {
		execAll(t, admin, tables(owner), `ALTER DATABASE `+database+` OWNER TO `+owner, `GRANT USAGE ON SCHEMA public TO PUBLIC, chuvar_app`, `REVOKE ALL ON SCHEMA public FROM chuvar_test_owner`,
			`ALTER SCHEMA public OWNER TO pg_database_owner`, `DROP OWNED BY chuvar_test_owner`, `DROP ROLE chuvar_test_owner`)
	})
	// The schema belongs to someone else, who gave the owner no right to hand on.
	execAll(t, admin, `CREATE ROLE chuvar_test_owner`, `ALTER DATABASE `+database+` OWNER TO chuvar_test_owner`, tables("chuvar_test_owner"),
		`ALTER SCHEMA public OWNER TO `+owner, `GRANT USAGE, CREATE ON SCHEMA public TO chuvar_test_owner`, `REVOKE USAGE ON SCHEMA public FROM PUBLIC, chuvar_app`)
	url := connectAs(t, admin, "chuvar_test_owner").Config().ConnString()
	_, _, err := ResetRights(ctx, url)
	require.ErrorIs(t, err, errNotToGive)
	require.ErrorContains(t, err, "USAGE on schema public")

	// As the guide says: a superuser can.
	_, _, err = ResetRights(ctx, testDatabaseURL(t))
	require.NoError(t, err)
	execAll(t, admin, `REVOKE USAGE ON SCHEMA public FROM chuvar_app`)

	// It is enough that everyone has it.
	execAll(t, admin, `GRANT USAGE ON SCHEMA public TO PUBLIC`)
	_, _, err = ResetRights(ctx, url)
	require.NoError(t, err)
}

// Whoever has apiserver's password can lock any table that it writes to.
func TestResetRights_DoesNotWaitWithoutEnd(t *testing.T) {
	ctx := context.Background()
	admin := tripwireDB(t)
	before := tripwireTimeout
	tripwireTimeout = 200 * time.Millisecond
	t.Cleanup(func() { tripwireTimeout = before })
	require.ErrorIs(t, pgx.BeginFunc(ctx, admin, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `LOCK TABLE facts`)
		require.NoError(t, err)
		waiting, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		_, _, err = ResetRights(waiting, testDatabaseURL(t))
		require.ErrorContains(t, err, "something else has the table open")
		return errUndo
	}), errUndo)
}

// They are compared as nobody: what they can do is everything.
func TestWarnIfOverprivileged_NamesWhoeverMayBecomeTheOwner(t *testing.T) {
	ctx := context.Background()
	admin := tripwireDB(t)
	drop := func() { execAll(t, admin, `DROP ROLE IF EXISTS chuvar_test_login`) }
	drop()
	t.Cleanup(drop)
	execAll(t, admin, `CREATE ROLE chuvar_test_login`, `GRANT chuvar_app TO chuvar_test_login`)
	login := connectAs(t, admin, "chuvar_test_login")
	normal := slog.Default()
	defer slog.SetDefault(normal)
	warning := func() string {
		var log strings.Builder
		slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
		WarnIfOverprivileged(ctx, login, "test")
		return log.String()
	}
	require.Empty(t, warning())
	execAll(t, admin, `GRANT `+pgx.Identifier{admin.Config().ConnConfig.User}.Sanitize()+` TO chuvar_test_login WITH INHERIT FALSE`)
	require.NoError(t, CheckRights(ctx, login))
	require.Contains(t, warning(), "may become the owner")
}

// A company that hosts Postgres keeps the superuser to itself.
func TestResetRights_AsAnOwnerWithoutASuperuser(t *testing.T) {
	ctx := context.Background()
	admin := tripwireDB(t)
	owner, database := admin.Config().ConnConfig.User, admin.Config().ConnConfig.Database
	tables := func(to string) string {
		return `DO $$ DECLARE t regclass; BEGIN FOR t IN SELECT oid FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind = 'r' LOOP
			EXECUTE format('ALTER TABLE %s OWNER TO ` + to + `', t); END LOOP; END $$`
	}
	t.Cleanup(func() {
		execAll(t, admin, `DROP SCHEMA IF EXISTS other CASCADE`, tables(owner), `ALTER DATABASE `+database+` OWNER TO `+owner, `DROP OWNED BY chuvar_test_owner`, `DROP ROLE chuvar_test_owner`)
	})
	execAll(t, admin, `CREATE ROLE chuvar_test_owner`, `ALTER DATABASE `+database+` OWNER TO chuvar_test_owner`, tables("chuvar_test_owner"),
		`CREATE SCHEMA other`, `CREATE TABLE other.t ()`, `GRANT SELECT ON other.t TO chuvar_app`, `GRANT DELETE ON audit_log TO chuvar_app`)
	url := connectAs(t, admin, "chuvar_test_owner").Config().ConnString()
	taken, left, err := ResetRights(ctx, url)
	require.ErrorIs(t, err, ErrTooManyRights)
	require.Equal(t, []string{"chuvar_app: DELETE on table public.audit_log"}, taken)
	require.Equal(t, []string{"chuvar_app: SELECT on table other.t"}, left, "it belongs to someone else")
	execAll(t, admin, byGuide(t, left[0]))
	_, _, err = ResetRights(ctx, url)
	require.NoError(t, err)
	require.NoError(t, CheckRights(ctx, connectAs(t, admin, "chuvar_app")))
}

func TestRight_HidesNothingInTheTerminal(t *testing.T) {
	r := right{Who: "\"a\nb\"", Text: "SELECT on table \"x\x1b[2K\"", Note: "granted by \"c\rd\""}
	require.Equal(t, `"a?b": SELECT on table "x?[2K" (granted by "c?d")`, r.String())
}

// What it took is the trace of whoever gave the right, and a second run would not find it any more.
func TestResetRights_AnswerLost(t *testing.T) {
	ctx := context.Background()
	admin := tripwireDB(t)
	execAll(t, admin, `GRANT DELETE ON audit_log TO chuvar_app`)
	t.Cleanup(func() { execAll(t, admin, `REVOKE DELETE ON audit_log FROM chuvar_app`) })
	var revoked atomic.Bool
	taken, left, err := ResetRights(ctx, losesCommitAnswer(t, func(sent []byte) bool {
		if bytes.Contains(sent, []byte("REVOKE")) {
			revoked.Store(true)
		}
		return revoked.Load()
	}))
	// Postgres may still be saving it, and the clean-up would run into that.
	require.Eventually(t, func() bool {
		var busy bool
		err := admin.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() AND xact_start IS NOT NULL)`).Scan(&busy)
		return err == nil && !busy
	}, 10*time.Second, 10*time.Millisecond)
	require.ErrorIs(t, err, ErrOutcomeUnknown)
	require.Equal(t, []string{"chuvar_app: DELETE on table public.audit_log"}, taken)
	require.Empty(t, left)
}

// The message shows only so many, and a role to act as may weigh more than any table.
func TestCheckRights_TablesComeLast(t *testing.T) {
	admin := tripwireDB(t)
	undo := []string{`REVOKE pg_write_all_data FROM chuvar_app`, `REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC`}
	t.Cleanup(func() { execAll(t, admin, undo...) })
	execAll(t, admin, `GRANT pg_write_all_data TO chuvar_app`, `GRANT DELETE, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO PUBLIC`)
	err := CheckRights(context.Background(), connectAs(t, admin, "chuvar_app"))
	require.ErrorContains(t, err, "more")
	require.ErrorContains(t, err, "member of the role pg_write_all_data")
}
