package db

import (
	"cmp"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgerrcode"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrTooManyRights means that apiserver's database role can do more than the migrations
// let it. A restored dump does that: a new table gets every right by default, and
// what a migration took away again is lost.
var ErrTooManyRights = errors.New("the database gives apiserver rights that chuvar's migrations do not " + rightsGuide)

// errNotToGive can also meet the owner of the database, who need not own all that is in it.
var errNotToGive = errors.New("only a superuser, or the owner of that table or schema, can give chuvar_app a right that it needs")

// ErrMissingRights means that apiserver's database role lacks a right that the migrations give it. apiserver would start, and a
// tripwire would stop it at the first query that needs the right.
var ErrMissingRights = errors.New("apiserver's database role lacks rights that chuvar's migrations give it " + rightsGuide)

const rightsGuide = `(docs/operations.md, "When apiserver has too many rights")`

// apiserverRights is every right that the migrations leave chuvar_app with, beyond what
// Postgres gives everyone. A migration that changes them changes this file too:
// TestApiserverRights compares them.
//
//go:embed apiserver_rights.txt
var apiserverRights string

// right is something that a role can do. Text is as in apiserver_rights.txt, and worded so that
// GRANT and REVOKE can be put before it: the guide tells the operator to do that too.
type right struct {
	Who       string // the role that has it, or PUBLIC
	Text      string
	Note      string // which other role is behind it
	Relation  string // the table, view or sequence; empty for anything else
	Whole     string // for a column, the same right on its whole table
	Resetable bool   // whether -reset-rights may take it away
}

// String has names in it that another role may have chosen, and an operator reads it in a terminal.
func (r right) String() string {
	text := r.Who + ": " + r.Text
	if r.Note != "" {
		text += " (" + r.Note + ")"
	}
	return printable([]string{text})
}

func (r right) revoke() string {
	return "REVOKE " + strings.TrimSuffix(r.Text, " WITH GRANT OPTION") + " FROM " + r.Who + " CASCADE"
}

// listRights reads them from the catalogs. has_table_privilege would answer for one
// table at a time, and says nothing of a role that may be switched to.
//
// Membership of a role, ownership and superuser are listed as such, not as what they lead to.
// With none of those, what is granted to the role and to PUBLIC is all it has. The
// role is chuvar_app, and the one connected as, unless that counts as the owner (trusted):
// WarnIfOverprivileged speaks up about those.
//
// Left out is what any role may make by itself and open to everyone, because it could keep
// apiserver down with that: large objects, temporary things and defaults for what it makes. So are
// the defaults of a host's superuser (makers), which do not touch chuvar's tables, and
// what Postgres itself gives everyone: pg_init_privs has that for its own
// objects and an extension's, acldefault for the rest. $1 is the migrations' tables. They belong to
// no extension, and making one of them part of one would write its rights into pg_init_privs.
// An extension's function may run with its owner's rights: whoever added the extension wanted that.
// Below 16384 are the objects that came with the database.
const listRights = trusted + makers + `, role AS (
	SELECT oid FROM pg_roles WHERE rolname = 'chuvar_app' OR rolname IN (current_user, session_user) AND oid NOT IN (SELECT oid FROM trusted)
), acl (class, id, sub, acl, kind, owner, word) AS (
	SELECT 'pg_class'::regclass, oid, 0, relacl, 'r'::"char", relowner, CASE relkind WHEN 'S' THEN 'sequence' ELSE 'table' END FROM pg_class
	UNION ALL SELECT 'pg_class'::regclass, attrelid, attnum, attacl, 'c', relowner, 'table' FROM pg_attribute JOIN pg_class c ON c.oid = attrelid
	UNION ALL SELECT 'pg_proc'::regclass, oid, 0, coalesce(proacl, CASE WHEN prosecdef THEN acldefault('f', proowner) END), 'f', proowner, 'routine' FROM pg_proc
	UNION ALL SELECT 'pg_namespace'::regclass, oid, 0, nspacl, 'n', nspowner, 'schema' FROM pg_namespace
	UNION ALL SELECT 'pg_database'::regclass, oid, 0, datacl, 'd', datdba, 'database' FROM pg_database WHERE datname = current_database()
	UNION ALL SELECT 'pg_tablespace'::regclass, oid, 0, spcacl, 't', spcowner, 'tablespace' FROM pg_tablespace
	UNION ALL SELECT 'pg_largeobject'::regclass, oid, 0, lomacl, 'L', lomowner, 'large object' FROM pg_largeobject_metadata WHERE lomowner IN (SELECT oid FROM trusted)
	UNION ALL SELECT 'pg_foreign_server'::regclass, oid, 0, srvacl, 'S', srvowner, 'foreign server' FROM pg_foreign_server
	UNION ALL SELECT 'pg_foreign_data_wrapper'::regclass, oid, 0, fdwacl, 'F', fdwowner, 'foreign data wrapper' FROM pg_foreign_data_wrapper
	UNION ALL SELECT 'pg_parameter_acl'::regclass, oid, 0, paracl, 'p', 10, 'parameter' FROM pg_parameter_acl
), granted AS (
	SELECT acl.*, grantor, grantee, privilege_type AS what, is_grantable, coalesce(o.schema, '') AS schema,
		(pg_identify_object(class, id, 0)).identity AS name,
		concat_ws(', ', CASE WHEN owner NOT IN (SELECT oid FROM trusted) THEN 'it belongs to ' || owner::regrole END,
			CASE WHEN grantor <> owner THEN 'granted by ' || grantor::regrole END) AS note
	FROM acl, aclexplode(acl), pg_identify_object(class, id, 0) o
	WHERE (grantee = 0 OR grantee IN (SELECT oid FROM role)) AND owner NOT IN (SELECT oid FROM role) AND o.schema LIKE 'pg\_temp%' IS NOT TRUE
), found (who, what, note, relation, whole, resetable) AS (
	SELECT grantee, what || coalesce((SELECT format(' (%I)', attname) FROM pg_attribute WHERE attrelid = id AND attnum = sub AND sub <> 0), '') ||
			' on ' || word || ' ' || name || CASE WHEN is_grantable THEN ' WITH GRANT OPTION' ELSE '' END,
		note, CASE WHEN class = 'pg_class'::regclass THEN name END, CASE WHEN sub <> 0 AND NOT is_grantable THEN what || ' on table ' || name END,
		-- Every role depends on Postgres's own.
		class = 'pg_class'::regclass AND schema NOT IN ('pg_catalog', 'information_schema') AND grantor = owner AND pg_has_role(current_user, owner, 'USAGE')
	FROM granted
	WHERE is_grantable OR (
		NOT EXISTS (
			SELECT FROM aclexplode(coalesce((SELECT initprivs FROM pg_init_privs WHERE classoid = class AND objoid = id AND objsubid = sub
				AND (class <> 'pg_class'::regclass OR name <> ALL ($1::text[]))), acldefault(kind, owner))) p
			WHERE p.grantee = 0 AND p.privilege_type = what)
		-- pg_init_privs lacks information_schema, and public too once someone has made that again.
		AND NOT (what = 'SELECT' AND schema = 'information_schema' AND id < 16384 AND name NOT LIKE 'information\_schema.\_pg\_%'
			OR what = 'USAGE' AND word = 'schema' AND name IN ('information_schema', 'public'))
	)
	UNION ALL
	SELECT grantee, what || ' on routine ' || name, concat_ws(', ', 'it runs with the rights of ' || owner::regrole, nullif(note, '')), NULL, NULL, false
	FROM granted JOIN pg_proc f ON class = 'pg_proc'::regclass AND f.oid = id
	WHERE prosecdef AND NOT is_grantable AND NOT EXISTS (SELECT FROM pg_depend WHERE classid = class AND objid = id AND deptype = 'e')
	UNION ALL
	SELECT grantee, privilege_type || ' on all ' || kinds || ' still to be made' || CASE WHEN defaclnamespace = 0 THEN '' ELSE ' in schema ' || defaclnamespace::regnamespace END ||
			CASE WHEN is_grantable THEN ' WITH GRANT OPTION' ELSE '' END,
		'when ' || defaclrole::regrole || ' makes them', NULL, NULL, false
	FROM pg_default_acl, aclexplode(defaclacl),
		LATERAL (SELECT CASE defaclobjtype WHEN 'r' THEN 'tables' WHEN 'S' THEN 'sequences' WHEN 'f' THEN 'routines' WHEN 'T' THEN 'types' WHEN 'n' THEN 'schemas' ELSE 'large objects' END) k (kinds)
	WHERE (grantee = 0 OR grantee IN (SELECT oid FROM role)) AND defaclrole IN (SELECT oid FROM makers) AND defaclrole IN (SELECT oid FROM trusted)
		AND (is_grantable OR defaclobjtype NOT IN ('f', 'T') OR grantee <> 0)
	UNION ALL
	SELECT oid, attribute, NULL, NULL, NULL, false
	FROM pg_roles, LATERAL (VALUES ('SUPERUSER', rolsuper), ('CREATEROLE', rolcreaterole), ('CREATEDB', rolcreatedb),
		('REPLICATION', rolreplication), ('BYPASSRLS', rolbypassrls)) a (attribute, has)
	WHERE has AND oid IN (SELECT oid FROM role)
	UNION ALL
	SELECT member, 'member of the role ' || roleid::regrole || CASE WHEN admin_option THEN ' WITH ADMIN OPTION' ELSE '' END, 'granted by ' || grantor::regrole, NULL, NULL, false
	FROM pg_auth_members WHERE member IN (SELECT oid FROM role) AND (admin_option OR roleid NOT IN (SELECT oid FROM role))
	UNION ALL
	SELECT refobjid, 'owner of ' || o.type || ' ' || o.identity, NULL, NULL, NULL, false
	FROM pg_shdepend, pg_identify_object(classid, objid, 0) o
	WHERE refclassid = 'pg_authid'::regclass AND refobjid IN (SELECT oid FROM role) AND deptype = 'o'
		AND dbid IN (0, (SELECT oid FROM pg_database WHERE datname = current_database()))
		AND classid NOT IN ('pg_largeobject'::regclass, 'pg_default_acl'::regclass) AND o.schema LIKE 'pg\_temp%' IS NOT TRUE
)
SELECT DISTINCT CASE WHEN who = 0 THEN 'PUBLIC' ELSE who::regrole::text END, what COLLATE "C", coalesce(note, ''), coalesce(relation, ''), coalesce(whole, ''), resetable
FROM found WHERE what IS NOT NULL -- it went away while this ran
ORDER BY 2, 1`

// CheckRights returns ErrTooManyRights if the role apiserver uses could do more than the
// migrations let it, whichever way it came to that, and ErrMissingRights if chuvar_app lacks something. It looks once: whatever changes
// afterwards shows at the next start.
func CheckRights(ctx context.Context, pool *pgxpool.Pool) error {
	latest, err := latestEmbeddedVersion()
	if err != nil {
		return err
	}
	var tooMany []right
	var missing []string
	var older bool
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := requireRole(ctx, tx); err != nil {
			return err
		}
		all, err := rights(ctx, tx)
		if err != nil {
			return err
		}
		tooMany = excess(all)
		// CheckTripwire looks at that one table itself, and has a way out that also works if the table is gone.
		missing = slices.DeleteFunc(missingRights(all), func(text string) bool { return strings.HasSuffix(text, " on table public.tripwire_events") })
		var current int64
		if err := tx.QueryRow(ctx, `SELECT version FROM public.schema_migrations`).Scan(&current); err != nil {
			return err
		}
		if older = current > int64(latest); older {
			// CheckSchema lets an older binary run on a newer schema. It cannot know
			// what the tables added since are meant to allow.
			tables := migratedTables()
			tooMany = slices.DeleteFunc(tooMany, func(r right) bool {
				return strings.HasPrefix(r.Relation, "public.") && !slices.Contains(tables, r.Relation)
			})
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("db: checking apiserver's rights: %w", err)
	}
	if len(tooMany) == 0 && len(missing) > 0 {
		if older {
			return fmt.Errorf("%w: %s. This apiserver is older than the database: use the version that the database was last migrated with", ErrMissingRights, printable(missing))
		}
		return fmt.Errorf("%w: %s", ErrMissingRights, printable(missing))
	}
	return asTooMany(tooMany)
}

func asTooMany(rights []right) error {
	if len(rights) == 0 {
		return nil
	}
	// It shows only so many. What is not about one table can weigh more than any that is.
	rights = slices.Clone(rights)
	slices.SortStableFunc(rights, func(a, b right) int { return cmp.Compare(min(len(a.Relation), 1), min(len(b.Relation), 1)) })
	return fmt.Errorf("%w: %s", ErrTooManyRights, printable(texts(rights)))
}

func texts(rights []right) (texts []string) {
	for _, r := range rights {
		texts = append(texts, r.String())
	}
	return texts
}

func rights(ctx context.Context, tx pgx.Tx) ([]right, error) {
	// Whoever has the role's password can leave settings on it. These must not decide how the
	// query writes a name. And compiling it takes far longer than running it.
	if _, err := tx.Exec(ctx, `SET LOCAL quote_all_identifiers = off; SET LOCAL jit = off`); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, listRights, migratedTables())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[right])
}

func excessRights(ctx context.Context, tx pgx.Tx) ([]right, error) {
	all, err := rights(ctx, tx)
	if err != nil {
		return nil, err
	}
	return excess(all), nil
}

func excess(all []right) []right {
	intended := intendedRights()
	// What everyone may do, brokerd's role may do too.
	return slices.DeleteFunc(slices.Clone(all), func(r right) bool { return r.Who != "PUBLIC" && (intended[r.Text] || intended[r.Whole]) })
}

// missingRights is what the migrations give chuvar_app and it does not have. A right that may be handed on is there, and too much.
func missingRights(all []right) (missing []string) {
	for text := range intendedRights() {
		if !slices.ContainsFunc(all, func(r right) bool {
			return r.Who == "chuvar_app" && strings.TrimSuffix(r.Text, " WITH GRANT OPTION") == text
		}) {
			missing = append(missing, text)
		}
	}
	slices.Sort(missing)
	return missing
}

// handedOn is what other roles have on tables from someone who does not own them. It goes
// when the right of whoever gave it does.
func handedOn(ctx context.Context, tx pgx.Tx) ([]right, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT grantee::regrole::text, privilege_type || coalesce(' (' || quote_ident(attname) || ')', '') ||
			' on ' || CASE relkind WHEN 'S' THEN 'sequence' ELSE 'table' END || ' ' || o.identity ||
			CASE WHEN is_grantable THEN ' WITH GRANT OPTION' ELSE '' END COLLATE "C", 'granted by ' || grantor::regrole, '', '', false
		FROM (SELECT oid AS id, relkind, relowner, relacl AS acl, NULL::name AS attname FROM pg_class
			UNION ALL SELECT c.oid, relkind, relowner, attacl, a.attname FROM pg_class c JOIN pg_attribute a ON attrelid = c.oid) t, aclexplode(acl), pg_identify_object('pg_class'::regclass, id, 0) o
		WHERE o.schema NOT LIKE 'pg\_temp%' AND grantor <> relowner AND grantee <> 0 AND grantee <> 'chuvar_app'::regrole ORDER BY 2, 1`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[right])
}

func intendedRights() map[string]bool {
	intended := map[string]bool{}
	for line := range strings.Lines(apiserverRights) {
		intended[strings.TrimSpace(line)] = true
	}
	return intended
}

// migratedTables relies on apiserver reading every table.
func migratedTables() (tables []string) {
	for text := range intendedRights() {
		if table, ok := strings.CutPrefix(text, "SELECT on table "); ok {
			tables = append(tables, table)
		}
	}
	return tables
}

// ResetRights gives chuvar_app the rights that the migrations do, and takes away the others on
// tables. taken is what it took, also from those to whom chuvar_app had handed something on. left
// is what a person has to judge: that stays, and the error is ErrTooManyRights. With
// ErrOutcomeUnknown, taken is what it took if the change was saved.
func ResetRights(ctx context.Context, databaseURL string) (taken, left []string, err error) {
	latest, err := latestEmbeddedVersion()
	if err != nil {
		return nil, nil, err
	}
	var after []right
	err = asOwner(ctx, databaseURL, "resetting apiserver's rights", func(tx pgx.Tx) error {
		var current int64
		var dirty bool
		var owner string
		if err := tx.QueryRow(ctx, `SELECT version, dirty, relowner::regrole::text
			FROM public.schema_migrations, pg_class WHERE pg_class.oid = 'public.schema_migrations'::regclass`).Scan(&current, &dirty, &owner); err != nil {
			return err
		}
		if dirty || current != int64(latest) {
			return fmt.Errorf("the database is at version %d (dirty: %t) and this binary at %d: use the matching one, after a migration that succeeded", current, dirty, latest)
		}
		before, err := excessRights(ctx, tx)
		if err != nil {
			return err
		}
		handed, err := handedOn(ctx, tx)
		if err != nil {
			return err
		}
		for _, r := range before {
			if r.Resetable {
				if _, err := tx.Exec(ctx, r.revoke()); err != nil {
					return err
				}
			}
		}
		// Afterwards, because taking a right on a table takes it on each column too. The
		// default privileges fail for anyone but the owner, where GRANT and REVOKE can also only warn.
		for text := range intendedRights() {
			if err := give(ctx, tx, text, grantFor(text, owner)); err != nil {
				return err
			}
		}
		if err := give(ctx, tx, "USAGE on schema public", `GRANT USAGE ON SCHEMA public TO chuvar_app`); err != nil {
			return err
		}
		has, err := rights(ctx, tx)
		if err != nil {
			return err
		}
		// GRANT only warns where the caller has some right, but may not give this one.
		if missing := missingRights(has); len(missing) > 0 {
			return fmt.Errorf("%w: %s", errNotToGive, printable(missing))
		}
		// The list leaves this one out, because everyone may have it.
		var opens bool
		if err := tx.QueryRow(ctx, `SELECT has_schema_privilege('chuvar_app', 'public', 'USAGE')`).Scan(&opens); err != nil {
			return err
		}
		if !opens {
			return fmt.Errorf("%w: USAGE on schema public", errNotToGive)
		}
		if after, err = excessRights(ctx, tx); err != nil {
			return err
		}
		handedStill, err := handedOn(ctx, tx)
		if err != nil {
			return err
		}
		for _, r := range slices.Concat(before, handed) {
			if !slices.Contains(after, r) && !slices.Contains(handedStill, r) {
				taken = append(taken, r.String())
			}
		}
		return nil
	})
	if errors.Is(err, ErrOutcomeUnknown) {
		return taken, nil, err
	}
	if err != nil {
		return nil, nil, err
	}
	return taken, texts(after), asTooMany(after)
}

// give runs the statement that gives chuvar_app the right that text names.
func give(ctx context.Context, tx pgx.Tx, text, statement string) error {
	_, err := tx.Exec(ctx, statement)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == pgerrcode.InsufficientPrivilege {
		return fmt.Errorf("%w: %s", errNotToGive, text) // Postgres says no more than "permission denied"
	}
	return err
}

// grantFor turns a line of apiserver_rights.txt back into a statement.
func grantFor(text, owner string) string {
	if what, kinds, ok := strings.Cut(text, " on all "); ok {
		kinds, _, _ = strings.Cut(kinds, " ")
		return "ALTER DEFAULT PRIVILEGES FOR ROLE " + owner + " IN SCHEMA public GRANT " + what + " ON " + kinds + " TO chuvar_app"
	}
	return "GRANT " + text + " TO chuvar_app"
}
