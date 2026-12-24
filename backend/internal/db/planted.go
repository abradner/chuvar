package db

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
)

// ErrPlanted means that someone but the owner has or can make things in public. chuvar's SQL leaves out
// that schema, so a function there that fits its arguments better than Postgres's own would win, and run
// with the rights of whoever is connected. A table or trigger would run its owner's code too.
var ErrPlanted = errors.New(`other roles have, or can make, things in the schema public that chuvar could run with its own ` +
	`rights (docs/operations.md, "When chuvar refuses because of the schema public")`)

// ErrElsewhere means that chuvar's tables are in another schema than public, where older versions put them if the role
// had a schema of its own name, or if the address named one. chuvar would not find them, and cmd/migrate would start a
// second, empty store.
var ErrElsewhere = errors.New(`chuvar's tables are not in the schema public, and it looks for them only there ` +
	`(docs/operations.md, "When chuvar's tables are in another schema"). Nothing was changed. They are in`)

// plantedTimeout is how long to wait for a transaction that may still add something.
var plantedTimeout = 10 * time.Second

var oldestPostgres = 180000

// plantedShown bounds one message: another role can make any number of things.
const plantedShown = 20

const (
	// ownTrigger is as Postgres shows it, without public on the search path.
	ownTrigger = `CREATE TRIGGER grants_notify_revoked AFTER UPDATE OF revoked_at ON public.grants FOR EACH ROW ` +
		`WHEN (((old.revoked_at IS NULL) AND (new.revoked_at IS NOT NULL))) EXECUTE FUNCTION public.chuvar_notify_grant_revoked()`

	ownFunction = `CREATE OR REPLACE FUNCTION public.chuvar_notify_grant_revoked()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
BEGIN
    PERFORM pg_notify('chuvar_grant_revoked', NEW.id::text);
    RETURN NEW;
END;
$function$
`

	// trusted is the one definition of who counts as the owner: whoever may become the owner of the database, or a
	// superuser, with SET ROLE. They gain nothing by leaving something for the owner to run. Being a member is not
	// enough: that can be given without the right to become the role, or even to use its rights. Who may only hand out
	// the membership (ADMIN) is not in it either. They can give themselves the rest, but not if the owner is a superuser.
	//
	// The roles that chuvar's services connect as are never in it, even if they were given that: whoever has such a
	// password must not get further with it. Nor is whoever owns chuvar's tables: that may be apiserver's role.
	trusted = `WITH RECURSIVE service (name) AS (VALUES ('chuvar_app'), ('chuvar_agent'), ('chuvar_broker')), owner AS (
		SELECT oid, rolname FROM pg_roles r WHERE rolname = 'pg_database_owner' OR EXISTS (SELECT FROM pg_roles o
			WHERE (rolsuper OR oid = (SELECT datdba FROM pg_database WHERE datname = current_database())) AND pg_has_role(r.oid, o.oid, 'SET'))
	), trusted AS (
		SELECT oid FROM owner WHERE rolname NOT IN (SELECT name FROM service)
	)`

	// The last part is for a service that may become the owner, and for whoever uses the owner's rights without
	// that (INHERIT but not SET). Those can add things too, though no grant on public names them.
	//
	// makers are the roles that make chuvar's tables. A service's role is none, whatever defaults it gives itself. The
	// company that hosts the database may have defaults for a superuser of its own, which nobody else can change and
	// which do not touch those tables.
	whoCanPlant = trusted + `, makers (oid) AS (
		SELECT datdba FROM pg_database WHERE datname = current_database()
		UNION SELECT oid FROM pg_roles WHERE rolname IN (session_user, current_user)
		UNION SELECT relowner FROM pg_class WHERE oid = to_regclass('public.schema_migrations')
	), granted AS (
		SELECT grantee, 'can create things in public' AS what FROM pg_namespace, aclexplode(coalesce(nspacl, acldefault('n', nspowner)))
		WHERE nspname = 'public' AND privilege_type = 'CREATE'
		UNION SELECT grantee, 'can put triggers on ' || (pg_identify_object('pg_class'::regclass, oid, 0)).identity FROM pg_class, aclexplode(relacl)
		WHERE relnamespace = 'public'::regnamespace AND privilege_type = 'TRIGGER' AND grantee <> relowner -- planted has the owners
		UNION SELECT grantee, 'can tie tables of its own to ' || (pg_identify_object('pg_class'::regclass, oid, 0)).identity
		FROM (SELECT oid, relnamespace, relowner, relacl AS acl FROM pg_class UNION ALL
			SELECT c.oid, relnamespace, relowner, attacl FROM pg_class c JOIN pg_attribute ON attrelid = c.oid), aclexplode(acl)
		WHERE relnamespace = 'public'::regnamespace AND privilege_type = 'REFERENCES' AND grantee <> relowner
		UNION SELECT grantee, 'will have TRIGGER or REFERENCES on every new table of ' || defaclrole::regrole FROM pg_default_acl, aclexplode(defaclacl)
		WHERE defaclobjtype = 'r' AND defaclnamespace IN (0, 'public'::regnamespace) AND privilege_type IN ('TRIGGER', 'REFERENCES')
			AND defaclrole IN (SELECT oid FROM makers) AND defaclrole IN (SELECT oid FROM trusted)
		UNION SELECT r.oid, 'can act as the owner of the database' FROM pg_roles r, owner o WHERE pg_has_role(r.oid, o.oid, 'USAGE')
	)
	SELECT CASE grantee WHEN 0 THEN 'every role (PUBLIC)' ELSE grantee::regrole::text END || ' ' || what
	FROM granted WHERE grantee NOT IN (SELECT oid FROM trusted) ORDER BY 1`

	// Every open transaction holds a lock on its virtual id, one that has only read too. That counts: a statement can
	// hang on a lock after Postgres has looked at its rights, and before it has changed anything. Postgres lets
	// every role see these three columns of pg_stat_activity. A lock without a session there is waited for,
	// and a session without a role is one of Postgres's own.
	//
	// Whoever can become the role that this connection has gains no rights from running something as that role. So
	// apiserver and vault, which share one, do not wait for each other.
	openSessions = trusted + `
	SELECT virtualxid, coalesce(usesysid::regrole::text, 'unknown') || ' (process ' || coalesce(l.pid::text, 'unknown') || ', transaction ' || virtualxid || ')'
	FROM pg_locks l LEFT JOIN pg_stat_activity a ON a.pid = l.pid
	WHERE locktype = 'virtualxid' AND mode = 'ExclusiveLock' AND granted AND l.pid IS DISTINCT FROM pg_backend_pid()
		AND (a.pid IS NULL OR datname = current_database() AND usesysid IS NOT NULL
			AND usesysid NOT IN (SELECT oid FROM trusted) AND pg_has_role(usesysid, session_user, 'SET') IS NOT TRUE)`

	// One that was prepared for a two-phase commit has no session any more.
	openPrepared = trusted + `
	SELECT gid, coalesce(quote_ident(owner), 'unknown') || ' (prepared transaction ' || quote_literal(gid) || ')' FROM pg_prepared_xacts LEFT JOIN pg_roles ON rolname = owner
	WHERE database = current_database() AND (oid IS NULL OR oid NOT IN (SELECT oid FROM trusted) AND pg_has_role(oid, session_user, 'SET') IS NOT TRUE)`

	// used is all that is in public, all that is attached to it (a default, a constraint, a policy, a rule, an index),
	// the event triggers, and whatever any of those depend on, wherever it is. Schemas are left out: owning one gives no
	// right to change what others have in it, only to drop it. So are default privileges, which touch only what their role makes.
	//
	// Postgres does not record who made a trigger, so the only one let through is chuvar's own, word for word. A migration
	// that adds one has to add it here too. If it changes one, or its function, both texts have to be let through: this runs before the migration, and
	// older programs may still be running after it.
	//
	// A foreign key ties chuvar's table to another, and a child table is changed with it. Neither may lead out of public.
	//
	// The check covers what a role could leave behind with rights that can be granted on chuvar's things, on the
	// schema public or on the database. If a role other than the owner ever owned anything of chuvar's, no check can
	// tell what it left there: restore.
	// The last three parts, the text of chuvar's function and whether its trigger is there and on, do not prove that a former owner left nothing.
	planted = trusted + `, used AS (
		SELECT classid, objid FROM pg_depend WHERE refclassid = 'pg_namespace'::regclass AND refobjid = 'public'::regnamespace
			AND classid NOT IN ('pg_default_acl'::regclass, 'pg_extension'::regclass)
		UNION SELECT 'pg_event_trigger'::regclass, oid FROM pg_event_trigger
		UNION SELECT next.* FROM used u, LATERAL (
			SELECT refclassid, refobjid FROM pg_depend d WHERE d.classid = u.classid AND d.objid = u.objid
			UNION ALL SELECT d.classid, d.objid FROM pg_depend d WHERE refclassid = u.classid AND refobjid = u.objid AND deptype IN ('a', 'i')
		) next (classid, objid) WHERE next.classid NOT IN ('pg_namespace'::regclass, 'pg_default_acl'::regclass, 'pg_extension'::regclass)
	)
	SELECT o.type || ' ' || o.identity || ' belongs to ' || refobjid::regrole
	FROM pg_shdepend, pg_identify_object(classid, objid, objsubid) o
	WHERE dbid = (SELECT oid FROM pg_database WHERE datname = current_database()) AND deptype = 'o'
		AND refobjid NOT IN (SELECT oid FROM trusted) AND (o.schema = 'public' OR o.type = 'schema' AND o.identity = 'public')
	UNION
	SELECT o.type || ' ' || o.identity || CASE WHEN classid <> 'pg_event_trigger'::regclass THEN ' is used from public or by an event trigger, and' ELSE '' END
		|| ' belongs to ' || s.refobjid::regrole
	FROM used JOIN pg_shdepend s USING (classid, objid), pg_identify_object(classid, objid, 0) o
	WHERE dbid = (SELECT oid FROM pg_database WHERE datname = current_database()) AND deptype = 'o'
		AND s.refobjid NOT IN (SELECT oid FROM trusted) AND o.schema IS DISTINCT FROM 'public'
	UNION
	SELECT o.type || ' ' || o.identity || ' ties a table outside public to ' || confrelid::regclass
	FROM pg_constraint k JOIN pg_class own ON own.oid = conrelid JOIN pg_class c ON c.oid = confrelid, pg_identify_object('pg_constraint'::regclass, k.oid, 0) o
	WHERE c.relnamespace = 'public'::regnamespace AND own.relnamespace <> c.relnamespace
	UNION
	SELECT 'table ' || inhrelid::regclass || ' is outside public and a child of ' || inhparent::regclass
	FROM pg_inherits JOIN pg_class own ON own.oid = inhrelid JOIN pg_class c ON c.oid = inhparent
	WHERE c.relnamespace = 'public'::regnamespace AND own.relnamespace <> c.relnamespace
	UNION
	SELECT o.type || ' ' || o.identity || ' is not chuvar''s'
	FROM pg_trigger t JOIN pg_class c ON c.oid = tgrelid, pg_identify_object('pg_trigger'::regclass, t.oid, 0) o
	WHERE relnamespace = 'public'::regnamespace AND NOT tgisinternal AND pg_get_triggerdef(t.oid) <> '` + ownTrigger + `'
	UNION
	SELECT 'function ' || oid::regprocedure || ' is not as chuvar made it' FROM pg_proc
	WHERE pronamespace = 'public'::regnamespace AND proname = 'chuvar_notify_grant_revoked' AND prokind = 'f' AND pg_get_functiondef(oid) <> $chuvar$` + ownFunction + `$chuvar$
	UNION
	SELECT 'trigger ' || tgname || ' on ' || tgrelid::regclass || ' is switched off' FROM pg_trigger
	WHERE tgrelid = to_regclass('public.grants') AND tgname = 'grants_notify_revoked' AND tgenabled IN ('D', 'R')
	UNION
	SELECT 'trigger grants_notify_revoked on public.grants is missing' -- the same migration makes this table
	WHERE to_regclass('public.capability_grant_tokens') IS NOT NULL
		AND NOT EXISTS (SELECT FROM pg_trigger WHERE tgrelid = to_regclass('public.grants') AND tgname = 'grants_notify_revoked')
	ORDER BY 1`

	// The tables are those of the first migration. Only a trusted role's are a reason to refuse: otherwise whoever can
	// make a schema could keep chuvar from starting. Nor are they if public has some, because the others can be a copy.
	elsewhere = trusted + `
	SELECT quote_ident(nspname), bool_and(relowner IN (SELECT oid FROM trusted))
		AND NOT EXISTS (SELECT FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relname = 'facts')
	FROM pg_class JOIN pg_namespace n ON n.oid = relnamespace
	WHERE relkind = 'r' AND nspname <> 'public' AND relname IN ('facts', 'fact_scopes', 'grants', 'grant_scopes', 'staged_diffs', 'audit_log')
	GROUP BY nspname HAVING count(*) = 6 ORDER BY 1`
)

type beginner interface {
	Begin(context.Context) (pgx.Tx, error)
}

// checkPlanted returns ErrPlanted unless everything in public was made by a role that can do anything anyway, and
// nobody else can add to it. The order leaves no gap: nobody else can begin to add something, what they had
// begun has ended, and only then does it look. Each query sees what was committed before it.
//
// One thing escapes it: a session that has already become the owner keeps that after losing the right to.
func checkPlanted(ctx context.Context, db beginner) error {
	// Before 16, Postgres cannot answer the questions below. The migrations need 18.
	if tooOld, err := list(ctx, db, fmt.Sprintf(`SELECT current_setting('server_version') WHERE current_setting('server_version_num')::int < %d`, oldestPostgres), pgx.RowTo[string]); err != nil {
		return err
	} else if len(tooOld) > 0 {
		return fmt.Errorf("db: chuvar needs Postgres %d or later, and this is %s", oldestPostgres/10000, printable(tooOld))
	}
	if err := refuseIf(ctx, db, whoCanPlant); err != nil {
		return err
	}
	// In this order, because an open transaction can become a prepared one.
	deadline := time.Now().Add(plantedTimeout)
	for _, query := range []string{openSessions, openPrepared} {
		if err := waitFor(ctx, db, query, deadline); err != nil {
			return err
		}
	}
	return refuseIf(ctx, db, planted)
}

// checkElsewhere returns ErrElsewhere if chuvar's tables are in another schema and not in public. If it cannot tell
// whether those are the ones in use, it only warns.
func checkElsewhere(ctx context.Context, db beginner) error {
	type schema struct {
		Name   string
		Refuse bool
	}
	schemas, err := list(ctx, db, elsewhere, pgx.RowToStructByPos[schema])
	if err != nil {
		return err
	}
	var refuse, warn []string
	for _, s := range schemas {
		if s.Refuse {
			refuse = append(refuse, s.Name)
		} else {
			warn = append(warn, s.Name)
		}
	}
	if len(refuse) > 0 {
		return fmt.Errorf("db: %w %s", ErrElsewhere, printable(refuse))
	}
	if len(warn) > 0 {
		slog.Warn(`db: another schema has tables like chuvar's, and only those in public are used. If your data is in the other one, `+
			`stop chuvar now (docs/operations.md, "When chuvar's tables are in another schema")`, "schemas", printable(warn))
	}
	return nil
}

// LookAgain returns ErrPlanted if someone has put something in public since a command checked and went to work. That
// should not be possible, and prevents nothing. But nobody then goes on without knowing. Any other error means that it
// could not look.
func LookAgain(ctx context.Context, databaseURL string) error {
	const unknown = "the last look at the database failed, so it is not known whether something changed while this ran. " +
		"Run it again; if it then refuses because of the schema public, treat that as a break-in: %w"
	pool, err := open(ctx, databaseURL)
	if err != nil {
		return fmt.Errorf(unknown, err)
	}
	defer pool.Close()
	for _, query := range []string{whoCanPlant, planted} {
		if err := refuseIf(ctx, pool, query); err != nil && !errors.Is(err, ErrPlanted) {
			return fmt.Errorf(unknown, err)
		} else if err != nil {
			return fmt.Errorf("SOMETHING CHANGED WHILE THIS RAN, and may have run with the owner's rights; treat it as a break-in: %w", err)
		}
	}
	return nil
}

// transaction is one that others have open. Its role can get another name, or be dropped, while it is.
type transaction struct{ ID, Shown string }

func shown(all []transaction) (out []string) {
	for _, t := range all {
		out = append(out, t.Shown)
	}
	return out
}

// waitFor waits for the transactions that are open now to end, and not for later ones: those see
// that the right is gone.
func waitFor(ctx context.Context, db beginner, query string, deadline time.Time) error {
	begun, err := list(ctx, db, query, pgx.RowToStructByPos[transaction])
	for ; err == nil && len(begun) > 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			return fmt.Errorf("db: others have had a transaction open for a while, and could still add something to public with it "+
				`(docs/operations.md, "When chuvar refuses because of the schema public"): %s`, printable(shown(begun)))
		}
		var still []transaction
		still, err = list(ctx, db, query, pgx.RowToStructByPos[transaction])
		begun = slices.DeleteFunc(begun, func(b transaction) bool {
			return !slices.ContainsFunc(still, func(s transaction) bool { return s.ID == b.ID })
		})
	}
	return err
}

func refuseIf(ctx context.Context, db beginner, query string) error {
	found, err := list(ctx, db, query, pgx.RowTo[string])
	if err != nil || len(found) == 0 {
		return err
	}
	return fmt.Errorf("%w: %s", ErrPlanted, printable(found))
}

func list[T any](ctx context.Context, db beginner, query string, row pgx.RowToFunc[T]) (list []T, err error) {
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		// These queries must not run anything of someone else's either.
		// The other setting would change how Postgres shows a trigger.
		if _, err := tx.Exec(ctx, `SET LOCAL search_path = pg_catalog, pg_temp; SET LOCAL quote_all_identifiers = off`); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, query)
		if err != nil {
			return err
		}
		list, err = pgx.CollectRows(rows, row)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("db: looking at what is in the database: %w", err)
	}
	return list, nil
}

// printable is for names that someone else chose, and an operator reads in a terminal.
func printable(found []string) string {
	more := ""
	if len(found) > plantedShown {
		more = fmt.Sprintf("; and %d more", len(found)-plantedShown)
		found = found[:plantedShown]
	}
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, strings.Join(found, "; ")+more)
}
