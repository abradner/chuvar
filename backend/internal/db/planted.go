package db

import (
	"context"
	"errors"
	"fmt"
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

// plantedTimeout is how long to wait for a transaction that may still add something.
var plantedTimeout = 10 * time.Second

var oldestPostgres = 180000

// plantedShown bounds one message: another role can make any number of things.
const plantedShown = 20

const (
	// trusted is the one definition of who counts as the owner: whoever may become the owner of the database, or a
	// superuser, with SET ROLE. They gain nothing by leaving something for the owner to run. Being a member is not
	// enough: that can be given without the right to become the role, or even to use its rights. Who may only hand out
	// the membership (ADMIN) is not in it either. They can give themselves the rest, but not if the owner is a superuser.
	//
	// The roles that chuvar's services connect as are never in it, even if they were given that: whoever has such a
	// password must not get further with it. Nor is whoever owns chuvar's tables: that may be apiserver's role.
	trusted = `WITH service (name) AS (VALUES ('chuvar_app'), ('chuvar_agent'), ('chuvar_broker')), owner AS (
		SELECT oid, rolname FROM pg_roles r WHERE rolname = 'pg_database_owner' OR EXISTS (SELECT FROM pg_roles o
			WHERE (rolsuper OR oid = (SELECT datdba FROM pg_database WHERE datname = current_database())) AND pg_has_role(r.oid, o.oid, 'SET'))
	), trusted AS (
		SELECT oid FROM owner WHERE rolname NOT IN (SELECT name FROM service)
	)`

	// The last part is for a service that may become the owner, and for whoever uses the owner's rights without
	// that (INHERIT but not SET). Those can add things too, though no grant on public names them.
	whoCanPlant = trusted + `, granted AS (
		SELECT grantee, 'can create things in public' AS what FROM pg_namespace, aclexplode(coalesce(nspacl, acldefault('n', nspowner)))
		WHERE nspname = 'public' AND privilege_type = 'CREATE'
		UNION SELECT grantee, 'can put triggers on ' || (pg_identify_object('pg_class'::regclass, oid, 0)).identity FROM pg_class, aclexplode(relacl)
		WHERE relnamespace = 'public'::regnamespace AND privilege_type = 'TRIGGER' AND grantee <> relowner -- planted has the owners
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
	SELECT coalesce(usesysid::regrole::text, 'unknown') || ' (process ' || coalesce(l.pid::text, 'unknown') || ', transaction ' || virtualxid || ')'
	FROM pg_locks l LEFT JOIN pg_stat_activity a ON a.pid = l.pid
	WHERE locktype = 'virtualxid' AND mode = 'ExclusiveLock' AND granted AND l.pid IS DISTINCT FROM pg_backend_pid()
		AND (a.pid IS NULL OR datname = current_database() AND usesysid IS NOT NULL
			AND usesysid NOT IN (SELECT oid FROM trusted) AND pg_has_role(usesysid, session_user, 'SET') IS NOT TRUE)`

	// One that was prepared for a two-phase commit has no session any more.
	openPrepared = trusted + `
	SELECT quote_ident(owner) || ' (prepared transaction ' || quote_literal(gid) || ')' FROM pg_prepared_xacts LEFT JOIN pg_roles ON rolname = owner
	WHERE database = current_database() AND (oid IS NULL OR oid NOT IN (SELECT oid FROM trusted) AND pg_has_role(oid, session_user, 'SET') IS NOT TRUE)`

	planted = trusted + `
	SELECT o.type || ' ' || o.identity || ' belongs to ' || refobjid::regrole
	FROM pg_shdepend, pg_identify_object(classid, objid, objsubid) o
	WHERE dbid = (SELECT oid FROM pg_database WHERE datname = current_database()) AND deptype = 'o'
		AND refobjid NOT IN (SELECT oid FROM trusted) AND (o.schema = 'public' OR o.type = 'schema' AND o.identity = 'public')
	UNION
	SELECT o.type || ' ' || o.identity || ' runs a function of ' || proowner::regrole
	FROM pg_trigger t JOIN pg_class c ON c.oid = tgrelid JOIN pg_proc p ON p.oid = tgfoid, pg_identify_object('pg_trigger'::regclass, t.oid, 0) o
	WHERE relnamespace = 'public'::regnamespace AND proowner NOT IN (SELECT oid FROM trusted)
	ORDER BY 1`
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
	if tooOld, err := list(ctx, db, fmt.Sprintf(`SELECT current_setting('server_version') WHERE current_setting('server_version_num')::int < %d`, oldestPostgres)); err != nil {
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

// LookAgain returns ErrPlanted if someone has put something in public since a command checked and went to work. That
// should not be possible, and prevents nothing. But nobody then goes on without knowing.
func LookAgain(ctx context.Context, databaseURL string) error {
	pool, err := open(ctx, databaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	for _, query := range []string{whoCanPlant, planted} {
		if err := refuseIf(ctx, pool, query); err != nil {
			return fmt.Errorf("SOMETHING CHANGED WHILE THIS RAN, and may have run with the owner's rights; treat it as a break-in: %w", err)
		}
	}
	return nil
}

// waitFor waits for the transactions that are open now to end, and not for later ones: those see
// that the right is gone.
func waitFor(ctx context.Context, db beginner, query string, deadline time.Time) error {
	begun, err := list(ctx, db, query)
	for ; err == nil && len(begun) > 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			return fmt.Errorf("db: others have had a transaction open for a while, and could still add something to public with it "+
				`(docs/operations.md, "When chuvar refuses because of the schema public"): %s`, printable(begun))
		}
		var still []string
		still, err = list(ctx, db, query)
		begun = slices.DeleteFunc(begun, func(id string) bool { return !slices.Contains(still, id) })
	}
	return err
}

func refuseIf(ctx context.Context, db beginner, query string) error {
	found, err := list(ctx, db, query)
	if err != nil || len(found) == 0 {
		return err
	}
	return fmt.Errorf("%w: %s", ErrPlanted, printable(found))
}

func list(ctx context.Context, db beginner, query string) (list []string, err error) {
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		// These queries must not run anything of someone else's either.
		if _, err := tx.Exec(ctx, `SET LOCAL search_path = pg_catalog, pg_temp`); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, query)
		if err != nil {
			return err
		}
		list, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("db: looking for what other roles made in public: %w", err)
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
