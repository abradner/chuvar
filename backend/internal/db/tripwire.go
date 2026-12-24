package db

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgerrcode"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The record of what a tripwire stopped (issue #84; docs/decisions.md, "Tripwires").
// apiserver reads it with CheckTripwire. The rest is cmd/migrate's: it takes the
// owner's rights, so whoever has a service's password cannot acknowledge the trip
// that they caused.

var (
	// ErrTripwireRecord means that events could be missed: the record cannot be read or
	// written, apiserver's role could acknowledge its own, or the table is one that loses rows
	// after a crash or shares them with another.
	ErrTripwireRecord = errors.New("the record of tripwire events cannot be used (" + tripwireGuide + ")")
	// ErrOutcomeUnknown means that a change may have been saved or not.
	ErrOutcomeUnknown = errors.New("the database did not say whether the change was saved")
	// ErrNoSuchEvent means the id is not that of an event still to be acknowledged.
	ErrNoSuchEvent = errors.New("no unacknowledged event has that id")
)

const (
	tripwireGuide = `docs/operations.md, "When a tripwire stopped chuvar"`

	tripwireEventsVersion = 20261222200000
	tripwireEventsFile    = "migrations/20261222200000_tripwire_events.up.sql"

	// Whoever has a service's password can add any number of events. These bound how
	// many one message prints, and how many are counted.
	eventsShown   = 5
	eventsCounted = 1000
	// Of each event's detail, when several are printed.
	detailShown = 200
)

// tripwireTimeout keeps a locked table from holding up a start, or an operator,
// without a word.
var tripwireTimeout = 10 * time.Second

// questionTime is how long an operator can take to answer while the record is locked. TripRecorder outlasts it (lockedTime).
var questionTime = 2 * time.Minute

// seesWhatIsNew lets each statement see what was committed before it, whatever the default of the role or the database is.
var seesWhatIsNew = pgx.TxOptions{IsoLevel: pgx.ReadCommitted}

// requireOurs reports an error unless a table is an ordinary one, without rules, triggers or row security, that
// belongs to someone who counts as the owner (trusted). Whoever owns it can hide and change every row. Open has seen to
// most of this, but only when it connected.
func requireOurs(ctx context.Context, tx pgx.Tx, table string) error {
	var ours bool
	err := tx.QueryRow(ctx, trusted+` SELECT relkind = 'r' AND NOT relhasrules AND NOT relhastriggers AND NOT relrowsecurity AND relowner IN (SELECT oid FROM trusted)
		FROM pg_class WHERE oid = to_regclass($1)::oid`, "public."+pgx.Identifier{table}.Sanitize()).Scan(&ours)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("the table %s is missing", table)
	}
	if err == nil && !ours {
		return fmt.Errorf("%s is not the table that chuvar made: it belongs to someone else, or is a view, or has a trigger, a rule or row security", table)
	}
	return err
}

// TripwireEvent is one time that a tripwire stopped chuvar.
type TripwireEvent struct {
	ID         string
	HappenedAt time.Time
	Signal     string
	Detail     string
}

// String quotes the text: whoever has a service's password can write it.
func (e TripwireEvent) String() string {
	return fmt.Sprintf("%s at %s, %q: %q", e.ID, e.HappenedAt.Format(time.RFC3339), e.Signal, e.Detail)
}

// TrippedError lists the events nobody has acknowledged, oldest first.
type TrippedError struct {
	Total  int             // never more than eventsCounted + 1
	Events []TripwireEvent // the first few
}

func (e *TrippedError) Error() string {
	return fmt.Sprintf("a tripwire stopped chuvar, and it stays down until a person has looked into it and "+
		"acknowledged it (%s). %s", tripwireGuide, e.list())
}

func (e *TrippedError) list() string {
	shown := make([]string, len(e.Events))
	for i, event := range e.Events {
		if detail := []rune(event.Detail); len(detail) > detailShown {
			event.Detail = string(detail[:detailShown]) + "..."
		}
		shown[i] = event.String()
	}
	total := fmt.Sprint(e.Total)
	if e.Total > eventsCounted {
		total = fmt.Sprintf("more than %d", eventsCounted)
	}
	if e.Total > len(e.Events) {
		total += fmt.Sprintf(", the first %d", len(e.Events))
	}
	return fmt.Sprintf("Unacknowledged events: %s: %s", total, strings.Join(shown, "; "))
}

// CheckTripwire returns nil only if every event that it sees is acknowledged and a new one is seen to
// be recorded and to count. It looks once: an event that is committed after its last read, while
// apiserver is still starting or later, only keeps the next start down. Otherwise the error is a *TrippedError or ErrTripwireRecord, or
// both: events that are open must not hide that others could have been taken away.
func CheckTripwire(ctx context.Context, pool *pgxpool.Pool) error {
	ctx, cancel := context.WithTimeout(ctx, tripwireTimeout)
	defer cancel()
	var open *TrippedError
	err := pgx.BeginTxFunc(ctx, pool, seesWhatIsNew, func(tx pgx.Tx) (err error) {
		if err := requireOurs(ctx, tx, "tripwire_events"); err != nil {
			return err
		}
		if open, err = unacknowledged(ctx, tx, "tripwire_events"); err != nil {
			return err
		}
		if open != nil {
			return requireKept(ctx, tx)
		}
		if err := checkRecord(ctx, tx); err != nil {
			return err
		}
		// One may have come in since. What checkRecord saw can be its own.
		open, err = unacknowledged(ctx, tx, "tripwire_events")
		return err
	})
	if err != nil {
		err = fmt.Errorf("%w: %w", ErrTripwireRecord, err)
	}
	switch {
	case open == nil:
		return err
	case err != nil:
		return fmt.Errorf("%w. Also, %w", open, err)
	default:
		return open
	}
}

// checkRecord writes an event, looks for it and takes it back, and then requireKept.
func checkRecord(ctx context.Context, tx pgx.Tx) error {
	sub, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	if _, err := sub.Exec(ctx, `INSERT INTO public.tripwire_events (signal, detail) VALUES ('test', '')`); err != nil {
		return fmt.Errorf("writing to it failed: %w", err)
	}
	if written, err := unacknowledged(ctx, sub, "tripwire_events"); err != nil {
		return err
	} else if written == nil {
		return errors.New("an event that was added to it does not show up")
	}
	if err := sub.Rollback(ctx); err != nil {
		return err
	}
	return requireKept(ctx, tx)
}

// requireRole is for a database that was restored on a server without chuvar's roles. The
// rights on every table are then missing too, so this must not pass for harmless.
func requireRole(ctx context.Context, tx pgx.Tx) error {
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'chuvar_app')`).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return errors.New(`the role chuvar_app does not exist on this server, so chuvar's tables have lost their rights too ` +
			`(docs/operations.md, "Restoring a dump on another server")`)
	}
	return nil
}

// requireKept reports an error if an event could be changed or lost after it was recorded.
func requireKept(ctx context.Context, tx pgx.Tx) error {
	if err := requireRights(ctx, tx); err != nil {
		return err
	}
	// Rights on a parent reach the rows of its children, and rows of a child show up in the parent.
	var logged, linked bool
	if err := tx.QueryRow(ctx, `SELECT relpersistence = 'p', EXISTS (SELECT FROM pg_inherits WHERE oid IN (inhrelid, inhparent))
		FROM pg_class WHERE oid = 'public.tripwire_events'::regclass`).Scan(&logged, &linked); err != nil {
		return err
	}
	if !logged {
		return errors.New("the table tripwire_events is unlogged, so Postgres empties it after a crash")
	}
	if linked {
		return errors.New("the table tripwire_events has a parent or a child, and events could be changed there")
	}
	return nil
}

// requireRights reports an error if the role that adds events could also hide them. Every role that it belongs to
// counts, however it does: it may be able to switch to that one, or to let itself do so.
func requireRights(ctx context.Context, tx pgx.Tx) error {
	if err := requireRole(ctx, tx); err != nil {
		return err
	}
	var tooMuch bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_roles r, CAST('public.tripwire_events' AS regclass) AS t WHERE pg_has_role('chuvar_app', r.oid, 'MEMBER')
		AND (has_table_privilege(r.oid, t, 'DELETE, TRUNCATE') OR has_any_column_privilege(r.oid, t, 'UPDATE') OR has_column_privilege(r.oid, t, 'acknowledged_at', 'INSERT')))`).Scan(&tooMuch); err != nil {
		return err
	}
	if tooMuch {
		return errors.New("the role chuvar_app could acknowledge, change or delete events, itself or through a role that it belongs to")
	}
	return nil
}

// unacknowledged returns nil if there is none. The ids are in order of time, and the
// limit on the count lets Postgres stop early in a flood.
func unacknowledged(ctx context.Context, tx pgx.Tx, table string) (*TrippedError, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, happened_at, signal, detail, count(*) OVER () FROM (
			SELECT * FROM public.`+pgx.Identifier{table}.Sanitize()+` WHERE acknowledged_at IS NULL ORDER BY id LIMIT $1
		) AS open ORDER BY open.id LIMIT $2`, eventsCounted+1, eventsShown)
	if err != nil {
		return nil, err
	}
	open := &TrippedError{}
	var e TripwireEvent
	if _, err := pgx.ForEachRow(rows, []any{&e.ID, &e.HappenedAt, &e.Signal, &e.Detail, &open.Total}, func() error {
		open.Events = append(open.Events, e)
		return nil
	}); err != nil {
		return nil, err
	}
	if len(open.Events) == 0 {
		return nil, nil
	}
	return open, nil
}

// asError keeps a nil *TrippedError from becoming an error that is not nil.
func (e *TrippedError) asError() error {
	if e == nil {
		return nil
	}
	return e
}

// AcknowledgeTripwire marks one event as looked into. confirm is shown the event and
// can still refuse. left is a *TrippedError if other events remain.
func AcknowledgeTripwire(ctx context.Context, databaseURL, id string, confirm func(shown string) error) (left, err error) {
	var open *TrippedError
	err = changeRecord(ctx, databaseURL, func(tx pgx.Tx) error {
		var e TripwireEvent
		if err := requireOurs(ctx, tx, "tripwire_events"); err != nil {
			return fmt.Errorf("%w: %w", ErrTripwireRecord, err)
		}
		// FOR UPDATE takes the owner's rights, so whoever lacks them is told before
		// being asked anything. It also keeps the row where it is (ctid).
		var place string
		err := tx.QueryRow(ctx, `SELECT ctid::text, id::text, happened_at, signal, detail FROM public.tripwire_events
			WHERE id::text = lower($1) AND acknowledged_at IS NULL FOR UPDATE`, id).
			Scan(&place, &e.ID, &e.HappenedAt, &e.Signal, &e.Detail)
		if errors.Is(err, pgx.ErrNoRows) {
			if open, err = unacknowledged(ctx, tx, "tripwire_events"); err != nil {
				return err
			}
			if open == nil {
				return fmt.Errorf("%w: every event is acknowledged", ErrNoSuchEvent)
			}
			return fmt.Errorf("%w. %s", ErrNoSuchEvent, open.list())
		}
		if err != nil {
			return err
		}
		if err := confirm(e.String()); err != nil {
			return err
		}
		// Only the event that was shown: in a damaged table another can have the same id.
		done, err := tx.Exec(ctx, `UPDATE public.tripwire_events SET acknowledged_at = now() WHERE ctid = $1::text::tid`, place)
		if err != nil {
			return err
		}
		if n := done.RowsAffected(); n != 1 {
			return fmt.Errorf("%w: acknowledging this one event would have changed %d rows", ErrTripwireRecord, n)
		}
		open, err = unacknowledged(ctx, tx, "tripwire_events")
		return err
	})
	if err != nil {
		return nil, err
	}
	return open.asError(), nil
}

// SetTripwireRecordAside keeps the table under another name, whatever is in it or wrong
// with it, and starts a new one. It is the way out of every ErrTripwireRecord that is about
// the table, and not about a role or a setting that every table shares, so it
// does not judge whether it is needed: a wrong "nothing is broken" would leave the
// operator locked out. confirm is shown what is unacknowledged, or why that cannot be
// told, and can still refuse.
func SetTripwireRecordAside(ctx context.Context, databaseURL string, confirm func(shown string) error) error {
	return changeRecord(ctx, databaseURL, func(tx pgx.Tx) error {
		if err := requireRole(ctx, tx); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT to_regclass('public.tripwire_events') IS NOT NULL`).Scan(&exists); err != nil {
			return err
		}
		name := "tripwire_events_" + time.Now().UTC().Format("20060102_150405")
		what := "There is no record of events."
		if exists {
			// Before looking, so that nothing is added to it unseen while the operator
			// decides. Whoever tries has to wait, and then adds to the new table. So the
			// question has a limit, and a TripRecorder waits for longer than that.
			to := pgx.Identifier{name}.Sanitize()
			doubt := missingEvents(ctx, tx) // the next statement takes the rights away
			if _, err := tx.Exec(ctx, `ALTER TABLE public.tripwire_events RENAME TO `+to); err != nil {
				return err
			}
			parents, err := leaveParents(ctx, tx, name)
			if err != nil {
				return err
			}
			others, err := leaveToOwner(ctx, tx, name)
			if err != nil {
				return err
			}
			what = fmt.Sprintf("The whole record is set aside as the table %s. %s%s%s%s", name, doubt, parents, others, whatIsOpen(ctx, tx, name))
		}
		if err := inTime(confirm, what+"\nA new, empty record takes its place, and these events no longer keep chuvar from starting."); err != nil {
			return err
		}
		// The migration's own file, so that the table is defined once.
		file, err := migrationsFS.ReadFile(tripwireEventsFile)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, string(file)); err != nil {
			return err
		}
		if err := checkRecord(ctx, tx); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO public.tripwire_events (signal, detail, acknowledged_at) VALUES ('record_set_aside', left($1, 1000), clock_timestamp())`, what)
		return err
	})
}

// inTime gives up on a question that nobody answers within questionTime. The question itself goes on, because nothing can
// interrupt reading from a terminal: the program is about to end.
func inTime(confirm func(shown string) error, shown string) error {
	answer := make(chan error, 1)
	go func() { answer <- confirm(shown) }()
	select {
	case err := <-answer:
		return err
	case <-time.After(questionTime):
		return fmt.Errorf("no answer within %s, and nobody can record an event while this waits. Look into it first, then run the command again", questionTime)
	}
}

// missingEvents is a warning if the record could have lost events, or nothing. It leaves the
// transaction usable.
func missingEvents(ctx context.Context, tx pgx.Tx) string {
	sub, err := tx.Begin(ctx)
	if err == nil {
		defer sub.Rollback(ctx) //nolint:errcheck // if it fails, so does the next statement
		err = requireKept(ctx, sub)
	}
	if err != nil {
		return fmt.Sprintf("Events may be missing from it: %v. ", err)
	}
	return ""
}

// leaveParents takes a table away from those that it inherits from or is a partition of: whoever may change
// one of them could change its rows there. Its own children stay, because chuvar never writes to one. It returns a
// sentence about those links, because nothing else shows them afterwards, or nothing. One that cannot be cut stays: that
// must not keep the operator from a new record.
func leaveParents(ctx context.Context, tx pgx.Tx, table string) (string, error) {
	rows, err := tx.Query(ctx, `SELECT inhparent::regclass::text, format(CASE WHEN relispartition THEN 'ALTER TABLE %1$s DETACH PARTITION %2$s' ELSE 'ALTER TABLE %2$s NO INHERIT %1$s' END,
		inhparent::regclass, inhrelid::regclass) FROM pg_inherits JOIN pg_class c ON c.oid = inhrelid WHERE inhrelid = $1::regclass ORDER BY 1`, "public."+table)
	if err != nil {
		return "", err
	}
	type link struct{ Parent, Cut string }
	links, err := pgx.CollectRows(rows, pgx.RowToStructByPos[link])
	if err != nil {
		return "", err
	}
	var were []string
	var cut, still string
	for _, l := range links {
		if err := pgx.BeginFunc(ctx, tx, func(sub pgx.Tx) error {
			_, err := sub.Exec(ctx, l.Cut)
			return err
		}); err != nil {
			still += fmt.Sprintf("It is still linked to %s, and whoever may change that table may be able to change old events there: %v. ", printable([]string{l.Parent}), err)
			continue
		}
		were = append(were, printable([]string{l.Parent}))
	}
	if were != nil {
		cut = fmt.Sprintf("It was linked to %s, and whoever may change that could have changed events there. It no longer is. ", strings.Join(were, " and "))
	}
	return cut + still, nil
}

// leaveToOwner takes every right on a table from everyone but its owner. Roles that may use every table, such as
// pg_write_all_data, have none on this one, and keep theirs. It returns a sentence about
// those that chuvar had not given, because nothing else shows them afterwards, or nothing.
func leaveToOwner(ctx context.Context, tx pgx.Tx, table string) (string, error) {
	rows, err := tx.Query(ctx, `SELECT CASE grantee WHEN 0 THEN 'PUBLIC' ELSE quote_ident(rolname) END, privilege_type || coalesce(' (' || quote_ident(attname) || ')', '')
		FROM pg_class c, LATERAL (SELECT relacl, NULL::name UNION ALL SELECT attacl, attname FROM pg_attribute WHERE attrelid = c.oid) a (acl, attname),
			aclexplode(acl) LEFT JOIN pg_roles r ON r.oid = grantee
		WHERE c.oid = $1::regclass AND grantee <> relowner AND (grantee = 0 OR rolname IS NOT NULL) ORDER BY 1, 2`, "public."+table)
	if err != nil {
		return "", err
	}
	var roles, others []string
	var who, right string
	if _, err := pgx.ForEachRow(rows, []any{&who, &right}, func() error {
		if !slices.Contains(roles, who) {
			roles = append(roles, who)
		}
		if who != "chuvar_app" || !slices.Contains([]string{"SELECT", "INSERT (signal)", "INSERT (detail)"}, right) {
			others = append(others, who+": "+right)
		}
		return nil
	}); err != nil {
		return "", err
	}
	for _, who := range roles {
		// CASCADE is for those to whom it had handed a right on.
		if _, err := tx.Exec(ctx, `REVOKE ALL ON public.`+table+` FROM `+who+` CASCADE`); err != nil {
			return "", err
		}
	}
	if others == nil {
		return "", nil
	}
	return fmt.Sprintf("It was open to more than it should be (%s). Those rights are gone. ", printable(others)), nil
}

// whatIsOpen gives up after a while, and leaves the transaction usable.
func whatIsOpen(ctx context.Context, tx pgx.Tx, table string) string {
	sub, err := tx.Begin(ctx)
	if err == nil {
		defer sub.Rollback(ctx) //nolint:errcheck // if it fails, so does the next statement
		_, err = sub.Exec(ctx, fmt.Sprintf(`SET LOCAL statement_timeout = %d`, tripwireTimeout.Milliseconds()))
	}
	if err == nil {
		err = requireOurs(ctx, sub, table)
	}
	var open *TrippedError
	if err == nil {
		open, err = unacknowledged(ctx, sub, table)
	}
	switch {
	case err != nil:
		return fmt.Sprintf("Its events cannot be read, so some may be unacknowledged: %v", err)
	case open == nil:
		return "Every event in it is acknowledged."
	default:
		return open.list()
	}
}

// changeRecord runs one change to the record in one transaction.
func changeRecord(ctx context.Context, databaseURL string, change func(pgx.Tx) error) error {
	return asOwner(ctx, databaseURL, "tripwire events", func(tx pgx.Tx) error {
		err := change(tx)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code != pgerrcode.InsufficientPrivilege && pgErr.Code != pgerrcode.LockNotAvailable {
			return fmt.Errorf("%w: %w", ErrTripwireRecord, err)
		}
		return err
	})
}

// asOwner runs one change in one transaction, and does not wait for a lock without end. Its error
// names what it was for and says whether anything was changed.
func asOwner(ctx context.Context, databaseURL, what string, change func(pgx.Tx) error) error {
	pool, err := Open(ctx, databaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	committing := false
	err = pgx.BeginTxFunc(ctx, pool, seesWhatIsNew, func(tx pgx.Tx) error {
		// The last two would end the session while a person is still deciding.
		if _, err := tx.Exec(ctx, fmt.Sprintf(`SET LOCAL lock_timeout = %d; SET LOCAL idle_in_transaction_session_timeout = 0; SET LOCAL transaction_timeout = 0`,
			tripwireTimeout.Milliseconds())); err != nil {
			return err
		}
		err := change(tx)
		committing = err == nil
		return err
	})
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	answered := errors.As(err, &pgErr)
	refused := answered && pgErr.SeverityUnlocalized == "ERROR" || errors.Is(err, pgx.ErrTxCommitRollback)
	if committing && !refused {
		return fmt.Errorf("db: %s: %w. When you start apiserver, "+
			"it says whether anything still keeps it down. If so, run the same command again: %w", what, ErrOutcomeUnknown, err)
	}
	if answered {
		switch pgErr.Code {
		case pgerrcode.InsufficientPrivilege:
			err = fmt.Errorf("%w: %w", ErrNotOwner, err)
		case pgerrcode.LockNotAvailable:
			err = fmt.Errorf("something else has the table open; stop chuvar and end every other connection to the database: %w", err)
		}
	}
	return fmt.Errorf("db: %s: nothing was changed: %w", what, err)
}
