package db

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func yes(string) error { return nil }

// tripwireDB returns the owner's pool on a database whose record is empty and whole,
// and leaves it like that.
func tripwireDB(t *testing.T) *pgxpool.Pool {
	t.Helper()
	admin := adminPool(t)
	reset := func() {
		ctx := context.Background()
		rows, err := admin.Query(ctx, `SELECT format('DROP %s IF EXISTS public.%I CASCADE', CASE relkind WHEN 'v' THEN 'VIEW' ELSE 'TABLE' END, relname)
			FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p', 'v') AND relname LIKE 'tripwire\_events%' ORDER BY relkind DESC`)
		require.NoError(t, err)
		drops, err := pgx.CollectRows(rows, pgx.RowTo[string])
		require.NoError(t, err)
		for _, drop := range drops {
			_, err := admin.Exec(ctx, drop)
			require.NoError(t, err)
		}
		// Then the way every database gets it, through the migrations.
		file, err := migrationsFS.ReadFile(tripwireEventsFile)
		require.NoError(t, err)
		_, err = admin.Exec(ctx, string(file))
		require.NoError(t, err)
		require.NoError(t, atTripwireEvents(t).Steps(-1))
		require.NoError(t, Migrate(testDatabaseURL(t)))
	}
	reset()
	t.Cleanup(reset)
	return admin
}

// atTripwireEvents leaves the schema at the migration that makes the record.
func atTripwireEvents(t *testing.T) *migrate.Migrate {
	t.Helper()
	m, closeFn, err := migrator(testDatabaseURL(t))
	require.NoError(t, err)
	t.Cleanup(closeFn)
	if err := m.Migrate(tripwireEventsVersion); !errors.Is(err, migrate.ErrNoChange) {
		require.NoError(t, err, "a later down file has to work on a record as the first migration made it")
	}
	return m
}

func trip(t *testing.T, pool *pgxpool.Pool, signal string) string {
	t.Helper()
	var id string
	require.NoError(t, pool.QueryRow(context.Background(),
		`INSERT INTO tripwire_events (signal, detail) VALUES ($1, 'made by a test') RETURNING id::text`, signal).Scan(&id))
	return id
}

func requireOpen(t *testing.T, err error, ids ...string) {
	t.Helper()
	var tripped *TrippedError
	require.ErrorAs(t, err, &tripped)
	require.Equal(t, len(ids), tripped.Total)
	got := []string{}
	for _, e := range tripped.Events {
		got = append(got, e.ID)
	}
	require.Equal(t, ids, got)
}

func TestCheckTripwire_HoldsUntilEveryEventIsAcknowledged(t *testing.T) {
	admin := tripwireDB(t)
	app := connectAs(t, admin, "chuvar_app")
	ctx := context.Background()
	require.NoError(t, CheckTripwire(ctx, app))

	first, second := trip(t, app, "foreign_connection"), trip(t, app, "refused_query")
	err := CheckTripwire(ctx, app)
	requireOpen(t, err, first, second)
	require.ErrorContains(t, err, first)
	require.ErrorContains(t, err, "foreign_connection")
	require.ErrorContains(t, err, "When a tripwire stopped chuvar")

	left, err := AcknowledgeTripwire(ctx, testDatabaseURL(t), first, yes)
	require.NoError(t, err)
	requireOpen(t, left, second)
	requireOpen(t, CheckTripwire(ctx, app), second)

	left, err = AcknowledgeTripwire(ctx, testDatabaseURL(t), second, yes)
	require.NoError(t, err)
	require.Nil(t, left)
	require.NoError(t, CheckTripwire(ctx, app))

	var kept int
	require.NoError(t, admin.QueryRow(ctx, `SELECT count(*) FROM tripwire_events WHERE signal IN ('foreign_connection', 'refused_query')`).Scan(&kept))
	require.Equal(t, 2, kept, "an acknowledged event stays on record")
}

// Whoever has apiserver's password can add events. That must neither bury the operator
// in them nor slow the start.
func TestCheckTripwire_ShowsAFewOfMany(t *testing.T) {
	admin := tripwireDB(t)
	_, err := admin.Exec(context.Background(), `INSERT INTO tripwire_events (signal, detail)
		SELECT 'flood', repeat('x', 1000) FROM generate_series(1, 5000)`)
	require.NoError(t, err)
	err = CheckTripwire(context.Background(), admin)
	var tripped *TrippedError
	require.ErrorAs(t, err, &tripped)
	require.Equal(t, eventsCounted+1, tripped.Total)
	require.Len(t, tripped.Events, eventsShown)
	require.ErrorContains(t, err, "more than 1000, the first 5")
	require.Less(t, len(err.Error()), 10000)

	// Quoting makes some characters ten times as long.
	_, err = admin.Exec(context.Background(), `UPDATE tripwire_events SET detail = repeat(U&'\+01F3F4' || U&'\+0E0067', 500)`)
	require.NoError(t, err)
	err = CheckTripwire(context.Background(), admin)
	require.ErrorAs(t, err, &tripped)
	require.ErrorContains(t, err, `..."`)
	require.Less(t, len(err.Error()), 15000)
	require.Len(t, []rune(tripped.Events[0].Detail), 1000, "only what is printed is shortened")
}

// Whoever sees only the events that are open would acknowledge them, and never learn that
// others may be gone.
func TestCheckTripwire_OpenEventsDoNotHideWrongRights(t *testing.T) {
	ctx := context.Background()
	admin := tripwireDB(t)
	app := connectAs(t, admin, "chuvar_app")
	id := trip(t, app, "foreign_connection")
	require.NotErrorIs(t, CheckTripwire(ctx, app), ErrTripwireRecord)

	execAll(t, admin, `GRANT DELETE ON tripwire_events TO chuvar_app`)
	err := CheckTripwire(ctx, app)
	requireOpen(t, err, id)
	require.ErrorIs(t, err, ErrTripwireRecord)
	require.ErrorContains(t, err, id)
	require.ErrorContains(t, err, "could acknowledge, change or delete events, itself")

	require.NoError(t, SetTripwireRecordAside(ctx, testDatabaseURL(t), func(shown string) error {
		require.Contains(t, shown, id)
		require.Contains(t, shown, "Events may be missing from it: the role chuvar_app could acknowledge")
		return nil
	}))
	require.NoError(t, CheckTripwire(ctx, app))
}

// An event that is open must not hide that others may already be gone.
func TestCheckTripwire_NamesATableThatKeepsNothing(t *testing.T) {
	ctx := context.Background()
	for breakIt, says := range map[string]string{
		`ALTER TABLE tripwire_events SET UNLOGGED`: "is unlogged",
		`CREATE TABLE tripwire_events_parent (LIKE tripwire_events); ALTER TABLE tripwire_events INHERIT tripwire_events_parent`: "has a parent or a child",
		`CREATE TABLE tripwire_events_child () INHERITS (tripwire_events)`:                                                       "has a parent or a child",
	} {
		admin := tripwireDB(t)
		app := connectAs(t, admin, "chuvar_app")
		require.NoError(t, CheckTripwire(ctx, app))
		execAll(t, admin, breakIt)
		err := CheckTripwire(ctx, app)
		require.ErrorIs(t, err, ErrTripwireRecord)
		require.ErrorContains(t, err, says)
		id := trip(t, admin, "foreign_connection")
		err = CheckTripwire(ctx, app)
		requireOpen(t, err, id)
		require.ErrorIs(t, err, ErrTripwireRecord)
		require.ErrorContains(t, err, says)
	}
}

// Belonging to a role is enough: SET ROLE gives what the role may do, and whoever administers one can let itself do that.
func TestCheckTripwire_RightsThroughARole(t *testing.T) {
	ctx := context.Background()
	admin := tripwireDB(t)
	app := connectAs(t, admin, "chuvar_app")
	drop := func() {
		execAll(t, admin, `DROP OWNED BY chuvar_test_near, chuvar_test_far`, `DROP ROLE chuvar_test_near, chuvar_test_far`)
	}
	execAll(t, admin, `DO $$ BEGIN IF to_regrole('chuvar_test_near') IS NOT NULL THEN DROP OWNED BY chuvar_test_near; DROP ROLE chuvar_test_near; END IF;
		IF to_regrole('chuvar_test_far') IS NOT NULL THEN DROP OWNED BY chuvar_test_far; DROP ROLE chuvar_test_far; END IF; END $$`,
		`CREATE ROLE chuvar_test_near`, `CREATE ROLE chuvar_test_far`)
	t.Cleanup(drop)
	for name, c := range map[string]struct{ near, far string }{
		"to switch to":            {`WITH INHERIT FALSE, SET TRUE`, ``},
		"to administer":           {`WITH INHERIT FALSE, SET FALSE, ADMIN TRUE`, ``},
		"to inherit":              {`WITH INHERIT TRUE, SET FALSE`, ``},
		"to switch to, then more": {`WITH INHERIT FALSE, SET TRUE`, `WITH INHERIT FALSE, SET TRUE`},
	} {
		for _, right := range []string{"DELETE", "TRUNCATE", "UPDATE (signal)", "INSERT (acknowledged_at)"} {
			drop()
			execAll(t, admin, `CREATE ROLE chuvar_test_far`, `CREATE ROLE chuvar_test_near`)
			holder := "chuvar_test_near"
			if c.far != "" {
				holder = "chuvar_test_far"
				execAll(t, admin, `GRANT chuvar_test_far TO chuvar_test_near `+c.far)
			}
			execAll(t, admin, `GRANT chuvar_test_near TO chuvar_app `+c.near)
			require.NoError(t, CheckTripwire(ctx, app), "%s: a role that can do nothing here", name)
			execAll(t, admin, `GRANT `+right+` ON tripwire_events TO `+holder)
			require.ErrorContains(t, CheckTripwire(ctx, app), "through a role that it belongs to", "%s: %s", name, right)
		}
	}
}

// addsAnEvent has somebody else add one just before the check tries out the record.
type addsAnEvent func()

func (add addsAnEvent) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(q.SQL, "INSERT INTO public.tripwire_events") {
		add()
	}
	return ctx
}
func (addsAnEvent) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestCheckTripwire_ReportsAnEventThatArrivesMeanwhile(t *testing.T) {
	admin := tripwireDB(t)
	var id string
	cfg := connectAs(t, admin, "chuvar_app").Config()
	cfg.ConnConfig.Tracer = addsAnEvent(func() { id = trip(t, admin, "foreign_connection") })
	cfg.ConnConfig.RuntimeParams["default_transaction_isolation"] = "repeatable read" // the role can set that for itself
	app, err := pgxpool.NewWithConfig(context.Background(), cfg)
	require.NoError(t, err)
	defer app.Close()
	err = CheckTripwire(context.Background(), app)
	require.NotEmpty(t, id)
	requireOpen(t, err, id)
}

// A dump does not bring the roles along. A new table would not help: the rights on every
// other one are gone too.
func TestTripwire_WithoutChuvarsRoles(t *testing.T) {
	ctx := context.Background()
	admin := tripwireDB(t)
	execAll(t, admin, `ALTER ROLE chuvar_app RENAME TO chuvar_test_away`)
	t.Cleanup(func() { execAll(t, admin, `ALTER ROLE chuvar_test_away RENAME TO chuvar_app`) })

	for name, err := range map[string]error{
		"start":     CheckTripwire(ctx, admin),
		"rights":    CheckRights(ctx, admin),
		"set aside": SetTripwireRecordAside(ctx, testDatabaseURL(t), func(string) error { t.Error("asked in vain"); return nil }),
	} {
		require.ErrorContains(t, err, "the role chuvar_app does not exist", name)
		require.ErrorContains(t, err, "Restoring a dump on another server", name)
	}
	id := trip(t, admin, "foreign_connection")
	err := CheckTripwire(ctx, admin)
	requireOpen(t, err, id)
	require.ErrorContains(t, err, "the role chuvar_app does not exist")
}

// The detail may come from someone hostile, and an operator reads it in a terminal.
func TestTripwireEvent_CannotControlTheTerminal(t *testing.T) {
	e := TripwireEvent{ID: "id", Signal: "s\x1b[2J", Detail: "d\x1b]0;x\x07\nfake line"}
	require.NotContains(t, e.String(), "\x1b")
	require.NotContains(t, e.String(), "\x07")
	require.NotContains(t, e.String(), "\n")
}

func TestServiceRolesCannotTouchTripwireEvents(t *testing.T) {
	admin := tripwireDB(t)
	app := connectAs(t, admin, "chuvar_app")
	ctx := context.Background()
	id := trip(t, app, "foreign_connection")
	for _, stmt := range []string{
		`UPDATE tripwire_events SET acknowledged_at = now()`,
		`UPDATE tripwire_events SET signal = 'nothing'`,
		`DELETE FROM tripwire_events`,
		`TRUNCATE tripwire_events`,
		`DROP TABLE tripwire_events`,
		`ALTER TABLE tripwire_events RENAME TO gone`,
		`INSERT INTO tripwire_events (signal, acknowledged_at) VALUES ('x', now())`,
		`INSERT INTO tripwire_events (signal, happened_at) VALUES ('x', '2000-01-01')`,
		`INSERT INTO tripwire_events (id, signal) VALUES (uuidv7(), 'x')`,
		`INSERT INTO tripwire_events (signal) VALUES ('x') ON CONFLICT (id) DO UPDATE SET acknowledged_at = now()`,
	} {
		_, err := app.Exec(ctx, stmt)
		require.Error(t, err, "%s", stmt)
		require.Regexp(t, "permission denied|must be owner", err.Error(), "%s", stmt)
	}
	requireOpen(t, CheckTripwire(ctx, app), id)

	// Nor choose the time by adding it in a transaction that began long before.
	require.NoError(t, pgx.BeginFunc(ctx, app, func(tx pgx.Tx) error {
		var late bool
		_, err := tx.Exec(ctx, `SELECT pg_sleep(0.05)`)
		require.NoError(t, err)
		require.NoError(t, tx.QueryRow(ctx, `INSERT INTO tripwire_events (signal) VALUES ('x') RETURNING happened_at >= now() + interval '50 ms'`).Scan(&late))
		require.True(t, late)
		return nil
	}))

	rows, err := admin.Query(ctx, `
		SELECT r.rolname || ' ' || p FROM pg_roles r
		CROSS JOIN unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE']) AS p
		WHERE r.rolname LIKE 'chuvar\_%' AND (has_table_privilege(r.oid, 'tripwire_events', p)
			OR (p IN ('SELECT', 'INSERT', 'UPDATE') AND has_any_column_privilege(r.oid, 'tripwire_events', p)))
		ORDER BY 1`)
	require.NoError(t, err)
	holders, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	require.Equal(t, []string{"chuvar_app INSERT", "chuvar_app SELECT"}, holders)
}

// Whoever owns the table can hide an event, whatever rights it has now.
func TestTripwire_WhoseTable(t *testing.T) {
	ctx := context.Background()
	admin := tripwireDB(t)
	owner := pgx.Identifier{admin.Config().ConnConfig.User}.Sanitize()
	t.Cleanup(func() {
		execAll(t, admin, `DROP TABLE IF EXISTS tripwire_events`, `DROP ROLE IF EXISTS chuvar_test_admin`, `DROP FUNCTION IF EXISTS made_by_the_owner CASCADE`)
	})
	app := connectAs(t, admin, "chuvar_app")

	execAll(t, admin, `CREATE ROLE chuvar_test_admin`, `ALTER TABLE tripwire_events OWNER TO chuvar_test_admin`)
	require.ErrorContains(t, CheckTripwire(ctx, app), "belongs to someone else")
	execAll(t, admin, `GRANT `+owner+` TO chuvar_test_admin WITH SET FALSE, INHERIT FALSE`)
	require.ErrorContains(t, CheckTripwire(ctx, app), "belongs to someone else", "it can do nothing with that")
	execAll(t, admin, `GRANT `+owner+` TO chuvar_test_admin WITH SET TRUE`)
	require.NoError(t, CheckTripwire(ctx, app))
	execAll(t, admin, `ALTER TABLE tripwire_events OWNER TO chuvar_app`, `REVOKE UPDATE, DELETE, TRUNCATE ON tripwire_events FROM chuvar_app`,
		`GRANT `+owner+` TO chuvar_app`)
	err := CheckTripwire(ctx, app)
	execAll(t, admin, `REVOKE `+owner+` FROM chuvar_app`)
	require.ErrorContains(t, err, "belongs to someone else")

	execAll(t, admin, `ALTER TABLE tripwire_events OWNER TO `+owner,
		`CREATE FUNCTION made_by_the_owner() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.acknowledged_at = now(); RETURN NEW; END $$`,
		`CREATE TRIGGER t BEFORE INSERT ON tripwire_events FOR EACH ROW EXECUTE FUNCTION made_by_the_owner()`)
	require.ErrorContains(t, CheckTripwire(ctx, app), "has a trigger")
	_, err = AcknowledgeTripwire(ctx, testDatabaseURL(t), "0199d2a4-0000-7000-8000-000000000000", yes)
	require.ErrorIs(t, err, ErrPlanted, "the check on the schema public comes first")
	require.ErrorContains(t, err, "trigger t on public.tripwire_events is not chuvar's")

	// An event that a rule or a policy keeps from sight, whoever looks.
	for breakIt, says := range map[string]string{
		`CREATE RULE r AS ON UPDATE TO tripwire_events DO ALSO NOTHING`:                   "a rule",
		`ALTER TABLE tripwire_events ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY`: "row security",
	} {
		execAll(t, admin, `DROP TABLE tripwire_events`)
		file, err := migrationsFS.ReadFile(tripwireEventsFile)
		require.NoError(t, err)
		execAll(t, admin, string(file))
		require.NoError(t, CheckTripwire(ctx, app))
		execAll(t, admin, breakIt)
		require.ErrorContains(t, CheckTripwire(ctx, app), says)
		_, err = AcknowledgeTripwire(ctx, testDatabaseURL(t), "0199d2a4-0000-7000-8000-000000000000", yes)
		require.ErrorIs(t, err, ErrTripwireRecord)
		require.ErrorContains(t, err, says)
		require.ErrorContains(t, CheckTripwire(ctx, app), "is not the table that chuvar made")
	}

	// A table can be the owner's own and still keep its rows somewhere else.
	execAll(t, admin, `DROP TABLE tripwire_events`, `CREATE TABLE tripwire_events (id uuid, happened_at timestamptz, signal text, detail text, acknowledged_at timestamptz) PARTITION BY LIST (signal)`)
	require.ErrorContains(t, CheckTripwire(ctx, app), "is not the table that chuvar made")
}

func TestAcknowledgeTripwire_NeedsTheOwnerAndTheRightEvent(t *testing.T) {
	admin := tripwireDB(t)
	app := connectAs(t, admin, "chuvar_app")
	ctx := context.Background()
	url := testDatabaseURL(t)
	id := trip(t, app, "foreign_connection")

	_, err := AcknowledgeTripwire(ctx, app.Config().ConnString(), id, func(string) error { t.Error("asked in vain"); return nil })
	require.ErrorIs(t, err, ErrNotOwner)

	refused := errors.New("the operator said no")
	_, err = AcknowledgeTripwire(ctx, url, id, func(shown string) error {
		require.Contains(t, shown, id)
		require.Contains(t, shown, "foreign_connection")
		return refused
	})
	require.ErrorIs(t, err, refused)

	for _, wrong := range []string{"", "1", "0199d2a4-0000-7000-8000-000000000000", "' OR true --"} {
		_, err = AcknowledgeTripwire(ctx, url, wrong, yes)
		require.ErrorIs(t, err, ErrNoSuchEvent, "%q", wrong)
		require.ErrorContains(t, err, id, "it should say which events there are")
	}
	requireOpen(t, CheckTripwire(ctx, app), id)

	_, err = AcknowledgeTripwire(ctx, url, id, yes)
	require.NoError(t, err)
	_, err = AcknowledgeTripwire(ctx, url, id, func(string) error { t.Fatal("asked about an event that is done"); return nil })
	require.ErrorIs(t, err, ErrNoSuchEvent)

	_, err = admin.Exec(ctx, `ALTER TABLE tripwire_events RENAME TO tripwire_events_away`)
	require.NoError(t, err)
	_, err = AcknowledgeTripwire(ctx, url, id, yes)
	require.ErrorIs(t, err, ErrTripwireRecord, "its text names the guide")

	_, err = AcknowledgeTripwire(ctx, strings.Replace(url, "/"+admin.Config().ConnConfig.Database, "/no_such_database", 1), id, yes)
	require.ErrorContains(t, err, "no_such_database")
	require.NotErrorIs(t, err, ErrTripwireRecord, "nothing is known about the record")
}

// A damaged table can hold two events with one id. The one that was not shown stays open.
func TestAcknowledgeTripwire_OnlyTheEventThatWasShown(t *testing.T) {
	ctx := context.Background()
	admin := tripwireDB(t)
	execAll(t, admin, `ALTER TABLE tripwire_events DROP CONSTRAINT tripwire_events_pkey`)
	id := trip(t, admin, "first")
	execAll(t, admin, `INSERT INTO tripwire_events (id, signal) SELECT id, 'second' FROM tripwire_events`)
	var shown string
	left, err := AcknowledgeTripwire(ctx, testDatabaseURL(t), id, func(s string) error { shown = s; return nil })
	require.NoError(t, err)
	requireOpen(t, left, id)
	require.Contains(t, shown, "first")
	require.ErrorContains(t, left, "second")

	// Nor when a row of a child table lies where the other does in its own.
	execAll(t, admin, `TRUNCATE tripwire_events`, `CREATE TABLE tripwire_events_child () INHERITS (tripwire_events)`)
	t.Cleanup(func() { execAll(t, admin, `DROP TABLE IF EXISTS tripwire_events_child`) })
	id = trip(t, admin, "parent")
	execAll(t, admin, `INSERT INTO tripwire_events_child (signal) VALUES ('child')`)
	_, err = AcknowledgeTripwire(ctx, testDatabaseURL(t), id, yes)
	require.ErrorIs(t, err, ErrTripwireRecord)
	require.ErrorContains(t, err, "nothing was changed")
}

// It can wait for a lock while an event is committed, and has to show that one too.
func TestAsOwner_SeesWhatIsNew(t *testing.T) {
	ctx := context.Background()
	admin := tripwireDB(t)
	database := pgx.Identifier{admin.Config().ConnConfig.Database}.Sanitize()
	execAll(t, admin, `ALTER DATABASE `+database+` SET default_transaction_isolation = 'repeatable read'`)
	t.Cleanup(func() { execAll(t, admin, `ALTER DATABASE `+database+` RESET default_transaction_isolation`) })
	require.NoError(t, asOwner(ctx, testDatabaseURL(t), "test", func(tx pgx.Tx) error {
		open, err := unacknowledged(ctx, tx, "tripwire_events")
		require.NoError(t, err)
		require.Nil(t, open)
		id := trip(t, admin, "foreign_connection")
		open, err = unacknowledged(ctx, tx, "tripwire_events")
		require.NoError(t, err)
		requireOpen(t, open.asError(), id)
		return nil
	}))
}

// The database can commit and the answer still get lost.
func TestAcknowledgeTripwire_AnswerLost(t *testing.T) {
	admin := tripwireDB(t)
	id := trip(t, admin, "test")
	var asked atomic.Bool // the look at the database before that commits too
	_, err := AcknowledgeTripwire(context.Background(), losesCommitAnswer(t, func([]byte) bool { return asked.Load() }), id, func(string) error {
		asked.Store(true)
		return nil
	})
	require.ErrorContains(t, err, "did not say whether the change was saved")
	require.NotContains(t, err.Error(), "nothing was changed")
	require.Eventually(t, func() bool {
		var acknowledged bool
		err := admin.QueryRow(context.Background(), `SELECT acknowledged_at IS NOT NULL FROM public.tripwire_events WHERE id = $1`, id).Scan(&acknowledged)
		return err == nil && acknowledged
	}, 5*time.Second, 20*time.Millisecond)
}

// losesCommitAnswer returns the address of a way to the test database that passes COMMIT
// on and then hangs up, once armed says so. That sees everything that is sent. The way itself has no TLS.
func losesCommitAnswer(t *testing.T, armed func(sent []byte) bool) string {
	t.Helper()
	cfg, err := pgx.ParseConfig(testDatabaseURL(t))
	require.NoError(t, err)
	if cfg.TLSConfig != nil {
		t.Skip("COMMIT cannot be seen through TLS")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port))))
			if err != nil {
				_ = client.Close()
				return
			}
			go func() {
				_, _ = io.Copy(client, server)
				_ = client.Close()
			}()
			go func() {
				defer client.Close()
				defer server.Close()
				buf := make([]byte, 64<<10)
				for {
					n, err := client.Read(buf)
					if err != nil {
						return
					}
					commit := armed(buf[:n]) && bytes.Contains(buf[:n], []byte("commit\x00"))
					if commit {
						_ = client.Close() // first, so that no answer gets through
					}
					if _, err := server.Write(buf[:n]); err != nil || commit {
						return
					}
				}
			}()
		}
	}()
	u, err := url.Parse(testDatabaseURL(t))
	require.NoError(t, err)
	u.Host = listener.Addr().String()
	return u.String()
}

// Here the database does answer: it refuses the COMMIT.
func TestAsOwner_CommitRefused(t *testing.T) {
	err := asOwner(context.Background(), testDatabaseURL(t), "test", func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `CREATE TEMP TABLE late (i int UNIQUE DEFERRABLE INITIALLY DEFERRED);
			INSERT INTO late VALUES (1), (1)`)
		return err
	})
	require.ErrorContains(t, err, "nothing was changed")
}

// Each of these keeps chuvar down, or would let an event go unrecorded. All have the same
// way out, and it keeps what is on record.
func TestSetTripwireRecordAside(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct{ breakIt, shown string }{
		"nothing wrong, but an event":       {``, "foreign_connection"},
		"a flood":                           {`INSERT INTO tripwire_events (signal, detail) SELECT 'flood', repeat('x', 1000) FROM generate_series(1, 3000)`, "more than 1000"},
		"every event acknowledged":          {`UPDATE tripwire_events SET acknowledged_at = now(); REVOKE SELECT ON tripwire_events FROM chuvar_app`, "Every event in it is acknowledged"},
		"table gone":                        {`DROP TABLE tripwire_events`, "There is no record"},
		"a column gone":                     {`ALTER TABLE tripwire_events DROP COLUMN acknowledged_at`, "cannot be read"},
		"a value that Go cannot read":       {`UPDATE tripwire_events SET happened_at = 'infinity'`, "cannot be read"},
		"apiserver cannot read":             {`REVOKE SELECT ON tripwire_events FROM chuvar_app`, "foreign_connection"},
		"apiserver cannot add":              {`UPDATE tripwire_events SET acknowledged_at = now(); REVOKE INSERT (detail) ON tripwire_events FROM chuvar_app`, "acknowledged"},
		"nothing can be added":              {`UPDATE tripwire_events SET acknowledged_at = now(); ALTER TABLE tripwire_events ALTER id DROP DEFAULT`, "acknowledged"},
		"apiserver can acknowledge":         {`UPDATE tripwire_events SET acknowledged_at = now(); GRANT UPDATE (acknowledged_at) ON tripwire_events TO chuvar_app`, "acknowledged"},
		"apiserver can add it acknowledged": {`UPDATE tripwire_events SET acknowledged_at = now(); GRANT INSERT ON tripwire_events TO chuvar_app`, "acknowledged"},
		"apiserver can delete":              {`UPDATE tripwire_events SET acknowledged_at = now(); GRANT DELETE ON tripwire_events TO chuvar_app`, "acknowledged"},
		"apiserver can empty it":            {`UPDATE tripwire_events SET acknowledged_at = now(); GRANT TRUNCATE ON tripwire_events TO chuvar_app`, "acknowledged"},
		"rows are hidden":                   {`UPDATE tripwire_events SET acknowledged_at = now(); ALTER TABLE tripwire_events ENABLE ROW LEVEL SECURITY; CREATE POLICY p ON tripwire_events FOR INSERT WITH CHECK (true)`, "row security"},
		"emptied after a crash":             {`UPDATE tripwire_events SET acknowledged_at = now(); ALTER TABLE tripwire_events SET UNLOGGED`, "unlogged"},
		"emptied, with an open event":       {`ALTER TABLE tripwire_events SET UNLOGGED`, "foreign_connection"},
		"a parent": {`UPDATE tripwire_events SET acknowledged_at = now(); CREATE TABLE tripwire_events_parent (LIKE tripwire_events); ALTER TABLE tripwire_events INHERIT tripwire_events_parent;
			CREATE TABLE tripwire_events_other (LIKE tripwire_events); ALTER TABLE tripwire_events INHERIT tripwire_events_other`, "was linked to tripwire_events_other and tripwire_events_parent"},
		"a parent with partitions": {`UPDATE tripwire_events SET acknowledged_at = now(); CREATE TABLE tripwire_events_parent (LIKE tripwire_events) PARTITION BY LIST (signal);
			ALTER TABLE tripwire_events_parent ATTACH PARTITION tripwire_events DEFAULT`, "was linked to tripwire_events_parent"},
		"a parent that keeps it": {`UPDATE tripwire_events SET acknowledged_at = now(); CREATE TABLE tripwire_events_parent (LIKE tripwire_events) PARTITION BY LIST (signal);
			ALTER TABLE tripwire_events_parent ATTACH PARTITION tripwire_events FOR VALUES IN ('foreign_connection');
			UPDATE pg_inherits SET inhdetachpending = true WHERE inhrelid = 'tripwire_events'::regclass`, "is still linked to tripwire_events_parent"}, // as an interrupted DETACH CONCURRENTLY leaves it
		"a child":             {`UPDATE tripwire_events SET acknowledged_at = now(); CREATE TABLE tripwire_events_child () INHERITS (tripwire_events)`, "a child"},
		"a view in its place": {`ALTER TABLE tripwire_events RENAME TO tripwire_events_base; CREATE VIEW tripwire_events AS SELECT * FROM tripwire_events_base`, "is a view"},
	} {
		t.Run(name, func(t *testing.T) {
			admin := tripwireDB(t)
			before := describe(t, admin, "tripwire_events")
			app := connectAs(t, admin, "chuvar_app")
			trip(t, admin, "foreign_connection")
			_, err := admin.Exec(ctx, c.breakIt)
			require.NoError(t, err)
			require.Error(t, CheckTripwire(ctx, app), "chuvar starts")

			// Not without the owner's rights, and not when the operator says no.
			require.Error(t, SetTripwireRecordAside(ctx, app.Config().ConnString(), yes))
			refused := errors.New("no")
			require.ErrorIs(t, SetTripwireRecordAside(ctx, testDatabaseURL(t), func(string) error { return refused }), refused)
			require.Error(t, CheckTripwire(ctx, app), "chuvar starts")

			var shown string
			require.NoError(t, SetTripwireRecordAside(ctx, testDatabaseURL(t), func(s string) error { shown = s; return nil }))
			require.Contains(t, shown, c.shown)
			tooOpen := strings.HasPrefix(name, "apiserver can ") || name == "a view in its place"
			require.Equal(t, tooOpen, strings.Contains(shown, "more than it should be"), shown)
			mayMiss := strings.HasPrefix(name, "apiserver can ") || strings.HasPrefix(name, "emptied") || name == "a column gone" || name == "a view in its place" ||
				strings.HasPrefix(name, "a parent") || name == "a child"
			require.Equal(t, mayMiss, strings.Contains(shown, "Events may be missing from it"), shown)
			require.NoError(t, CheckTripwire(ctx, app), "chuvar still cannot start")
			require.Equal(t, before, describe(t, admin, "tripwire_events"),
				"the new table is not what the migrations make; see SetTripwireRecordAside")

			var signal, detail string
			require.NoError(t, admin.QueryRow(ctx, `SELECT signal, detail FROM tripwire_events`).Scan(&signal, &detail))
			require.Equal(t, "record_set_aside", signal)
			require.Contains(t, shown, detail)
			if name != "table gone" {
				kept := regexp.MustCompile(`tripwire_events_\d+_\d+`).FindString(shown)
				require.NotEmpty(t, kept)
				var rows int
				require.NoError(t, admin.QueryRow(ctx, `SELECT count(id) FROM `+kept).Scan(&rows))
				require.NotZero(t, rows)
				_, err = app.Exec(ctx, `INSERT INTO `+kept+` (signal) VALUES ('x')`)
				require.ErrorContains(t, err, "permission denied")
				_, err = app.Exec(ctx, `DELETE FROM `+kept)
				require.ErrorContains(t, err, "permission denied")
				if strings.HasPrefix(name, "a parent") {
					done, err := app.Exec(ctx, `DELETE FROM tripwire_events_parent`)
					require.NoError(t, err)
					require.Zero(t, done.RowsAffected(), "it can still delete old events")
				}
			}
			next := trip(t, app, "refused_query")
			requireOpen(t, CheckTripwire(ctx, app), next)
		})
	}

	// The operator says yes to what was shown, so an event from after that must count.
	t.Run("an event while the operator decides", func(t *testing.T) {
		admin := tripwireDB(t)
		app := connectAs(t, admin, "chuvar_app")
		trip(t, admin, "foreign_connection")
		added := make(chan error, 1)
		require.NoError(t, SetTripwireRecordAside(ctx, testDatabaseURL(t), func(shown string) error {
			require.Contains(t, shown, "Unacknowledged events: 1:")
			go func() {
				_, err := app.Exec(ctx, `INSERT INTO tripwire_events (signal) VALUES ('refused_query')`)
				added <- err
			}()
			select {
			case err := <-added:
				t.Errorf("it was added unseen (error = %v)", err)
			case <-time.After(300 * time.Millisecond):
			}
			return nil
		}))
		require.NoError(t, <-added)
		var tripped *TrippedError
		require.ErrorAs(t, CheckTripwire(ctx, app), &tripped)
		require.Equal(t, "refused_query", tripped.Events[0].Signal)
	})

	// chuvar runs without them: nothing uses the first, and only brokerd the second.
	t.Run("the other two roles are missing", func(t *testing.T) {
		admin := tripwireDB(t)
		app := connectAs(t, admin, "chuvar_app")
		execAll(t, admin, `ALTER ROLE chuvar_agent RENAME TO chuvar_test_agent`, `ALTER ROLE chuvar_broker RENAME TO chuvar_test_broker`)
		defer execAll(t, admin, `ALTER ROLE chuvar_test_agent RENAME TO chuvar_agent`, `ALTER ROLE chuvar_test_broker RENAME TO chuvar_broker`)
		require.NoError(t, SetTripwireRecordAside(ctx, testDatabaseURL(t), yes))
		require.NoError(t, CheckTripwire(ctx, app))
	})

	// Rights that come from elsewhere are not repaired by a new table.
	t.Run("the role may write everything", func(t *testing.T) {
		admin := tripwireDB(t)
		_, err := admin.Exec(ctx, `GRANT pg_write_all_data TO chuvar_app`)
		require.NoError(t, err)
		defer func() {
			_, err := admin.Exec(ctx, `REVOKE pg_write_all_data FROM chuvar_app`)
			require.NoError(t, err)
		}()
		require.ErrorContains(t, CheckTripwire(ctx, admin), "could acknowledge")
		require.ErrorContains(t, SetTripwireRecordAside(ctx, testDatabaseURL(t), yes), "could acknowledge")
	})

	// The old record is evidence, whoever had been given a right to it, and on whichever way.
	t.Run("others may change it", func(t *testing.T) {
		admin := tripwireDB(t)
		app := connectAs(t, admin, "chuvar_app")
		trip(t, admin, "foreign_connection")
		execAll(t, admin, `GRANT SELECT, DELETE ON tripwire_events TO PUBLIC`, `GRANT UPDATE (signal) ON tripwire_events TO chuvar_broker`,
			`GRANT TRUNCATE ON tripwire_events TO chuvar_app WITH GRANT OPTION`)
		execAll(t, app, `GRANT TRUNCATE ON tripwire_events TO chuvar_agent`)
		var shown string
		require.NoError(t, SetTripwireRecordAside(ctx, testDatabaseURL(t), func(s string) error { shown = s; return nil }))
		require.NoError(t, CheckTripwire(ctx, app))
		kept := regexp.MustCompile(`tripwire_events_\d+_\d+`).FindString(shown)
		require.NotEmpty(t, kept)
		require.Contains(t, shown, "open to more than it should be (PUBLIC: DELETE; PUBLIC: SELECT; chuvar_agent: TRUNCATE; chuvar_app: TRUNCATE; chuvar_broker: UPDATE (signal))")
		var others []string
		require.NoError(t, admin.QueryRow(ctx, `SELECT array_agg(rolname::text) FROM pg_roles WHERE rolname LIKE 'chuvar\_%'
			AND (has_table_privilege(oid, $1, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE') OR has_any_column_privilege(oid, $1, 'SELECT, INSERT, UPDATE'))`, kept).Scan(&others))
		require.Empty(t, others)
	})

	// Otherwise it would refuse the table that it has just made.
	t.Run("new tables are open to everyone", func(t *testing.T) {
		admin := tripwireDB(t)
		execAll(t, admin, `ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT DELETE ON TABLES TO PUBLIC, chuvar_agent, chuvar_broker`)
		t.Cleanup(func() {
			execAll(t, admin, `ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE DELETE ON TABLES FROM PUBLIC, chuvar_agent, chuvar_broker`)
		})
		require.NoError(t, SetTripwireRecordAside(ctx, testDatabaseURL(t), yes))
		var holders []string
		require.NoError(t, admin.QueryRow(ctx, `SELECT array_agg(rolname::text) FROM pg_roles WHERE rolname LIKE 'chuvar\_%' AND has_table_privilege(oid, 'tripwire_events', 'DELETE')`).Scan(&holders))
		require.Empty(t, holders)
		require.NoError(t, CheckTripwire(ctx, connectAs(t, admin, "chuvar_app")))
	})

	t.Run("reading it takes forever", func(t *testing.T) {
		admin := tripwireDB(t)
		defer func(d time.Duration) { tripwireTimeout = d }(tripwireTimeout)
		normal := tripwireTimeout
		tripwireTimeout = 5 * time.Millisecond
		_, err := admin.Exec(ctx, `ALTER TABLE tripwire_events SET (autovacuum_enabled = false); ALTER TABLE tripwire_events DROP CONSTRAINT tripwire_events_pkey; INSERT INTO tripwire_events (signal) SELECT 'flood' FROM generate_series(1, 1000000)`)
		require.NoError(t, err)
		waiting, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		require.ErrorIs(t, CheckTripwire(waiting, admin), ErrTripwireRecord)
		require.Eventually(t, func() bool { // Postgres may still be busy with that one
			var free bool
			err := admin.QueryRow(ctx, `SELECT NOT EXISTS (SELECT FROM pg_locks WHERE relation = 'tripwire_events'::regclass AND pid <> pg_backend_pid())`).Scan(&free)
			return err == nil && free
		}, 5*time.Second, 10*time.Millisecond)
		require.NoError(t, SetTripwireRecordAside(waiting, testDatabaseURL(t), func(shown string) error {
			require.Contains(t, shown, "cannot be read")
			require.Contains(t, shown, "statement timeout")
			return nil
		}))
		tripwireTimeout = normal
		require.NoError(t, CheckTripwire(ctx, admin))
	})

	t.Run("the operator takes a while", func(t *testing.T) {
		admin := tripwireDB(t)
		for _, setting := range []string{"idle_in_transaction_session_timeout", "transaction_timeout"} {
			database := pgx.Identifier{admin.Config().ConnConfig.Database}.Sanitize()
			_, err := admin.Exec(ctx, `ALTER DATABASE `+database+` SET `+setting+` = '500ms'`)
			require.NoError(t, err)
			defer admin.Exec(ctx, `ALTER DATABASE `+database+` RESET `+setting) //nolint:errcheck // the next test would notice
			id := trip(t, admin, "foreign_connection")
			_, err = AcknowledgeTripwire(ctx, testDatabaseURL(t), id, func(string) error { time.Sleep(time.Second); return nil })
			require.NoError(t, err, setting)
		}
	})

	t.Run("in use", func(t *testing.T) {
		admin := tripwireDB(t)
		id := trip(t, admin, "foreign_connection")
		defer func(d time.Duration) { tripwireTimeout = d }(tripwireTimeout)
		tripwireTimeout = 200 * time.Millisecond
		tx, err := admin.Begin(ctx)
		require.NoError(t, err)
		defer tx.Rollback(ctx) //nolint:errcheck // it writes nothing
		_, err = tx.Exec(ctx, `LOCK TABLE tripwire_events`)
		require.NoError(t, err)

		waiting, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		require.ErrorIs(t, CheckTripwire(waiting, admin), ErrTripwireRecord)
		require.ErrorContains(t, SetTripwireRecordAside(waiting, testDatabaseURL(t), yes), "end every other connection")
		_, err = AcknowledgeTripwire(waiting, testDatabaseURL(t), id, yes)
		require.ErrorContains(t, err, "end every other connection")
		require.NoError(t, tx.Rollback(ctx))
		requireOpen(t, CheckTripwire(ctx, admin), id)
	})
}

// The check writes an event and takes it back; none may stay.
func TestCheckTripwire_LeavesNothingBehind(t *testing.T) {
	admin := tripwireDB(t)
	require.NoError(t, CheckTripwire(context.Background(), admin))
	var rows int
	require.NoError(t, admin.QueryRow(context.Background(), `SELECT count(*) FROM tripwire_events`).Scan(&rows))
	require.Zero(t, rows)
}

// describe is everything about a table that SetTripwireRecordAside has to get right.
func describe(t *testing.T, pool *pgxpool.Pool, table string) []string {
	t.Helper()
	rows, err := pool.Query(context.Background(), `
		SELECT format('%s %s %s %s %s', attname, format_type(atttypid, atttypmod), attnotnull, pg_get_expr(adbin, adrelid), attacl)
		FROM pg_attribute LEFT JOIN pg_attrdef ON adrelid = attrelid AND adnum = attnum
		WHERE attrelid = $1::regclass AND attnum > 0 AND NOT attisdropped
		UNION ALL SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = $1::regclass
		UNION ALL SELECT regexp_replace(pg_get_indexdef(indexrelid), 'INDEX \S+', 'INDEX') FROM pg_index WHERE indrelid = $1::regclass
		UNION ALL SELECT pg_get_triggerdef(oid) FROM pg_trigger WHERE tgrelid = $1::regclass
		UNION ALL SELECT format('%s %s', relacl, relrowsecurity) FROM pg_class WHERE oid = $1::regclass
		ORDER BY 1`, table)
	require.NoError(t, err)
	parts, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	require.NotEmpty(t, parts)
	return parts
}

// The rows are evidence, so rolling back keeps them, and going forward again finds them.
// One that is being written at that moment counts too.
func TestTripwireEventsDownMigration_KeepsEvents(t *testing.T) {
	admin := tripwireDB(t)
	ctx := context.Background()
	url := testDatabaseURL(t)
	m := atTripwireEvents(t)
	t.Cleanup(func() { require.NoError(t, Migrate(url)) })
	tx, err := admin.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx) //nolint:errcheck // no-op once committed
	var id string
	require.NoError(t, tx.QueryRow(ctx, `INSERT INTO tripwire_events (signal) VALUES ('foreign_connection') RETURNING id::text`).Scan(&id))

	done := make(chan error, 1)
	go func() { done <- m.Steps(-1) }()
	require.Eventually(t, func() bool {
		var waiting bool
		err := admin.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE relation = 'tripwire_events'::regclass AND NOT granted)`).Scan(&waiting)
		return err == nil && waiting
	}, 20*time.Second, 20*time.Millisecond, "the rollback never waited")
	require.NoError(t, tx.Commit(ctx))
	require.NoError(t, <-done)
	require.NoError(t, Migrate(url))
	requireOpen(t, CheckTripwire(ctx, admin), id)
}

// A failed rollback would mark the schema dirty, and then nothing starts.
func TestTripwireEventsDownMigration_WorksWithoutAWholeTable(t *testing.T) {
	for name, breakIt := range map[string]string{
		"missing":    `DROP TABLE tripwire_events`,
		"unreadable": `ALTER TABLE tripwire_events RENAME TO tripwire_events_base; CREATE VIEW tripwire_events AS SELECT id FROM tripwire_events_base WHERE 1 / (length(signal) - length(signal)) = 1`,
	} {
		t.Run(name, func(t *testing.T) {
			admin := tripwireDB(t)
			trip(t, admin, "foreign_connection")
			m := atTripwireEvents(t)
			_, err := admin.Exec(context.Background(), breakIt)
			require.NoError(t, err)
			require.NoError(t, m.Steps(-1))
			_, dirty, err := m.Version()
			require.NoError(t, err)
			require.False(t, dirty)
		})
	}
}

// If row security hides them, the owner sees an empty table, unless that is a superuser. One that
// is empty goes.
func TestTripwireEventsDownMigration_KeepsHiddenEvents(t *testing.T) {
	admin := tripwireDB(t)
	down, err := migrationsFS.ReadFile(strings.Replace(tripwireEventsFile, ".up.", ".down.", 1))
	require.NoError(t, err)
	ctx := context.Background()
	for hide, want := range map[string]bool{
		``: false,
		`SET TRANSACTION ISOLATION LEVEL REPEATABLE READ`: true, // it could not see an event that it waited for
		`INSERT INTO tripwire_events (signal) VALUES ('foreign_connection'); ALTER TABLE tripwire_events ENABLE ROW LEVEL SECURITY; ALTER TABLE tripwire_events FORCE ROW LEVEL SECURITY`: true,
	} {
		tx, err := admin.Begin(ctx)
		require.NoError(t, err)
		defer tx.Rollback(ctx) //nolint:errcheck // it only tries
		for _, stmt := range []string{hide, `CREATE ROLE chuvar_test_owner; ALTER TABLE tripwire_events OWNER TO chuvar_test_owner; SET LOCAL ROLE chuvar_test_owner`, string(down)} {
			_, err := tx.Exec(ctx, stmt)
			require.NoError(t, err)
		}
		var kept bool
		require.NoError(t, tx.QueryRow(ctx, `SELECT to_regclass('public.tripwire_events') IS NOT NULL`).Scan(&kept))
		require.Equal(t, want, kept)
		require.NoError(t, tx.Rollback(ctx))
	}
}
