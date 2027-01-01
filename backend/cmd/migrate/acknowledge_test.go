package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/abradner/chuvar/backend/internal/db"
)

func TestAcknowledgeTripwire(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set; skipping migrate integration tests")
	}
	ctx := context.Background()
	require.NoError(t, db.Migrate(url))
	pool, err := db.Open(ctx, url)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	clear := func() {
		_, err := pool.Exec(ctx, `DELETE FROM tripwire_events`)
		require.NoError(t, err)
	}
	clear()
	t.Cleanup(clear)
	add := func() (id string) {
		require.NoError(t, pool.QueryRow(ctx, `INSERT INTO tripwire_events (signal, detail) VALUES ('foreign_connection', 'by a test') RETURNING id::text`).Scan(&id))
		return id
	}
	first, second := add(), add()
	var out bytes.Buffer
	answer := func(text string) func(string) (string, error) {
		return func(string) (string, error) { return text, nil }
	}

	for _, no := range []string{"", "no", "y", "YES?"} {
		require.ErrorIs(t, acknowledgeTripwire(first, &out, answer(no)), errNotAcknowledged)
	}
	// This test has no terminal, as an agent or a script has none.
	require.ErrorContains(t, acknowledgeTripwire(first, &out, askAtTerminal), "at a terminal")
	var tripped *db.TrippedError
	require.ErrorAs(t, db.CheckTripwire(ctx, pool), &tripped)
	require.Equal(t, 2, tripped.Total)

	out.Reset()
	require.NoError(t, acknowledgeTripwire(first, &out, answer("yes")))
	require.Contains(t, out.String(), "still does not start")
	require.Contains(t, out.String(), second)
	out.Reset()
	require.NoError(t, acknowledgeTripwire(second, &out, answer("yes")))
	require.NotContains(t, out.String(), "still does not start")
	require.NoError(t, db.CheckTripwire(ctx, pool))

	third := add()
	require.ErrorIs(t, acknowledgeTripwire("all", &out, answer("no")), errNotAcknowledged)
	require.Error(t, db.CheckTripwire(ctx, pool))
	out.Reset()
	require.NoError(t, acknowledgeTripwire("all", &out, answer("yes")))
	require.Contains(t, out.String(), third)
	require.NoError(t, db.CheckTripwire(ctx, pool))
	_, err = pool.Exec(ctx, `DROP TABLE `+regexp.MustCompile(`tripwire_events_\d+_\d+`).FindString(out.String()))
	require.NoError(t, err)
}

// breaksAfter is an output that takes so many writes and then no more.
type breaksAfter int

func (n *breaksAfter) Write(p []byte) (int, error) {
	if *n--; *n < 0 {
		return 0, errors.New("the output is closed")
	}
	return len(p), nil
}

func TestAcknowledgeTripwire_OutputBroken(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set; skipping migrate integration tests")
	}
	ctx := context.Background()
	require.NoError(t, db.Migrate(url))
	pool, err := db.Open(ctx, url)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	t.Cleanup(func() {
		_, err := pool.Exec(ctx, `DELETE FROM tripwire_events`)
		require.NoError(t, err)
	})
	var id string
	require.NoError(t, pool.QueryRow(ctx, `INSERT INTO tripwire_events (signal) VALUES ('foreign_connection') RETURNING id::text`).Scan(&id))

	for _, event := range []string{id, "all"} {
		out := breaksAfter(0)
		err := acknowledgeTripwire(event, &out, func(string) (string, error) { t.Error("asked about something that was not shown"); return "yes", nil })
		require.ErrorContains(t, err, "the output is closed")
		require.Error(t, db.CheckTripwire(ctx, pool))
	}
	out := breaksAfter(1)
	err = acknowledgeTripwire(id, &out, func(string) (string, error) { return "yes", nil })
	require.ErrorContains(t, err, "was saved")
	require.NoError(t, db.CheckTripwire(ctx, pool))
}

// None of these may go on to migrate, or to acknowledge or reset anything.
func TestMain_RefusesUnclearAcknowledgements(t *testing.T) {
	const childEnv = "CHUVAR_MIGRATE_TEST_ARGS"
	if args, isChild := os.LookupEnv(childEnv); isChild {
		os.Args = append([]string{"migrate"}, strings.Split(args, "|")...)
		main()
		return
	}
	for name, c := range map[string]struct{ args, says string }{
		"no id":               {"-acknowledge|", "no unacknowledged event has that id"},
		"with rewrite":        {"-acknowledge|x|-rewrite-sealed", "one flag at a time"},
		"with reset":          {"-acknowledge|x|-reset-rights", "one flag at a time"},
		"rewrite and reset":   {"-rewrite-sealed|-reset-rights", "one flag at a time"},
		"id without the flag": {"0199d2a4-0000-7000-8000-000000000000", "unexpected argument"},
		"two ids":             {"-acknowledge|x|y", "unexpected argument"},
	} {
		t.Run(name, func(t *testing.T) {
			if os.Getenv("DATABASE_URL") == "" {
				t.Skip("DATABASE_URL not set; skipping migrate integration tests")
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestMain_RefusesUnclearAcknowledgements$")
			cmd.Env = append(os.Environ(), childEnv+"="+c.args)
			out, err := cmd.CombinedOutput()
			require.Error(t, err, "%s", out)
			require.Contains(t, string(out), c.says)
			require.NotContains(t, string(out), "schema is current")
		})
	}
}
