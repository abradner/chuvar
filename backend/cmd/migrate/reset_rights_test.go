package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	osexec "os/exec"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/abradner/chuvar/backend/internal/db"
)

var errFull = errors.New("no space left on device")

type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, errFull }

// TestMainResetRights is the program itself, for the test below.
func TestMainResetRights(t *testing.T) {
	if os.Getenv("CHUVAR_TEST_MAIN") == "" {
		t.Skip("only as a program of its own")
	}
	os.Args = []string{"migrate", "-reset-rights"}
	main()
}

func TestResetApiserverRights(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set; skipping migrate integration tests")
	}
	ctx := context.Background()
	require.NoError(t, db.Migrate(url))
	pool, err := db.Open(ctx, url)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	exec := func(sql string) {
		_, err := pool.Exec(ctx, sql)
		require.NoError(t, err)
	}
	t.Cleanup(func() { exec(`REVOKE DELETE ON audit_log FROM chuvar_app; ALTER ROLE chuvar_app NOCREATEDB`) })

	var out bytes.Buffer
	exec(`GRANT DELETE ON audit_log TO chuvar_app; ALTER ROLE chuvar_app CREATEDB`)
	err = resetApiserverRights(&out)
	require.ErrorContains(t, err, "chuvar_app: CREATEDB")
	require.Contains(t, out.String(), "Taken away from chuvar_app: DELETE on table public.audit_log\n")
	require.Contains(t, out.String(), "\nchuvar_app: CREATEDB\n")
	require.NotContains(t, out.String(), "Done")

	// The rights are gone by the time it prints them, and a second run cannot name them.
	exec(`GRANT DELETE ON audit_log TO chuvar_app`)
	err = resetApiserverRights(fullDisk{})
	require.ErrorIs(t, err, errFull)
	require.ErrorIs(t, err, db.ErrTooManyRights)
	require.ErrorContains(t, err, "Taken away from chuvar_app: DELETE on table public.audit_log")

	// Nothing was done, so there is nothing to report.
	t.Setenv("DATABASE_URL", "postgres://nobody:x@127.0.0.1:1/none")
	err = resetApiserverRights(fullDisk{})
	require.Error(t, err)
	require.NotErrorIs(t, err, errFull)
	t.Setenv("DATABASE_URL", url)

	// The same for a pipe whose reader has ended. Only a real program shows this.
	exec(`GRANT DELETE ON audit_log TO chuvar_app`)
	reads, writes, err := os.Pipe()
	require.NoError(t, err)
	require.NoError(t, reads.Close())
	defer writes.Close()
	var stderr bytes.Buffer
	child := osexec.Command(os.Args[0], "-test.run=^TestMainResetRights$")
	child.Env, child.Stdout, child.Stderr = append(os.Environ(), "CHUVAR_TEST_MAIN=1"), writes, &stderr
	require.ErrorContains(t, child.Run(), "exit status 1")
	require.Contains(t, stderr.String(), "Taken away from chuvar_app: DELETE on table public.audit_log")

	exec(`ALTER ROLE chuvar_app NOCREATEDB`)
	require.ErrorIs(t, resetApiserverRights(fullDisk{}), errFull)
	out.Reset()
	require.NoError(t, resetApiserverRights(&out))
	require.Contains(t, out.String(), "Done. 0 rights taken away.")
	require.NoError(t, db.CheckRights(ctx, pool))
}
