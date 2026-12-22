package main

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/abradner/chuvar/backend/internal/db"
)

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

	exec(`ALTER ROLE chuvar_app NOCREATEDB`)
	out.Reset()
	require.NoError(t, resetApiserverRights(&out))
	require.Contains(t, out.String(), "Done. 0 rights taken away.")
	require.NoError(t, db.CheckRights(ctx, pool))
}
