// Package storetest makes Stores for the tests of other packages.
package storetest

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/abradner/chuvar/backend/internal/custody"
	"github.com/abradner/chuvar/backend/internal/store"
)

// Sealed returns a Store whose data keys live only for this test. Without keys a
// Store refuses to write a secret, a fact, a proposal or a justification.
func Sealed(t *testing.T, pool *pgxpool.Pool) *store.Store {
	t.Helper()
	keys := store.Keys{Secrets: newKey(t), Vault: newKey(t)}
	t.Cleanup(keys.Destroy)
	Register(t, pool, store.DataKeyPurposeSecrets, keys.Secrets.ID)
	Register(t, pool, store.DataKeyPurposeVault, keys.Vault.ID)
	return store.NewSealed(pool, keys)
}

// Register makes the database name id as its current data key for purpose, without
// which a Store will not seal anything. The row does not hold the key itself.
func Register(t *testing.T, pool *pgxpool.Pool, purpose, id string) {
	t.Helper()
	_, err := pool.Exec(context.Background(), `INSERT INTO data_keys (purpose, id, wrapped_key) VALUES ($1, $2, '\x00')
		ON CONFLICT (purpose) DO UPDATE SET id = excluded.id, wrapped_key = excluded.wrapped_key`, purpose, id)
	require.NoError(t, err)
}

func newKey(t *testing.T) store.DataKey {
	t.Helper()
	raw, err := custody.GenerateKey()
	require.NoError(t, err)
	key, err := custody.NewKey(raw)
	require.NoError(t, err)
	return store.DataKey{ID: uuid.NewString(), Key: key}
}
