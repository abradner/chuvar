// Package storetest makes Stores for the tests of other packages.
package storetest

import (
	"testing"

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
	return store.NewSealed(pool, keys)
}

func newKey(t *testing.T) *custody.Key {
	t.Helper()
	raw, err := custody.GenerateKey()
	require.NoError(t, err)
	key, err := custody.NewKey(raw)
	require.NoError(t, err)
	return key
}
