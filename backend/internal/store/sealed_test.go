package store

import (
	"bytes"
	"context"
	"encoding/hex"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/abradner/chuvar/backend/internal/custody"
)

func storedBytes(t *testing.T, pool *pgxpool.Pool, c sealedColumn, id string) []byte {
	t.Helper()
	var b []byte
	require.NoError(t, pool.QueryRow(context.Background(), `SELECT `+c.column+` FROM `+c.table+` WHERE id = $1`, id).Scan(&b))
	return b
}

// requireSealed checks everything a sealed column promises: it opens to want, for
// its own row and column only, and shows neither the text nor its exact length.
func requireSealed(t *testing.T, s *Store, pool *pgxpool.Pool, c sealedColumn, id string, want []byte) {
	t.Helper()
	stored := storedBytes(t, pool, c, id)
	got, err := s.open(c, id, stored)
	require.NoError(t, err)
	require.Equal(t, want, got)
	if len(want) > 0 {
		require.NotContains(t, string(stored), string(want))
	}
	require.Zero(t, (len(stored)-28)%padStep, "the stored length is not padded") // 28: nonce and tag

	otherID, err := newRowID()
	require.NoError(t, err)
	_, err = s.open(c, otherID, stored)
	require.Error(t, err, "%s.%s opened for another row", c.table, c.column)
	for _, other := range []sealedColumn{sealedFactContent, sealedFactSummary, sealedFactEmbedding, sealedDiffContent, sealedJustification} {
		if other != c {
			_, err = s.open(other, id, stored)
			require.Error(t, err, "a value sealed for %s.%s opened as %s.%s", c.table, c.column, other.table, other.column)
		}
	}
}

func TestWritesAreSealedBesideTheReadableColumns(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	scopes := []string{"home.network"}
	const content, summary = "the router sits in the hall cupboard", "where the router is"

	diff, _, err := s.ProposeDiff(ctx, "agent", content, scopes, unitVector(1), nil, fullDepth(scopes))
	require.NoError(t, err)
	requireSealed(t, s, pool, sealedDiffContent, diff.ID, []byte(content))

	fact, err := s.CommitDiff(ctx, diff.ID, "reviewer", unitVector(1), summary)
	require.NoError(t, err)
	requireSealed(t, s, pool, sealedFactContent, fact.ID, []byte(content))
	requireSealed(t, s, pool, sealedFactSummary, fact.ID, []byte(summary))
	requireSealed(t, s, pool, sealedFactEmbedding, fact.ID, encodeEmbedding(unitVector(1)))
	vec, err := decodeEmbedding(encodeEmbedding(unitVector(1)))
	require.NoError(t, err)
	require.Equal(t, unitVector(1), vec)

	req, err := s.RequestGrant(ctx, "agent", scopes, "", "facts", nil, "to answer a question about wifi")
	require.NoError(t, err)
	requireSealed(t, s, pool, sealedJustification, req.ID, []byte("to answer a question about wifi"))
}

// What a row does not have stays NULL, except a justification, which every
// request has even when it is empty: there NULL only means "not sealed yet".
func TestSealedColumns_AbsentValues(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	scopes := []string{"home.network"}
	diff, _, err := s.ProposeDiff(ctx, "agent", "a fact with nothing else", scopes, nil, nil, nil)
	require.NoError(t, err)
	fact, err := s.CommitDiff(ctx, diff.ID, "reviewer", nil, "")
	require.NoError(t, err)
	require.Nil(t, storedBytes(t, pool, sealedFactSummary, fact.ID))
	require.Nil(t, storedBytes(t, pool, sealedFactEmbedding, fact.ID))

	req, err := s.RequestGrant(ctx, "agent", scopes, "", "facts", nil, "")
	require.NoError(t, err)
	requireSealed(t, s, pool, sealedJustification, req.ID, []byte{})
}

// A Store without the vault key must not write a readable row and leave its
// sealed copy out.
func TestWithoutTheVaultKeyNothingIsWritten(t *testing.T) {
	sealed, pool := testStore(t)
	ctx := context.Background()
	scopes := []string{"home.network"}
	pending, _, err := sealed.ProposeDiff(ctx, "agent", "already proposed", scopes, nil, nil, nil)
	require.NoError(t, err)

	s := NewSealed(pool, Keys{Secrets: testDataKey(t)})
	_, _, err = s.ProposeDiff(ctx, "agent", "x", scopes, nil, nil, nil)
	require.ErrorContains(t, err, `without the "vault" data key`)
	_, err = s.CommitDiff(ctx, pending.ID, "reviewer", nil, "")
	require.ErrorContains(t, err, `without the "vault" data key`)
	_, err = s.RequestGrant(ctx, "agent", scopes, "", "facts", nil, "x")
	require.ErrorContains(t, err, `without the "vault" data key`)

	var diffs, facts, requests int
	require.NoError(t, pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM staged_diffs), (SELECT count(*) FROM facts), (SELECT count(*) FROM grant_requests)`).Scan(&diffs, &facts, &requests))
	require.Equal(t, []int{1, 0, 0}, []int{diffs, facts, requests})
}

func TestPad(t *testing.T) {
	for _, tc := range []struct{ plain, padded int }{{0, 64}, {1, 64}, {60, 64}, {61, 128}, {124, 128}, {125, 192}} {
		plain := bytes.Repeat([]byte{0xff}, tc.plain)
		padded := pad(plain)
		require.Len(t, padded, tc.padded, "%d bytes", tc.plain)
		got, err := unpad(padded)
		require.NoError(t, err)
		require.Equal(t, plain, got)
	}
	for _, bad := range [][]byte{nil, {0, 0, 0}, {0, 0, 0, 1}, {0xff, 0xff, 0xff, 0xff, 0}} {
		_, err := unpad(bad)
		require.Error(t, err, "%x", bad)
	}
}

// Everything already stored has to stay readable, so the format may not drift.
// These values were sealed by the first version that had these columns: never
// regenerate them to make a change pass.
func TestSealedFormatIsStable(t *testing.T) {
	key, err := custody.NewKey(bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	defer key.Destroy()
	s := NewSealed(nil, Keys{Vault: DataKey{Key: key}})
	for column, stored := range map[sealedColumn]string{
		sealedFactContent:   "12cd886a081a74895ae17536aacce376911a79dbe1956b8790c97047f19e4b8e4ad245dc8a006dff46e1e667aa209885a24fe448bda0318b9fd22b8e94f233d777af09e7ef2ab72ee6c96e045b3699507a4bf652c34f2ce966354fba",
		sealedFactSummary:   "a53e3dd40751d3231b0468f533109c543787f08a493aef4ddff486eb1ba7c5b6b439ed3289f8ff9622c981d1409ee499c224685d41180d203e74b0b6ace508a73cd6b810c795077a92384d261c3ba32f04681243a2dd0f7319a03335",
		sealedFactEmbedding: "47d7c0ce0b50e38a93ff9e34b4750e902e5943c2ababdd35445be136d8d285c2ca3837b46da96134b5e5f6a4f703ef780a4c4066200bdd54f03788e347728c429552da5e05db12ab4ff11d8e8556b6836498720a2b71e5b53032474b",
		sealedDiffContent:   "f672381873ef18760618576a9933e9485fb6257ab22bbf1b015e74bcae9c69176405cc69f1b27a30728850f2b981b803944790e857378900ea24a905ce26f423bc91edf6711ea0b92043fe839b922bd2b76e72d362bbce03342ebca0",
		sealedJustification: "a332ba3520ac826c2cf0e2e72a7ab2fe230d8644fef72c32ed9f6a5b347364b196eaa2c6d8be6039d1d57c200b83bd6a4a3ea7df1cc804213172557e0ac2cd6da0a4c372e352dfe5d5cef271c91af0c5050d6d6012d06ef3acf663ad",
	} {
		raw, err := hex.DecodeString(stored)
		require.NoError(t, err)
		got, err := s.open(column, goldenRowID, raw)
		require.NoError(t, err, "%s.%s", column.table, column.column)
		if column == sealedFactEmbedding {
			vec, err := decodeEmbedding(got)
			require.NoError(t, err)
			require.Equal(t, goldenVector, vec)
			continue
		}
		require.Equal(t, goldenText, string(got))
	}
}

const (
	goldenRowID = "01900000-0000-7000-8000-000000000001"
	goldenText  = "the cat's name is Miso"
)

var goldenVector = []float32{1, -0.5, 0.1, 3e-9}

// A vault that an older version initialised lacks the newer data keys.
func TestAddMissingDataKeys(t *testing.T) {
	s, pool := emptyVault(t)
	ctx := context.Background()
	custodyKey := testSecretKey(t)
	initVault(t, s, custodyKey, nil)
	sealedBefore := sealWith(t, s, custodyKey)

	added, err := s.AddMissingDataKeys(ctx, custodyKey)
	require.NoError(t, err)
	require.Empty(t, added)

	dropVaultKey := func() {
		_, err := pool.Exec(ctx, `DELETE FROM data_keys WHERE purpose = $1`, DataKeyPurposeVault)
		require.NoError(t, err)
	}
	dropVaultKey()
	_, err = s.Unlock(ctx, custodyKey)
	require.ErrorIs(t, err, ErrDataKeyMissing)
	_, err = s.AddMissingDataKeys(ctx, testSecretKey(t))
	require.ErrorIs(t, err, ErrFactorNotEnrolled)

	added, err = s.AddMissingDataKeys(ctx, custodyKey)
	require.NoError(t, err)
	require.Equal(t, []string{DataKeyPurposeVault}, added)
	requireOpens(t, s, custodyKey, sealedBefore)
	var logged int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE event_type = 'vault_data_key_added' AND detail->>'purpose' = 'vault'`).Scan(&logged))
	require.Equal(t, 1, logged)

	// Once something is sealed, a missing key is a lost key.
	for _, write := range []func(*Store) error{
		func(s *Store) error {
			_, _, err := s.ProposeDiff(ctx, "agent", "x", []string{"home"}, nil, nil, nil)
			return err
		},
		func(s *Store) error {
			_, err := s.RequestGrant(ctx, "agent", []string{"home"}, "", "facts", nil, "x")
			return err
		},
		// A fact approved from a proposal that is older than the sealed columns.
		func(s *Store) error {
			diff, _, err := s.ProposeDiff(ctx, "agent", "x", []string{"home"}, nil, nil, nil)
			if err != nil {
				return err
			}
			if _, err := pool.Exec(ctx, `UPDATE staged_diffs SET content_enc = NULL`); err != nil {
				return err
			}
			_, err = s.CommitDiff(ctx, diff.ID, "reviewer", nil, "")
			return err
		},
	} {
		_, err = pool.Exec(ctx, `TRUNCATE staged_diffs, grant_requests, facts, audit_log CASCADE`)
		require.NoError(t, err)
		require.NoError(t, write(unlocked(t, pool, custodyKey)))
		dropVaultKey()
		_, err = s.AddMissingDataKeys(ctx, custodyKey)
		require.ErrorIs(t, err, ErrDataKeyMissing)
		_, err = pool.Exec(ctx, `TRUNCATE staged_diffs, grant_requests, facts CASCADE`)
		require.NoError(t, err)
		_, err = s.AddMissingDataKeys(ctx, custodyKey)
		require.NoError(t, err)
	}
}
