package store

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"

	"github.com/abradner/chuvar/backend/internal/custody"
)

const testLabel = "test key"

// initVault enrols custodyKey (and recovery, if given) in an empty vault.
func initVault(t *testing.T, s *Store, custodyKey, recovery *custody.Key) {
	t.Helper()
	require.NoError(t, s.InitVault(context.Background(), custodyKey, testLabel, recovery))
}

// sealWith proves what a factor can reach by going all the way: open the vault,
// open the data key, seal a value.
func sealWith(t *testing.T, s *Store, factor *custody.Key) []byte {
	t.Helper()
	dek, err := s.UnlockDataKey(context.Background(), factor, DataKeyPurposeSecrets)
	require.NoError(t, err)
	defer dek.Destroy()
	sealed, err := dek.Seal([]byte("payload"))
	require.NoError(t, err)
	return sealed
}

func requireOpens(t *testing.T, s *Store, factor *custody.Key, sealed []byte) {
	t.Helper()
	dek, err := s.UnlockDataKey(context.Background(), factor, DataKeyPurposeSecrets)
	require.NoError(t, err)
	defer dek.Destroy()
	got, err := dek.Open(sealed)
	require.NoError(t, err, "this factor reached a different data key")
	require.Equal(t, []byte("payload"), got)
}

func requireLockedOut(t *testing.T, s *Store, factor *custody.Key) {
	t.Helper()
	_, err := s.UnlockDataKey(context.Background(), factor, DataKeyPurposeSecrets)
	require.ErrorIs(t, err, ErrFactorNotEnrolled)
}

func activeWrappings(t *testing.T, s *Store) []KeyWrapping {
	t.Helper()
	all, err := s.ListKeyWrappings(context.Background())
	require.NoError(t, err)
	var active []KeyWrapping
	for _, w := range all {
		if w.RetiredAt == nil {
			active = append(active, w)
		}
	}
	return active
}

func TestVault_AnyEnrolledFactorReachesTheSameDataKey(t *testing.T) {
	s, _ := emptyVault(t)
	custodyKey, recovery := testSecretKey(t), testSecretKey(t)
	initVault(t, s, custodyKey, recovery)

	sealed := sealWith(t, s, custodyKey)
	requireOpens(t, s, custodyKey, sealed) // as after a restart
	requireOpens(t, s, recovery, sealed)
	requireLockedOut(t, s, testSecretKey(t))
}

func TestUnlockDataKey_RefusesAVaultThatWasNeverInitialised(t *testing.T) {
	s, pool := emptyVault(t)
	ctx := context.Background()
	_, err := s.UnlockDataKey(ctx, testSecretKey(t), DataKeyPurposeSecrets)
	require.ErrorIs(t, err, ErrVaultNotInitialised)

	// And it must not have started one on the side.
	var n int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM data_keys`).Scan(&n))
	require.Zero(t, n)
}

func TestUnlockDataKey_RequiresAFactor(t *testing.T) {
	s, _ := emptyVault(t)
	initVault(t, s, testSecretKey(t), nil)
	_, err := s.UnlockDataKey(context.Background(), nil, DataKeyPurposeSecrets)
	require.ErrorContains(t, err, "no key supplied")
}

// A database from before kek_wrappings holds data keys sealed directly under the
// custody key. What they sealed must still open.
func TestInitVault_MovesExistingDataKeys(t *testing.T) {
	s, pool := emptyVault(t)
	ctx := context.Background()
	custodyKey, sealed := seedOldStyleDataKey(t, pool)

	recovery := testSecretKey(t)
	initVault(t, s, custodyKey, recovery)
	requireOpens(t, s, custodyKey, sealed)
	requireOpens(t, s, recovery, sealed)

	var stored []byte
	require.NoError(t, pool.QueryRow(ctx, `SELECT wrapped_key FROM data_keys WHERE purpose = $1`, DataKeyPurposeSecrets).Scan(&stored))
	_, err := custodyKey.Open(stored)
	require.Error(t, err, "the custody key still opens the data key directly, so retiring it would achieve nothing")
}

// seedOldStyleDataKey also seals secrets, each into the device of that id, the way
// they were sealed before they were bound to their rows.
func seedOldStyleDataKey(t *testing.T, pool *pgxpool.Pool, secrets ...oldStyleSecret) (custodyKey *custody.Key, sealed []byte) {
	t.Helper()
	custodyKey = testSecretKey(t)
	raw, err := custody.GenerateKey()
	require.NoError(t, err)
	wrapped, err := custodyKey.Wrap(raw)
	require.NoError(t, err)
	_, err = pool.Exec(context.Background(), `INSERT INTO data_keys (purpose, wrapped_key) VALUES ($1, $2)`, DataKeyPurposeSecrets, wrapped)
	require.NoError(t, err)
	dek, err := custody.NewKey(raw)
	require.NoError(t, err)
	defer dek.Destroy()
	for _, sec := range secrets {
		blob, err := dek.Seal([]byte(sec.secret))
		require.NoError(t, err)
		_, err = pool.Exec(context.Background(), `UPDATE reviewer_tokens SET totp_secret_enc = $2 WHERE id = $1`, sec.id, blob)
		require.NoError(t, err)
	}
	sealed, err = dek.Seal([]byte("payload"))
	require.NoError(t, err)
	return custodyKey, sealed
}

type oldStyleSecret struct{ id, secret string }

const (
	totpSecretA = "JBSWY3DPEHPK3PXP"
	totpSecretB = "KRSXG5CTMVRXEZLU"
)

func requireTOTP(t *testing.T, s *Store, tokenID, secret string) {
	t.Helper()
	code, err := totp.GenerateCode(secret, time.Now())
	require.NoError(t, err)
	forgetUsedCodes(t, s)
	ok, err := s.VerifyReviewerTOTP(context.Background(), AuthenticatedReviewer{ID: tokenID, Label: "test"}, "test", code)
	require.NoError(t, err)
	require.True(t, ok, "the device's own code was refused")
}

// forgetUsedCodes lets a test send the code of this half minute again, where that is not the point.
func forgetUsedCodes(t *testing.T, s *Store) {
	t.Helper()
	_, err := s.pool.Exec(context.Background(), `UPDATE reviewer_tokens SET last_code_step = 0`)
	require.NoError(t, err)
}

// unlocked returns a Store using the vault's real data keys.
func unlocked(t *testing.T, pool *pgxpool.Pool, factor *custody.Key) *Store {
	t.Helper()
	keys, err := New(pool).Unlock(context.Background(), factor)
	require.NoError(t, err)
	t.Cleanup(keys.Destroy)
	return NewSealed(pool, keys)
}

// Devices enrolled before the vault existed keep working, and their secrets end
// up bound to their rows like new ones.
func TestInitVault_BindsExistingTOTPSecrets(t *testing.T) {
	s, pool := emptyVault(t)
	ctx := context.Background()
	a, err := s.CreateReviewerToken(ctx, "a", "token-a", "", AuthenticatedReviewer{Label: "test"})
	require.NoError(t, err)
	b, err := s.CreateReviewerToken(ctx, "b", "token-b", "", AuthenticatedReviewer{Label: "test"})
	require.NoError(t, err)
	custodyKey, _ := seedOldStyleDataKey(t, pool, oldStyleSecret{a.ID, totpSecretA}, oldStyleSecret{b.ID, totpSecretB})

	initVault(t, s, custodyKey, nil)

	s = unlocked(t, pool, custodyKey)
	requireTOTP(t, s, a.ID, totpSecretA)
	requireTOTP(t, s, b.ID, totpSecretB)
	requireSecretStaysPut(t, s, pool, a.ID, b.ID)
}

// One unreadable secret stops the whole initialisation, so that nothing is left
// half converted and no device is lost without a word.
func TestInitVault_UnreadableTOTPSecretChangesNothing(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	a, err := s.CreateReviewerToken(ctx, "a", "token-a", "", AuthenticatedReviewer{Label: "test"})
	require.NoError(t, err)
	b, err := s.CreateReviewerToken(ctx, "broken", "token-b", totpSecretB, AuthenticatedReviewer{Label: "test"}) // sealed under an unrelated key
	require.NoError(t, err)
	forgetDataKeys(t, pool)
	custodyKey, _ := seedOldStyleDataKey(t, pool, oldStyleSecret{a.ID, totpSecretA})
	before := storedTOTPSecret(t, pool, a.ID)

	err = s.InitVault(ctx, custodyKey, testLabel, nil)
	require.ErrorContains(t, err, b.ID)
	require.Equal(t, before, storedTOTPSecret(t, pool, a.ID))
	require.Empty(t, activeWrappings(t, s))
}

func storedTOTPSecret(t *testing.T, pool *pgxpool.Pool, id string) []byte {
	t.Helper()
	var stored []byte
	require.NoError(t, pool.QueryRow(context.Background(), `SELECT totp_secret_enc FROM reviewer_tokens WHERE id = $1`, id).Scan(&stored))
	return stored
}

// requireSecretStaysPut copies from's sealed secret onto to's row, as someone who
// can write to the database but holds no key could, and requires that it does not
// open there.
func requireSecretStaysPut(t *testing.T, s *Store, pool *pgxpool.Pool, from, to string) {
	t.Helper()
	ctx := context.Background()
	_, err := pool.Exec(ctx, `UPDATE reviewer_tokens SET totp_secret_enc = $2 WHERE id = $1`, to, storedTOTPSecret(t, pool, from))
	require.NoError(t, err)
	_, err = s.VerifyReviewerTOTP(ctx, AuthenticatedReviewer{ID: to, Label: "test"}, "test", "000000")
	require.ErrorContains(t, err, "for another device")
}

// Whoever kept a secret from before it was bound could otherwise put it on any
// row, so it is refused even on its own.
func TestVerifyReviewerTOTP_RefusesAnUnboundSecret(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	a, err := s.CreateReviewerToken(ctx, "a", "token-a", totpSecretA, AuthenticatedReviewer{Label: "test"})
	require.NoError(t, err)
	unbound, err := s.keys.Secrets.Seal([]byte(totpSecretA))
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `UPDATE reviewer_tokens SET totp_secret_enc = $2 WHERE id = $1`, a.ID, unbound)
	require.NoError(t, err)
	code, err := totp.GenerateCode(totpSecretA, time.Now())
	require.NoError(t, err)
	ok, err := s.VerifyReviewerTOTP(ctx, AuthenticatedReviewer{ID: a.ID, Label: "test"}, "test", code)
	require.ErrorContains(t, err, "did not bind")
	require.False(t, ok)
}

func forgetDataKeys(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	_, err := pool.Exec(context.Background(), `TRUNCATE data_keys`)
	require.NoError(t, err)
}

// Without the data key that sealed them, enrolled secrets are lost. Making a new
// key would hide that until someone's code is refused.
func TestInitVault_RefusesWhenTheKeyOfExistingSecretsIsGone(t *testing.T) {
	s, pool := testStore(t)
	_, err := s.CreateReviewerToken(context.Background(), "a", "token-a", totpSecretA, AuthenticatedReviewer{Label: "test"})
	require.NoError(t, err)
	forgetDataKeys(t, pool)
	require.ErrorIs(t, s.InitVault(context.Background(), testSecretKey(t), testLabel, nil), ErrDataKeyMissing)
	require.Empty(t, activeWrappings(t, s))
}

func TestInitVault_RefusesWhenTheKeyOfExistingContentIsGone(t *testing.T) {
	s, pool := testStore(t)
	_, err := s.RequestGrant(context.Background(), "agent", []string{"home"}, "", "facts", nil, "x")
	require.NoError(t, err)
	forgetDataKeys(t, pool)
	require.ErrorIs(t, s.InitVault(context.Background(), testSecretKey(t), testLabel, nil), ErrDataKeyMissing)
	require.Empty(t, activeWrappings(t, s))
}

func TestVerifyReviewerTOTP_RefusesASecretFromAnotherRow(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	a, err := s.CreateReviewerToken(ctx, "a", "token-a", totpSecretA, AuthenticatedReviewer{Label: "test"})
	require.NoError(t, err)
	b, err := s.CreateReviewerToken(ctx, "b", "token-b", totpSecretB, AuthenticatedReviewer{Label: "test"})
	require.NoError(t, err)
	requireTOTP(t, s, a.ID, totpSecretA)
	requireTOTP(t, s, b.ID, totpSecretB)
	requireSecretStaysPut(t, s, pool, a.ID, b.ID)
}

func TestInitVault_WrongCustodyKeyChangesNothing(t *testing.T) {
	s, pool := emptyVault(t)
	custodyKey, sealed := seedOldStyleDataKey(t, pool)

	err := s.InitVault(context.Background(), testSecretKey(t), testLabel, nil)
	require.ErrorContains(t, err, "key file was replaced")
	require.Empty(t, activeWrappings(t, s))

	initVault(t, s, custodyKey, nil)
	requireOpens(t, s, custodyKey, sealed)
}

func TestInitVault_RefusesASecondTime(t *testing.T) {
	s, _ := emptyVault(t)
	key := testSecretKey(t)
	initVault(t, s, key, nil)
	sealed := sealWith(t, s, key)

	other := testSecretKey(t)
	require.ErrorIs(t, s.InitVault(context.Background(), other, testLabel, nil), ErrVaultInitialised)
	requireLockedOut(t, s, other)
	requireOpens(t, s, key, sealed)
}

// Replacing a custody key, step by step. At every point some key works, which is
// what makes an interruption harmless (issue #88).
func TestReplaceCustodyKey(t *testing.T) {
	s, _ := emptyVault(t)
	ctx := context.Background()
	oldKey, newKey := testSecretKey(t), testSecretKey(t)
	initVault(t, s, oldKey, nil)
	sealed := sealWith(t, s, oldKey)
	oldID := activeWrappings(t, s)[0].ID

	added, err := s.AddCustodyKey(ctx, oldKey, newKey, "new")
	require.NoError(t, err)
	requireOpens(t, s, oldKey, sealed)
	requireOpens(t, s, newKey, sealed)

	// Run again after an interruption: no second row.
	_, err = s.AddCustodyKey(ctx, oldKey, newKey, "new")
	var already *AlreadyEnrolledError
	require.ErrorAs(t, err, &already)
	require.Equal(t, added.ID, already.Existing.ID)
	require.Len(t, activeWrappings(t, s), 2)

	require.ErrorIs(t, s.RetireKey(ctx, newKey, testSecretKey(t), oldID), ErrRecoveryNotProven, "a phrase the vault does not have")
	require.NoError(t, s.RetireKey(ctx, newKey, nil, oldID))
	requireLockedOut(t, s, oldKey)
	requireOpens(t, s, newKey, sealed)
	require.ErrorIs(t, s.RetireKey(ctx, newKey, nil, oldID), ErrNoSuchFactor)
}

func TestAddCustodyKey_NeedsAnEnrolledFactor(t *testing.T) {
	s, _ := emptyVault(t)
	initVault(t, s, testSecretKey(t), nil)
	added := testSecretKey(t)
	_, err := s.AddCustodyKey(context.Background(), testSecretKey(t), added, "x")
	require.ErrorIs(t, err, ErrFactorNotEnrolled)
	requireLockedOut(t, s, added)
}

// The rule that keeps the vault openable: nobody can retire the key they are
// holding, so after any retirement the key that authorised it still works.
func TestRetireKey_RefusesTheKeyInUse(t *testing.T) {
	s, _ := emptyVault(t)
	ctx := context.Background()
	key, recovery := testSecretKey(t), testSecretKey(t)
	initVault(t, s, key, recovery)
	sealed := sealWith(t, s, key)

	for _, w := range activeWrappings(t, s) {
		if w.Kind == FactorCustody {
			// Postgres reads all of these as the same id.
			for _, id := range []string{w.ID, strings.ToUpper(w.ID), strings.ReplaceAll(w.ID, "-", ""), "{" + w.ID + "}"} {
				require.ErrorIs(t, s.RetireKey(ctx, key, recovery, id), ErrFactorInUse, "%s", id)
			}
		}
	}
	requireOpens(t, s, key, sealed)
}

// Clearing a wrapped key cannot be undone, so everything that is supposed to
// work afterwards has to be shown to work first.
func TestRetireKey_ProvesWhatRemains(t *testing.T) {
	s, pool := emptyVault(t)
	ctx := context.Background()
	oldKey, newKey, recovery := testSecretKey(t), testSecretKey(t), testSecretKey(t)
	initVault(t, s, oldKey, recovery)
	sealed := sealWith(t, s, oldKey)
	ids := map[string]string{}
	for _, w := range activeWrappings(t, s) {
		ids[w.Kind] = w.ID
	}
	_, err := s.AddCustodyKey(ctx, oldKey, newKey, "new")
	require.NoError(t, err)

	require.ErrorIs(t, s.RetireKey(ctx, newKey, nil, ids[FactorCustody]), ErrRecoveryNotProven, "no phrase")
	require.ErrorIs(t, s.RetireKey(ctx, newKey, testSecretKey(t), ids[FactorCustody]), ErrRecoveryNotProven, "wrong phrase")
	require.ErrorIs(t, s.RetireKey(ctx, newKey, oldKey, ids[FactorCustody]), ErrRecoveryNotProven, "a custody key in place of the phrase")
	require.ErrorIs(t, s.RetireKey(ctx, newKey, recovery, ids[FactorRecovery]), ErrNotCustodyKey)
	requireOpens(t, s, oldKey, sealed)

	for _, purpose := range dataKeyPurposes {
		var good []byte
		require.NoError(t, pool.QueryRow(ctx, `SELECT wrapped_key FROM data_keys WHERE purpose = $1`, purpose).Scan(&good))
		_, err = pool.Exec(ctx, `UPDATE data_keys SET wrapped_key = '\x00' WHERE purpose = $1`, purpose)
		require.NoError(t, err)
		require.ErrorContains(t, s.RetireKey(ctx, newKey, recovery, ids[FactorCustody]), "nothing was retired", "damaged data key")
		_, err = pool.Exec(ctx, `UPDATE data_keys SET wrapped_key = $2 WHERE purpose = $1`, purpose, good)
		require.NoError(t, err)
	}

	_, err = pool.Exec(ctx, `CREATE TEMP TABLE kept AS SELECT * FROM data_keys`)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `DELETE FROM data_keys`)
	require.NoError(t, err)
	require.ErrorIs(t, s.RetireKey(ctx, newKey, recovery, ids[FactorCustody]), ErrDataKeyMissing)
	_, err = pool.Exec(ctx, `INSERT INTO data_keys SELECT * FROM kept`)
	require.NoError(t, err)
	require.NoError(t, s.RetireKey(ctx, newKey, recovery, ids[FactorCustody]))
	requireLockedOut(t, s, oldKey)
	requireOpens(t, s, newKey, sealed)
	requireOpens(t, s, recovery, sealed)
}

func TestRetireKey_KeepsTheRowAndClearsTheKey(t *testing.T) {
	s, pool := emptyVault(t)
	ctx := context.Background()
	oldKey, newKey := testSecretKey(t), testSecretKey(t)
	initVault(t, s, oldKey, nil)
	id := activeWrappings(t, s)[0].ID
	_, err := s.AddCustodyKey(ctx, oldKey, newKey, "new")
	require.NoError(t, err)
	require.NoError(t, s.RetireKey(ctx, newKey, nil, id))

	var wrapped []byte
	var retired bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT wrapped_key, retired_at IS NOT NULL FROM kek_wrappings WHERE id = $1`, id).Scan(&wrapped, &retired))
	require.Nil(t, wrapped)
	require.True(t, retired)
}

func TestReplaceRecoveryPhrase_RetiresEarlierOnes(t *testing.T) {
	s, _ := emptyVault(t)
	ctx := context.Background()
	key, first, second := testSecretKey(t), testSecretKey(t), testSecretKey(t)
	initVault(t, s, key, first)
	sealed := sealWith(t, s, key)

	require.NoError(t, s.ReplaceRecoveryPhrase(ctx, key, second))
	requireLockedOut(t, s, first)
	requireOpens(t, s, second, sealed)
	requireOpens(t, s, key, sealed)

	require.ErrorIs(t, s.ReplaceRecoveryPhrase(ctx, first, testSecretKey(t)), ErrFactorNotEnrolled)
}

// Someone who can write to the database but holds no key must not be able to
// make one row's key stand in for another's, or relabel a phrase as a custody key.
func TestVaultKeysAreBoundToTheirRows(t *testing.T) {
	s, pool := emptyVault(t)
	ctx := context.Background()
	key, recovery := testSecretKey(t), testSecretKey(t)
	initVault(t, s, key, recovery)
	sealed := sealWith(t, s, key)

	t.Run("data key moved to another purpose", func(t *testing.T) {
		_, err := pool.Exec(ctx, `UPDATE data_keys SET wrapped_key = (SELECT wrapped_key FROM data_keys WHERE purpose = 'secrets') WHERE purpose = 'vault'`)
		require.NoError(t, err)
		_, err = s.UnlockDataKey(ctx, key, DataKeyPurposeVault)
		require.ErrorContains(t, err, "damaged")
	})
	t.Run("phrase relabelled as a custody key", func(t *testing.T) {
		_, err := pool.Exec(ctx, `UPDATE kek_wrappings SET kind = 'custody' WHERE kind = 'recovery'`)
		require.NoError(t, err)
		requireLockedOut(t, s, recovery)
		requireOpens(t, s, key, sealed)
	})
	t.Run("wrapping copied to another id", func(t *testing.T) {
		_, err := pool.Exec(ctx, `UPDATE kek_wrappings SET id = gen_random_uuid()`)
		require.NoError(t, err)
		requireLockedOut(t, s, key)
	})
}

// A replacement would open nothing the old one sealed, so making one quietly
// would turn a lost key into a normal-looking start.
func TestUnlockDataKey_MissingDataKeyIsAnError(t *testing.T) {
	s, pool := emptyVault(t)
	ctx := context.Background()
	key := testSecretKey(t)
	initVault(t, s, key, nil)
	_, err := pool.Exec(ctx, `DELETE FROM data_keys`)
	require.NoError(t, err)

	_, err = s.UnlockDataKey(ctx, key, DataKeyPurposeSecrets)
	require.ErrorIs(t, err, ErrDataKeyMissing)
	has, err := s.HasDataKeys(ctx)
	require.NoError(t, err)
	require.False(t, has, "a replacement data key was made")
}

func TestVaultChange_GivesUpWaitingForALock(t *testing.T) {
	s, pool := emptyVault(t)
	ctx := context.Background()
	key := testSecretKey(t)
	initVault(t, s, key, nil)
	prev := vaultLockTimeout
	t.Cleanup(func() { vaultLockTimeout = prev })
	vaultLockTimeout = 200 * time.Millisecond

	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx) //nolint:errcheck // nothing to keep
	_, err = tx.Exec(ctx, `LOCK TABLE kek_wrappings IN ROW EXCLUSIVE MODE`)
	require.NoError(t, err)

	_, err = s.CheckFactor(ctx, key)
	require.ErrorIs(t, err, ErrVaultBusy)
	// A restart only reads the keys, so it does not wait.
	dek, err := s.UnlockDataKey(ctx, key, DataKeyPurposeSecrets)
	require.NoError(t, err)
	dek.Destroy()
}

// Every use and change of the vault's keys that succeeds leaves an audit row
// naming the key that authorised it.
func TestVaultEventsAreAudited(t *testing.T) {
	s, pool := emptyVault(t)
	ctx := context.Background()
	oldKey, newKey, phrase, newPhrase := testSecretKey(t), testSecretKey(t), testSecretKey(t), testSecretKey(t)
	initVault(t, s, oldKey, phrase)
	first, err := s.CheckFactor(ctx, oldKey)
	require.NoError(t, err)
	sealWith(t, s, oldKey)
	added, err := s.AddCustodyKey(ctx, oldKey, newKey, "new")
	require.NoError(t, err)
	require.NoError(t, s.RetireKey(ctx, newKey, phrase, first.ID))
	require.NoError(t, s.ReplaceRecoveryPhrase(ctx, newKey, newPhrase))

	rows, err := pool.Query(ctx, `SELECT event_type, subject, coalesce(detail->>'kind', '') FROM audit_log ORDER BY created_at, id`)
	require.NoError(t, err)
	type event struct{ Type, Subject, Kind string }
	got, err := pgx.CollectRows(rows, pgx.RowToStructByPos[event])
	require.NoError(t, err)
	byFirst, byAdded := "vault-key:"+first.ID, "vault-key:"+added.ID
	require.Equal(t, []event{
		{"vault_initialised", byFirst, ""},
		{"vault_key_added", byFirst, FactorRecovery},
		{"vault_key_checked", byFirst, FactorCustody},
		{"vault_unlocked", byFirst, FactorCustody},
		{"vault_key_added", byFirst, FactorCustody},
		{"vault_key_retired", byAdded, ""},
		{"vault_key_added", byAdded, FactorRecovery},
		{"vault_key_retired", byAdded, ""},
	}, got)
}

// Two initialisations at once must not each create a root key: the one whose key
// is not kept has to be told so.
func TestInitVault_ConcurrentCallsLeaveOneVault(t *testing.T) {
	s, _ := emptyVault(t)
	const racers = 6
	keys := make([]*custody.Key, racers)
	errs := make([]error, racers)
	for i := range keys {
		keys[i] = testSecretKey(t)
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range racers {
		wg.Go(func() {
			<-start // maximise overlap
			errs[i] = s.InitVault(context.Background(), keys[i], testLabel, nil)
		})
	}
	close(start)
	wg.Wait()
	won := 0
	for i, err := range errs {
		if err == nil {
			won++
			sealWith(t, s, keys[i])
			continue
		}
		require.ErrorIs(t, err, ErrVaultInitialised)
		requireLockedOut(t, s, keys[i])
	}
	require.Equal(t, 1, won)
}

// Two operators replacing the only key at once must not be able to retire each
// other's: whichever comes second no longer holds an enrolled key.
func TestRetireKey_ConcurrentRetirementsLeaveOneKey(t *testing.T) {
	s, _ := emptyVault(t)
	ctx := context.Background()
	a, b := testSecretKey(t), testSecretKey(t)
	initVault(t, s, a, nil)
	idA := activeWrappings(t, s)[0].ID
	wb, err := s.AddCustodyKey(ctx, a, b, "b")
	require.NoError(t, err)

	var wg sync.WaitGroup
	errs := make([]error, 2)
	start := make(chan struct{})
	wg.Go(func() { <-start; errs[0] = s.RetireKey(ctx, a, nil, wb.ID) })
	wg.Go(func() { <-start; errs[1] = s.RetireKey(ctx, b, nil, idA) })
	close(start)
	wg.Wait()

	require.Len(t, activeWrappings(t, s), 1)
	require.True(t, (errs[0] == nil) != (errs[1] == nil), "want exactly one to succeed, got %v and %v", errs[0], errs[1])
}

// The point of the whole exercise: a caller holding DATABASE_URL and nothing
// else must not be able to read an enrolled secret. This reads the column
// directly, exactly as such a caller would.
func TestTOTPSecretIsCiphertextInTheDatabase(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()

	const secret = "JBSWY3DPEHPK3PXP"
	tok, err := s.CreateReviewerToken(ctx, "sealed-device", "plaintext-token", secret, AuthenticatedReviewer{Label: "test"})
	require.NoError(t, err)

	var stored []byte
	require.NoError(t, pool.QueryRow(ctx,
		`SELECT totp_secret_enc FROM reviewer_tokens WHERE id = $1`, tok.ID).Scan(&stored))

	require.NotEmpty(t, stored, "totp_secret_enc is empty; the secret was not stored at all")
	require.False(t, bytes.Contains(stored, []byte(secret)),
		"the base32 secret appears verbatim in the database column")
	// Guard the encoding too: base64/hex of the secret would also be a leak.
	require.NotContains(t, strings.ToUpper(string(stored)), secret,
		"the secret is recoverable from the stored bytes as text")
}

// A Store without a sealing key must refuse rather than fall back to plaintext.
// This is the branch that keeps a misconfiguration from silently undoing the
// migration.
func TestUnsealedStoreRefusesSecretWork(t *testing.T) {
	sealed, pool := testStore(t)
	ctx := context.Background()
	unsealed := New(pool)

	t.Run("enroll", func(t *testing.T) {
		_, err := unsealed.CreateReviewerToken(ctx, "device", "token-a", "JBSWY3DPEHPK3PXP", AuthenticatedReviewer{Label: "test"})
		require.Error(t, err, "CreateReviewerToken with a secret succeeded on an unsealed Store")
		require.ErrorContains(t, err, `without the "secrets" data key`)
	})

	// A token with no secret is unaffected: nothing needs sealing, so requiring
	// a key here would break bootstrap on a fresh install.
	t.Run("enroll without a secret is allowed", func(t *testing.T) {
		_, err := unsealed.CreateReviewerToken(ctx, "device", "token-b", "", AuthenticatedReviewer{Label: "test"})
		require.NoError(t, err)
	})

	t.Run("verify", func(t *testing.T) {
		tok, err := sealed.CreateReviewerToken(ctx, "enrolled", "token-c", "JBSWY3DPEHPK3PXP", AuthenticatedReviewer{Label: "test"})
		require.NoError(t, err)

		_, err = unsealed.VerifyReviewerTOTP(ctx, AuthenticatedReviewer{ID: tok.ID, Label: "test"}, "test", "000000")
		require.Error(t, err, "VerifyReviewerTOTP succeeded on an unsealed Store")
	})

	// An unenrolled token still returns (false, nil): that's a failed gate, not
	// a misconfiguration, and must stay distinguishable from the case above.
	t.Run("verify unenrolled needs no key", func(t *testing.T) {
		tok, err := unsealed.CreateReviewerToken(ctx, "unenrolled", "token-d", "", AuthenticatedReviewer{Label: "test"})
		require.NoError(t, err)

		ok, err := unsealed.VerifyReviewerTOTP(ctx, AuthenticatedReviewer{ID: tok.ID, Label: "test"}, "test", "000000")
		require.NoError(t, err, "an unenrolled token should fail the gate cleanly, not error")
		require.False(t, ok)
	})
}

// Opening under the wrong key must not look like a wrong code — one is an
// operator problem, the other is a user problem, and conflating them sends
// whoever is on call to the wrong place.
func TestVerifyReviewerTOTP_WrongSealingKeyIsAnError(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()

	tok, err := s.CreateReviewerToken(ctx, "device", "token", "JBSWY3DPEHPK3PXP", AuthenticatedReviewer{Label: "test"})
	require.NoError(t, err)

	other := NewSealed(pool, testKeys(t))
	ok, err := other.VerifyReviewerTOTP(ctx, AuthenticatedReviewer{ID: tok.ID, Label: "test"}, "test", "000000")
	require.Error(t, err, "VerifyReviewerTOTP with the wrong sealing key returned no error")
	require.False(t, ok)
	require.ErrorContains(t, err, "another key")
}
