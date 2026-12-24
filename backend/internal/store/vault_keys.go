package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgerrcode"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/abradner/chuvar/backend/internal/custody"
	"github.com/abradner/chuvar/backend/internal/store/sqlcgen"
)

// The vault's keys come in three levels, each sealed under the one above:
//
//	factor    a custody key or a recovery phrase; never in the database
//	root key  random; kek_wrappings holds one copy per factor
//	data key  random; data_keys holds one per purpose; seals the columns
//
// Any one enrolled factor opens the root key. Replacing a factor touches only
// its row in kek_wrappings, so nothing sealed is re-encrypted and at every
// moment some factor works: the new one is added before the old one is retired.
//
// Every stored key is sealed for its own row (custody.Binding), so someone who
// can write to the database cannot pass one row's key off as another's.

// There is one data key per kind of content, so that each can be replaced
// without the other.
const (
	// DataKeyPurposeSecrets seals reviewer TOTP secrets.
	DataKeyPurposeSecrets = "secrets"
	// DataKeyPurposeVault seals facts, proposals and justifications.
	DataKeyPurposeVault = "vault"
)

// dataKeyPurposes are the data keys every vault has. InitVault makes them, and
// AddMissingDataKeys the ones that are newer than the vault. Nothing else does,
// and a missing one is an error everywhere: making a replacement would hide that
// whatever it sealed is lost.
var dataKeyPurposes = []string{DataKeyPurposeSecrets, DataKeyPurposeVault}

// The kinds of factor. They differ in how the operator holds them, not in what
// they open.
const (
	FactorCustody  = "custody"
	FactorRecovery = "recovery"
)

var (
	// ErrVaultNotInitialised means no factor has ever been enrolled.
	ErrVaultNotInitialised = errors.New("store: this database has no vault keys yet")
	// ErrVaultInitialised means InitVault was called on a vault that has keys.
	ErrVaultInitialised = errors.New("store: this vault is already initialised")
	// ErrFactorNotEnrolled means the presented factor opens no live wrapping:
	// the wrong key, or one that has been retired.
	ErrFactorNotEnrolled = errors.New("store: this key does not open the vault")
	// ErrFactorInUse means the caller asked to retire the factor it presented.
	ErrFactorInUse = errors.New("store: this is the key in use now")
	// ErrRecoveryNotProven means a custody key was to be retired without showing
	// that the recovery phrase works.
	ErrRecoveryNotProven = errors.New("store: retiring a custody key needs the recovery phrase, to prove it works")
	// ErrPhraseNeedsNew means the keys were to be replaced without a new recovery phrase,
	// although the vault has one that works.
	ErrPhraseNeedsNew = errors.New("store: this vault has a recovery phrase, and it would stop working with nothing in its place")
	// ErrNotCustodyKey means RetireKey was given something else's id.
	ErrNotCustodyKey = errors.New("store: that is not a custody key")
	// ErrDataKeyMissing means the vault opened but holds no data key for the
	// purpose asked for, so whatever that key sealed cannot be read.
	ErrDataKeyMissing = errors.New("store: a data key is missing from this vault")
	// ErrVaultBusy means another session held the vault's keys for too long.
	ErrVaultBusy = errors.New("store: another session is holding the vault's keys")
	// ErrCommitUnconfirmed means a change to the vault's keys was ready and the
	// database did not say whether it was saved. Any other error means it was not.
	ErrCommitUnconfirmed = errors.New("store: the database did not confirm the change")
	// ErrNoSuchFactor means no live wrapping has the given id.
	ErrNoSuchFactor = errors.New("store: no active key has that id")
)

// AlreadyEnrolledError means a factor being added already opens the vault.
type AlreadyEnrolledError struct{ Existing KeyWrapping }

func (e *AlreadyEnrolledError) Error() string {
	return fmt.Sprintf("store: this key is already enrolled as %s (%q)", e.Existing.ID, e.Existing.Label)
}

// KeyWrapping describes one enrolled factor, without key material.
type KeyWrapping struct {
	ID        string
	Kind      string
	Label     string
	CreatedAt time.Time
	RetiredAt *time.Time
}

func toKeyWrapping(row sqlcgen.KekWrapping) KeyWrapping {
	return KeyWrapping{ID: row.ID, Kind: row.Kind, Label: row.Label, CreatedAt: row.CreatedAt, RetiredAt: row.RetiredAt}
}

// wrappingBinding covers the kind as well as the id. ReplaceRecoveryPhrase and
// RetireKey decide by kind, so someone who can write to the database must not be
// able to relabel a phrase as a custody key or the reverse.
func wrappingBinding(id, kind string) custody.Binding {
	return custody.Binding{Table: "kek_wrappings", Column: "wrapped_key", RowID: id + "/" + kind}
}

func dataKeyBinding(purpose string) custody.Binding {
	return custody.Binding{Table: "data_keys", Column: "wrapped_key", RowID: purpose}
}

// vaultLockTimeout is how long a change waits for another one. Without a limit, a
// session left open in psql would hang every vault command without a word.
var vaultLockTimeout = 10 * time.Second

// vaultTx runs fn in a transaction holding the one lock every change to the
// vault's keys takes. Without it two initialisations could each create a root
// key, or two factors could each retire the other.
//
// READ COMMITTED is asked for because it may not be the default: ReplaceKeys waits
// for writes in progress, and an older snapshot would not show it what they wrote.
func (s *Store) vaultTx(ctx context.Context, fn func(q *sqlcgen.Queries) error) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return fmt.Errorf("store: begin tx: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op if already committed
	if _, err := tx.Exec(ctx, fmt.Sprintf(`SET LOCAL lock_timeout = %d`, vaultLockTimeout.Milliseconds())); err != nil {
		return fmt.Errorf("store: set lock timeout: %w", err)
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE kek_wrappings IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return busyOr(err, "lock vault keys")
	}
	if err := fn(s.q.WithTx(tx)); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%w: %w", ErrCommitUnconfirmed, err)
	}
	return nil
}

// busyOr returns ErrVaultBusy if err means a lock did not come free in time.
func busyOr(err error, doing string) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == pgerrcode.LockNotAvailable {
		return fmt.Errorf("%w: %w", ErrVaultBusy, err)
	}
	return fmt.Errorf("store: %s: %w", doing, err)
}

// logVaultEvent records who changed or used the vault's keys. The actor is the
// factor that authorised it: the only identity that was proven.
func logVaultEvent(ctx context.Context, q *sqlcgen.Queries, event, actorID string, detail map[string]string) error {
	b, err := json.Marshal(detail)
	if err != nil {
		return fmt.Errorf("store: encode audit detail: %w", err)
	}
	return logAudit(ctx, q, event, "vault-key:"+actorID, nil, nil, nil, nil, nil, b)
}

func logKeyAdded(ctx context.Context, q *sqlcgen.Queries, by, added KeyWrapping) error {
	return logVaultEvent(ctx, q, "vault_key_added", by.ID, map[string]string{
		"added": added.ID, "kind": added.Kind, "label": added.Label,
	})
}

// openRoot unwraps the root key with factor and reports which wrapping it
// opened. It tries every live row, because a factor does not know its own id.
// The caller clears the returned bytes.
func openRoot(ctx context.Context, q *sqlcgen.Queries, factor *custody.Key) ([]byte, KeyWrapping, error) {
	if factor == nil {
		return nil, KeyWrapping{}, errors.New("store: open vault: no key supplied")
	}
	rows, err := q.ListKEKWrappings(ctx)
	if err != nil {
		return nil, KeyWrapping{}, fmt.Errorf("store: list vault keys: %w", err)
	}
	if len(rows) == 0 {
		return nil, KeyWrapping{}, ErrVaultNotInitialised
	}
	raw, wrapping, ok := tryWrappings(rows, factor)
	if !ok {
		return nil, KeyWrapping{}, ErrFactorNotEnrolled
	}
	return raw, wrapping, nil
}

func tryWrappings(rows []sqlcgen.KekWrapping, factor *custody.Key) ([]byte, KeyWrapping, bool) {
	for _, row := range rows {
		if row.RetiredAt != nil {
			continue
		}
		if raw, err := factor.OpenAAD(row.WrappedKey, wrappingBinding(row.ID, row.Kind)); err == nil {
			return raw, toKeyWrapping(row), true
		}
	}
	return nil, KeyWrapping{}, false
}

// addWrapping seals the root key under factor in a new row, and opens the stored
// row again before anything relies on it.
func addWrapping(ctx context.Context, q *sqlcgen.Queries, rootRaw []byte, factor *custody.Key, kind, label string) (KeyWrapping, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return KeyWrapping{}, fmt.Errorf("store: new vault key id: %w", err)
	}
	wrapped, err := factor.WrapAAD(rootRaw, wrappingBinding(id.String(), kind))
	if err != nil {
		return KeyWrapping{}, fmt.Errorf("store: wrap root key: %w", err)
	}
	row, err := q.InsertKEKWrapping(ctx, sqlcgen.InsertKEKWrappingParams{
		ID: id.String(), Kind: kind, Label: label, WrappedKey: wrapped,
	})
	if err != nil {
		return KeyWrapping{}, fmt.Errorf("store: insert vault key: %w", err)
	}
	back, err := factor.OpenAAD(row.WrappedKey, wrappingBinding(row.ID, row.Kind))
	if err != nil || !bytes.Equal(back, rootRaw) {
		clear(back)
		return KeyWrapping{}, errors.New("store: the new vault key does not open what was just stored for it")
	}
	clear(back)
	return toKeyWrapping(row), nil
}

// ListKeyWrappings returns every factor ever enrolled, oldest first.
func (s *Store) ListKeyWrappings(ctx context.Context) ([]KeyWrapping, error) {
	rows, err := s.q.ListKEKWrappings(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: list vault keys: %w", err)
	}
	out := make([]KeyWrapping, len(rows))
	for i, row := range rows {
		out[i] = toKeyWrapping(row)
	}
	return out, nil
}

// HasDataKeys reports whether anything may already be sealed in this database. It
// is an error if something is and the key that sealed it is gone.
func (s *Store) HasDataKeys(ctx context.Context) (bool, error) {
	rows, err := s.q.ListDataKeys(ctx)
	if err != nil {
		return false, fmt.Errorf("store: list data keys: %w", err)
	}
	if len(rows) == 0 {
		for _, purpose := range dataKeyPurposes {
			if err := refuseLostKey(ctx, s.q, purpose); err != nil {
				return false, err
			}
		}
	}
	return len(rows) > 0, nil
}

// refuseLostKey is for a vault without the data key for purpose. If anything is
// sealed under it, the key existed and was lost, and a new one would hide that
// until something fails to open.
func refuseLostKey(ctx context.Context, q *sqlcgen.Queries, purpose string) error {
	inUse := map[string]func(context.Context) (bool, error){
		DataKeyPurposeSecrets: q.AnySealedSecret,
		DataKeyPurposeVault:   q.AnySealedContent,
	}
	lost, err := inUse[purpose](ctx)
	if err != nil {
		return fmt.Errorf("store: look for values sealed under %q: %w", purpose, err)
	}
	if lost {
		return fmt.Errorf("%w: %q, and the database holds values sealed with it. Restore data_keys from a "+
			"backup, or follow \"If the custody key is lost\" in docs/operations.md", ErrDataKeyMissing, purpose)
	}
	return nil
}

// InitVault creates the root key and enrols the first factors. recovery may be
// nil, which leaves the custody key as the only way in.
//
// A database from before kek_wrappings existed has data keys sealed directly
// under the custody key, and TOTP secrets not yet bound to their rows. Both are
// brought up to date in the same transaction, so an interruption leaves the vault
// either untouched or finished.
func (s *Store) InitVault(ctx context.Context, custodyKey *custody.Key, label string, recovery *custody.Key) error {
	if custodyKey == nil {
		return errors.New("store: init vault: no custody key supplied")
	}
	return s.vaultTx(ctx, func(q *sqlcgen.Queries) error {
		existing, err := q.ListKEKWrappings(ctx)
		if err != nil {
			return fmt.Errorf("store: list vault keys: %w", err)
		}
		if len(existing) > 0 {
			return ErrVaultInitialised
		}

		rootRaw, err := custody.GenerateKey()
		if err != nil {
			return err
		}
		defer clear(rootRaw)
		root, err := custody.NewKey(append([]byte(nil), rootRaw...))
		if err != nil {
			return err
		}
		defer root.Destroy()

		dataKeys, err := q.ListDataKeys(ctx)
		if err != nil {
			return fmt.Errorf("store: list data keys: %w", err)
		}
		for _, dk := range dataKeys {
			if err := moveDataKey(ctx, q, dk, custodyKey, root); err != nil {
				return err
			}
		}

		moved := map[string]bool{}
		for _, dk := range dataKeys {
			moved[dk.Purpose] = true
		}
		if _, err := createMissingDataKeys(ctx, q, root, moved); err != nil {
			return err
		}
		if moved[DataKeyPurposeSecrets] {
			if err := bindTOTPSecrets(ctx, q, root); err != nil {
				return err
			}
		}

		first, err := addWrapping(ctx, q, rootRaw, custodyKey, FactorCustody, label)
		if err != nil {
			return err
		}
		if err := logVaultEvent(ctx, q, "vault_initialised", first.ID, map[string]string{"label": label}); err != nil {
			return err
		}
		if recovery == nil {
			return nil
		}
		phrase, err := addWrapping(ctx, q, rootRaw, recovery, FactorRecovery, "recovery phrase")
		if err != nil {
			return err
		}
		return logKeyAdded(ctx, q, first, phrase)
	})
}

func moveDataKey(ctx context.Context, q *sqlcgen.Queries, dk sqlcgen.DataKey, custodyKey, root *custody.Key) error {
	raw, err := custodyKey.Open(dk.WrappedKey)
	if err != nil {
		// Almost always the wrong key rather than corruption: a regenerated key
		// file, or a backup restored beside the wrong one. "message
		// authentication failed" alone sends people looking in the wrong place.
		return fmt.Errorf("store: this custody key cannot open the existing %q data key, which usually means "+
			"the key file was replaced or belongs to a different deployment: %w", dk.Purpose, err)
	}
	defer clear(raw)
	wrapped, err := root.WrapAAD(raw, dataKeyBinding(dk.Purpose))
	if err != nil {
		return fmt.Errorf("store: wrap data key %q: %w", dk.Purpose, err)
	}
	n, err := q.RewrapDataKey(ctx, sqlcgen.RewrapDataKeyParams{Purpose: dk.Purpose, WrappedKey: wrapped})
	if err != nil {
		return fmt.Errorf("store: rewrap data key %q: %w", dk.Purpose, err)
	}
	if n != 1 {
		return fmt.Errorf("store: rewrap data key %q: it disappeared midway", dk.Purpose)
	}
	return nil
}

// bindTOTPSecrets seals each existing TOTP secret again, for its own row. It runs
// once per vault and nothing accepts an unbound secret afterwards. It cannot tell
// whether a secret was already on the wrong row before that.
func bindTOTPSecrets(ctx context.Context, q *sqlcgen.Queries, root *custody.Key) error {
	dk, err := q.GetDataKey(ctx, DataKeyPurposeSecrets)
	if err != nil {
		return fmt.Errorf("store: get data key %q: %w", DataKeyPurposeSecrets, err)
	}
	key, err := root.UnwrapAAD(dk.WrappedKey, dataKeyBinding(dk.Purpose))
	if err != nil {
		return fmt.Errorf("store: open data key %q: %w", dk.Purpose, err)
	}
	defer key.Destroy()
	rows, err := q.ListReviewerTOTPSecrets(ctx)
	if err != nil {
		return fmt.Errorf("store: list totp secrets: %w", err)
	}
	for _, row := range rows {
		secret, err := key.Open(row.TotpSecretEnc)
		if err != nil {
			return fmt.Errorf("store: the totp secret of device %q (%s) does not open, so nothing was changed. "+
				"If that device no longer matters, set its totp_secret_enc to NULL and run this again: %w", row.Label, row.ID, err)
		}
		bound, err := key.SealAAD(secret, totpBinding(row.ID))
		clear(secret)
		if err != nil {
			return fmt.Errorf("store: seal totp secret of device %s: %w", row.ID, err)
		}
		n, err := q.ReplaceReviewerTOTPSecret(ctx, sqlcgen.ReplaceReviewerTOTPSecretParams{ID: row.ID, TotpSecretEnc: bound})
		if err != nil {
			return fmt.Errorf("store: store totp secret of device %s: %w", row.ID, err)
		}
		if n != 1 {
			return fmt.Errorf("store: store totp secret of device %s: it disappeared midway", row.ID)
		}
	}
	return nil
}

// Unlock opens the vault with factor and returns every data key a Store needs.
func (s *Store) Unlock(ctx context.Context, factor *custody.Key) (keys Keys, err error) {
	defer func() {
		if err != nil {
			keys.Destroy()
			keys = Keys{}
		}
	}()
	if keys.Secrets, err = s.UnlockDataKey(ctx, factor, DataKeyPurposeSecrets); err != nil {
		return keys, err
	}
	keys.Vault, err = s.UnlockDataKey(ctx, factor, DataKeyPurposeVault)
	return keys, err
}

// AddMissingDataKeys creates the data keys that this version has and the one that
// initialised the vault did not, and returns their purposes.
func (s *Store) AddMissingDataKeys(ctx context.Context, opener *custody.Key) ([]string, error) {
	var added []string
	err := s.vaultTx(ctx, func(q *sqlcgen.Queries) error {
		rootRaw, by, err := openRoot(ctx, q, opener)
		if err != nil {
			return err
		}
		root, err := custody.NewKey(rootRaw)
		if err != nil {
			return err
		}
		defer root.Destroy()
		rows, err := q.ListDataKeys(ctx)
		if err != nil {
			return fmt.Errorf("store: list data keys: %w", err)
		}
		present := map[string]bool{}
		for _, row := range rows {
			present[row.Purpose] = true
		}
		if added, err = createMissingDataKeys(ctx, q, root, present); err != nil {
			return err
		}
		for _, purpose := range added {
			if err := logVaultEvent(ctx, q, "vault_data_key_added", by.ID, map[string]string{"purpose": purpose}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return added, nil
}

// UnlockDataKey opens the vault with factor and returns the data key for purpose.
func (s *Store) UnlockDataKey(ctx context.Context, factor *custody.Key, purpose string) (DataKey, error) {
	// One snapshot, so the root key and the data key belong together. No lock:
	// this only reads the keys, and a restart should not wait for an operator.
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return DataKey{}, fmt.Errorf("store: begin tx: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op if already committed
	q := s.q.WithTx(tx)

	rootRaw, wrapping, err := openRoot(ctx, q, factor)
	if err != nil {
		return DataKey{}, err
	}
	root, err := custody.NewKey(rootRaw)
	if err != nil {
		return DataKey{}, err
	}
	defer root.Destroy()

	row, err := q.GetDataKey(ctx, purpose)
	if errors.Is(err, pgx.ErrNoRows) {
		return DataKey{}, fmt.Errorf("%w: %q. If an older version initialised this vault, run `vault upgrade`, which "+
			"adds it only if nothing was sealed with it; otherwise restore data_keys from a backup", ErrDataKeyMissing, purpose)
	}
	if err != nil {
		return DataKey{}, fmt.Errorf("store: get data key %q: %w", purpose, err)
	}
	dataKey, err := root.UnwrapAAD(row.WrappedKey, dataKeyBinding(purpose))
	if err != nil {
		// The root key is right, or openRoot would have failed.
		return DataKey{}, fmt.Errorf("store: the vault opened but its %q data key did not, so that row is damaged "+
			"or was changed by something other than chuvar: %w", purpose, err)
	}
	err = logVaultEvent(ctx, q, "vault_unlocked", wrapping.ID, map[string]string{"purpose": purpose, "kind": wrapping.Kind})
	if err == nil {
		err = tx.Commit(ctx)
	}
	if err != nil {
		dataKey.Destroy()
		return DataKey{}, fmt.Errorf("store: record vault unlock: %w", err)
	}
	return DataKey{ID: row.ID, Key: dataKey}, nil
}

// createMissingDataKeys creates a data key for every purpose not in present,
// unless one of them was lost.
func createMissingDataKeys(ctx context.Context, q *sqlcgen.Queries, root *custody.Key, present map[string]bool) ([]string, error) {
	var created []string
	for _, purpose := range dataKeyPurposes {
		if present[purpose] {
			continue
		}
		if err := refuseLostKey(ctx, q, purpose); err != nil {
			return nil, err
		}
		if err := createDataKey(ctx, q, root, purpose); err != nil {
			return nil, err
		}
		created = append(created, purpose)
	}
	return created, nil
}

func createDataKey(ctx context.Context, q *sqlcgen.Queries, root *custody.Key, purpose string) error {
	raw, err := custody.GenerateKey()
	if err != nil {
		return err
	}
	defer clear(raw)
	wrapped, err := root.WrapAAD(raw, dataKeyBinding(purpose))
	if err != nil {
		return fmt.Errorf("store: wrap data key %q: %w", purpose, err)
	}
	if err := q.InsertDataKey(ctx, sqlcgen.InsertDataKeyParams{Purpose: purpose, WrappedKey: wrapped}); err != nil {
		return fmt.Errorf("store: insert data key %q: %w", purpose, err)
	}
	return nil
}

// CheckFactor reports which enrolled factor this key is, or why it is none. It
// takes the same lock as every change, so the answer accounts for a change whose
// outcome the caller did not hear.
func (s *Store) CheckFactor(ctx context.Context, factor *custody.Key) (KeyWrapping, error) {
	var out KeyWrapping
	err := s.vaultTx(ctx, func(q *sqlcgen.Queries) error {
		rootRaw, wrapping, err := openRoot(ctx, q, factor)
		clear(rootRaw)
		if err != nil {
			return err
		}
		out = wrapping
		return logVaultEvent(ctx, q, "vault_key_checked", wrapping.ID, map[string]string{"kind": wrapping.Kind})
	})
	return out, err
}

// AddCustodyKey enrols another custody key, authorised by any enrolled factor.
// It returns *AlreadyEnrolledError if the new key already opens the vault, so an
// interrupted attempt can simply be run again.
func (s *Store) AddCustodyKey(ctx context.Context, opener, added *custody.Key, label string) (KeyWrapping, error) {
	var out KeyWrapping
	err := s.vaultTx(ctx, func(q *sqlcgen.Queries) error {
		rootRaw, by, err := openRoot(ctx, q, opener)
		if err != nil {
			return err
		}
		defer clear(rootRaw)
		switch again, existing, err := openRoot(ctx, q, added); {
		case err == nil:
			clear(again)
			return &AlreadyEnrolledError{Existing: existing}
		case !errors.Is(err, ErrFactorNotEnrolled):
			return err
		}
		if out, err = addWrapping(ctx, q, rootRaw, added, FactorCustody, label); err != nil {
			return err
		}
		return logKeyAdded(ctx, q, by, out)
	})
	return out, err
}

// ReplaceRecoveryPhrase enrols a new recovery phrase and retires every earlier
// one, in one transaction.
func (s *Store) ReplaceRecoveryPhrase(ctx context.Context, opener, recovery *custody.Key) error {
	if recovery == nil {
		return errors.New("store: replace recovery phrase: no new phrase supplied")
	}
	return s.vaultTx(ctx, func(q *sqlcgen.Queries) error {
		rootRaw, by, err := openRoot(ctx, q, opener)
		if err != nil {
			return err
		}
		defer clear(rootRaw)
		old, err := q.ListKEKWrappings(ctx)
		if err != nil {
			return fmt.Errorf("store: list vault keys: %w", err)
		}
		added, err := addWrapping(ctx, q, rootRaw, recovery, FactorRecovery, "recovery phrase")
		if err != nil {
			return err
		}
		if err := logKeyAdded(ctx, q, by, added); err != nil {
			return err
		}
		for _, row := range old {
			if row.Kind != FactorRecovery || row.RetiredAt != nil {
				continue
			}
			if err := retire(ctx, q, by, row.ID); err != nil {
				return err
			}
		}
		return nil
	})
}

// RetireKey stops a custody key from opening the vault, and clears its wrapped
// copy of the root key, which cannot be undone. So first it proves, in the same
// transaction, that what remains works: opener and recovery must each open the
// root key, and the root key must open every data key.
//
// opener must be another enrolled key, which guarantees that a key somebody
// holds right now still works afterwards. recovery may be nil only if the vault
// has no recovery phrase; a caller that passes nil accepts that there is none.
//
// It reaches only the live database. An older copy still holds the wrapping, and
// the retired key still opens that copy (docs/decisions.md, 2026-12-22,
// point 9).
func (s *Store) RetireKey(ctx context.Context, opener, recovery *custody.Key, id string) error {
	// Postgres accepts several spellings of one id. Compare the canonical one, or
	// the check below that this is not the key in use could be walked past.
	parsed, err := uuid.Parse(id)
	if err != nil {
		return ErrNoSuchFactor
	}
	id = parsed.String()
	return s.vaultTx(ctx, func(q *sqlcgen.Queries) error {
		rootRaw, by, err := openRoot(ctx, q, opener)
		if err != nil {
			return err
		}
		defer clear(rootRaw)
		if by.ID == id {
			return ErrFactorInUse
		}
		rows, err := q.ListKEKWrappings(ctx)
		if err != nil {
			return fmt.Errorf("store: list vault keys: %w", err)
		}
		hasRecovery := false
		for _, row := range rows {
			switch {
			case row.RetiredAt != nil:
			case row.ID == id && row.Kind != FactorCustody:
				return ErrNotCustodyKey
			case row.Kind == FactorRecovery:
				hasRecovery = true
			}
		}
		if hasRecovery || recovery != nil {
			if err := proveRecovery(rows, recovery, rootRaw); err != nil {
				return err
			}
		}
		if err := proveDataKeys(ctx, q, rootRaw); err != nil {
			return err
		}
		return retire(ctx, q, by, id)
	})
}

func proveRecovery(rows []sqlcgen.KekWrapping, recovery *custody.Key, rootRaw []byte) error {
	if recovery == nil {
		return ErrRecoveryNotProven
	}
	raw, wrapping, ok := tryWrappings(rows, recovery)
	defer clear(raw)
	if !ok || wrapping.Kind != FactorRecovery || !bytes.Equal(raw, rootRaw) {
		return ErrRecoveryNotProven
	}
	return nil
}

func proveDataKeys(ctx context.Context, q *sqlcgen.Queries, rootRaw []byte) error {
	root, err := custody.NewKey(append([]byte(nil), rootRaw...))
	if err != nil {
		return err
	}
	defer root.Destroy()
	dataKeys, err := q.ListDataKeys(ctx)
	if err != nil {
		return fmt.Errorf("store: list data keys: %w", err)
	}
	present := map[string]bool{}
	for _, dk := range dataKeys {
		present[dk.Purpose] = true
		key, err := root.UnwrapAAD(dk.WrappedKey, dataKeyBinding(dk.Purpose))
		if err != nil {
			return fmt.Errorf("store: the %q data key does not open, so nothing was retired: %w", dk.Purpose, err)
		}
		key.Destroy()
	}
	for _, purpose := range dataKeyPurposes {
		if !present[purpose] {
			return fmt.Errorf("%w: %q, so nothing was retired; `vault upgrade` adds a key that is newer than the vault", ErrDataKeyMissing, purpose)
		}
	}
	return nil
}

func retire(ctx context.Context, q *sqlcgen.Queries, by KeyWrapping, id string) error {
	n, err := q.RetireKEKWrapping(ctx, id)
	if err != nil {
		return fmt.Errorf("store: retire vault key: %w", err)
	}
	if n == 0 {
		return ErrNoSuchFactor
	}
	return logVaultEvent(ctx, q, "vault_key_retired", by.ID, map[string]string{"retired": id})
}
