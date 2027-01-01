package store

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/abradner/chuvar/backend/internal/custody"
	"github.com/abradner/chuvar/backend/internal/db"
)

// stolenVault is a vault whose custody key and phrase someone has, together with a
// copy of its key tables.
type stolenVault struct {
	pool              *pgxpool.Pool
	owner             *Store // no data keys, like the vault command's
	custodyKey        *custody.Key
	recovery          *custody.Key
	before            *Store // what a running apiserver holds
	deviceA, deviceB  string
	wrappings, stored map[string][]byte
}

func newStolenVault(t *testing.T, rows int) stolenVault {
	t.Helper()
	service, pool := emptyVault(t)
	ctx := context.Background()
	v := stolenVault{pool: pool, owner: New(service.pool), custodyKey: testSecretKey(t), recovery: testSecretKey(t)}
	initVault(t, v.owner, v.custodyKey, v.recovery)
	v.before = unlocked(t, service.pool, v.custodyKey)
	a, err := v.before.CreateReviewerToken(ctx, "a", "token-a", totpSecretA, AuthenticatedReviewer{Label: "test"})
	require.NoError(t, err)
	b, err := v.before.CreateReviewerToken(ctx, "b", "token-b", totpSecretB, AuthenticatedReviewer{Label: "test"})
	require.NoError(t, err)
	require.NoError(t, v.before.RevokeReviewerToken(ctx, b.ID, AuthenticatedReviewer{Label: "test"}))
	v.deviceA, v.deviceB = a.ID, b.ID
	addRows(t, v.before, rows)
	v.wrappings = keyRows(t, pool, `SELECT id::text || '/' || kind, wrapped_key FROM kek_wrappings WHERE wrapped_key IS NOT NULL`)
	v.stored = keyRows(t, pool, `SELECT purpose, wrapped_key FROM data_keys`)
	return v
}

func keyRows(t *testing.T, pool *pgxpool.Pool, query string) map[string][]byte {
	t.Helper()
	rows, err := pool.Query(context.Background(), query)
	require.NoError(t, err)
	out := map[string][]byte{}
	for rows.Next() {
		var name string
		var key []byte
		require.NoError(t, rows.Scan(&name, &key))
		out[name] = key
	}
	require.NoError(t, rows.Err())
	return out
}

// sealedValues returns every value of every sealed column there is, by asking the
// database for the columns, so that one added later is not forgotten.
func sealedValues(t *testing.T, pool *pgxpool.Pool) map[custody.Binding][]byte {
	t.Helper()
	ctx := context.Background()
	columns, err := pool.Query(ctx, `SELECT table_name, column_name FROM information_schema.columns
		WHERE table_schema = 'public' AND data_type = 'bytea' AND column_name LIKE '%\_enc'`)
	require.NoError(t, err)
	var all []sealedColumn
	for columns.Next() {
		var c sealedColumn
		require.NoError(t, columns.Scan(&c.table, &c.column))
		all = append(all, c)
	}
	require.NoError(t, columns.Err())
	require.GreaterOrEqual(t, len(all), 6)
	out := map[custody.Binding][]byte{}
	for _, c := range all {
		values := keyRows(t, pool, `SELECT id::text, `+c.column+` FROM `+c.table+` WHERE `+c.column+` IS NOT NULL`)
		require.NotEmpty(t, values, "nothing in %s.%s, so this test would not notice if replacing the keys lost it", c.table, c.column)
		for id, value := range values {
			out[c.binding(id)] = value
		}
	}
	return out
}

func ignoreProgress(int) {}

func (v stolenVault) replace(t *testing.T) (NewFactors, Replacement) {
	t.Helper()
	with := NewFactors{Custody: testSecretKey(t), Label: "new", Recovery: testSecretKey(t)}
	run, err := v.owner.replaceKeys(context.Background(), v.custodyKey, with, ignoreProgress, 3)
	require.NoError(t, err)
	return with, run
}

func TestReplaceKeys_SealsEverythingAgain(t *testing.T) {
	v := newStolenVault(t, 7)
	ctx := context.Background()
	readable, before := rowsAsText(t, v.pool, false), sealedValues(t, v.pool)

	var progress []int
	with := NewFactors{Custody: testSecretKey(t), Label: "new", Recovery: testSecretKey(t)}
	run, err := v.owner.replaceKeys(ctx, v.custodyKey, with, func(done int) { progress = append(progress, done) }, 3)
	require.NoError(t, err)
	n := run.Values
	require.Equal(t, len(before), n)
	require.IsIncreasing(t, append([]int{-1}, dedupe(progress)...))
	require.LessOrEqual(t, progress[len(progress)-1], 2*n)

	after := unlocked(t, v.pool, with.Custody)
	requireTOTP(t, after, v.deviceA, totpSecretA)
	report, err := after.SealOlderRows(ctx) // opens each value and compares it with the readable one
	require.NoError(t, err)
	require.Equal(t, SealReport{Checked: 21}, report)
	require.Equal(t, readable, rowsAsText(t, v.pool, false), "a readable column changed")

	stored := sealedValues(t, v.pool)
	require.Len(t, stored, len(before))
	for b, sealed := range stored {
		require.NotEqual(t, before[b], sealed, "%s.%s still has its old value", b.Table, b.Column)
		oldKey, newKey := v.before.keys.Vault, after.keys.Vault
		if b.Table == "reviewer_tokens" {
			oldKey, newKey = v.before.keys.Secrets, after.keys.Secrets
		}
		was, err := oldKey.OpenAAD(before[b], b)
		require.NoError(t, err)
		is, err := newKey.OpenAAD(sealed, b)
		require.NoError(t, err, "%s.%s", b.Table, b.Column)
		require.Equal(t, was, is, "%s.%s changed", b.Table, b.Column)
		_, err = oldKey.OpenAAD(sealed, b)
		require.Error(t, err, "the old data key still opens %s.%s", b.Table, b.Column)
	}
}

func dedupe(in []int) (out []int) {
	for _, n := range in {
		if len(out) == 0 || out[len(out)-1] != n {
			out = append(out, n)
		}
	}
	return out
}

// The thief has every key there was, opened from a copy, and now gets a new copy.
func TestReplaceKeys_NothingFromBeforeOpensAnything(t *testing.T) {
	v := newStolenVault(t, 1)
	var roots []*custody.Key
	for name, wrapped := range v.wrappings {
		factor := v.custodyKey
		if name[len(name)-len(FactorRecovery):] == FactorRecovery {
			factor = v.recovery
		}
		root, err := factor.UnwrapAAD(wrapped, custody.Binding{Table: "kek_wrappings", Column: "wrapped_key", RowID: name})
		require.NoError(t, err)
		defer root.Destroy()
		roots = append(roots, root)
	}
	require.Len(t, roots, 2)
	with, _ := v.replace(t)

	requireLockedOut(t, v.owner, v.custodyKey)
	requireLockedOut(t, v.owner, v.recovery)
	require.Len(t, activeWrappings(t, v.owner), 2)
	keyTables := keyRows(t, v.pool, `SELECT id::text || '/' || kind, wrapped_key FROM kek_wrappings WHERE wrapped_key IS NOT NULL
		UNION ALL SELECT purpose, wrapped_key FROM data_keys`)
	require.Len(t, keyTables, 4)
	for _, key := range append(roots, v.custodyKey, v.recovery, v.before.keys.Secrets.Key, v.before.keys.Vault.Key) {
		for name, wrapped := range keyTables {
			for _, table := range []string{"kek_wrappings", "data_keys"} {
				_, err := key.OpenAAD(wrapped, custody.Binding{Table: table, Column: "wrapped_key", RowID: name})
				require.Error(t, err, "an old key opens %s", name)
			}
		}
	}

	// Putting the old key rows back does not make them part of the new vault.
	for purpose, wrapped := range v.stored {
		_, err := v.pool.Exec(context.Background(), `UPDATE data_keys SET wrapped_key = $2 WHERE purpose = $1`, purpose, wrapped)
		require.NoError(t, err)
	}
	_, err := v.owner.Unlock(context.Background(), with.Custody)
	require.ErrorContains(t, err, "changed by something other than chuvar")
}

func TestReplaceKeys_BothNewFactorsOpenTheVault(t *testing.T) {
	v := newStolenVault(t, 1)
	with, _ := v.replace(t)
	for _, factor := range []*custody.Key{with.Custody, with.Recovery} {
		requireTOTP(t, unlocked(t, v.pool, factor), v.deviceA, totpSecretA)
	}
}

// Every write that seals something has to notice that its key is gone. What it
// sealed instead could not be opened by anyone.
func TestReplaceKeys_ARunningProcessCannotSealAnyMore(t *testing.T) {
	v := newStolenVault(t, 1)
	ctx := context.Background()
	scopes := []string{"home"}
	pending, _, err := v.before.ProposeDiff(ctx, "agent", "pending", scopes, nil, nil, nil)
	require.NoError(t, err)
	v.replace(t)
	_, err = v.pool.Exec(ctx, `UPDATE facts SET content_enc = NULL, summary_enc = NULL, embedding_enc = NULL`)
	require.NoError(t, err)
	count := func() (n int) {
		require.NoError(t, v.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM facts) + (SELECT count(*) FROM staged_diffs)
			+ (SELECT count(*) FROM grant_requests) + (SELECT count(*) FROM reviewer_tokens)`).Scan(&n))
		return n
	}
	rows := count()

	for name, write := range map[string]func() error{
		"propose": func() error {
			_, _, err := v.before.ProposeDiff(ctx, "agent", "x", scopes, nil, nil, nil)
			return err
		},
		"commit": func() error {
			_, err := v.before.CommitDiff(ctx, pending.ID, "reviewer", nil, "")
			return err
		},
		"request": func() error {
			_, err := v.before.RequestGrant(ctx, "agent", scopes, "", "facts", nil, "x")
			return err
		},
		"enrol": func() error {
			_, err := v.before.CreateReviewerToken(ctx, "c", "token-c", totpSecretA, AuthenticatedReviewer{Label: "test"})
			return err
		},
		"seal older rows": func() error {
			_, err := v.before.SealOlderRows(ctx)
			return err
		},
	} {
		require.ErrorIs(t, write(), ErrDataKeyReplaced, name)
	}
	require.Equal(t, rows, count(), "a refused write left a row")
}

// A write that has checked its key finishes before the key is replaced, and its
// value is sealed again with the rest.
func TestReplaceKeys_WaitsForAWriteInProgress(t *testing.T) {
	v := newStolenVault(t, 1)
	ctx := context.Background()
	tx, err := v.before.pool.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx) //nolint:errcheck // no-op if already committed
	q := v.before.q.WithTx(tx)
	sl, err := v.before.sealer(ctx, q, DataKeyPurposeVault)
	require.NoError(t, err)

	with := NewFactors{Custody: testSecretKey(t), Label: "new", Recovery: testSecretKey(t)}
	done := make(chan error, 1)
	go func() {
		_, err := v.owner.ReplaceKeys(ctx, v.custodyKey, with, ignoreProgress)
		done <- err
	}()
	requireWaiting(t, v.pool, "", "LockDataKeys")

	id := insertLateRequest(t, tx, sl)
	require.NoError(t, tx.Commit(ctx))
	require.NoError(t, <-done)

	after := unlocked(t, v.pool, with.Custody)
	got, err := after.open(sealedJustification, id, storedBytes(t, v.pool, sealedJustification, id))
	require.NoError(t, err)
	require.Equal(t, "late", string(got))
}

// Each write has to hold its data key from the check until it commits. If it let go,
// the value it stores afterwards would be missed, and nobody could open it.
func TestReplaceKeys_WaitsForEveryKindOfWrite(t *testing.T) {
	scopes := []string{"home"}
	for name, tt := range map[string]struct {
		pauseOn string
		write   func(context.Context, *Store) error
	}{
		"propose": {"INSERT ON staged_diffs", func(ctx context.Context, s *Store) error {
			_, _, err := s.ProposeDiff(ctx, "agent", "late", scopes, nil, nil, nil)
			return err
		}},
		"commit": {"INSERT ON facts", func(ctx context.Context, s *Store) error {
			diffs, _, err := s.ListStagedDiffsPage(ctx, DiffPending, 1, nil)
			if err != nil {
				return err
			}
			_, err = s.CommitDiff(ctx, diffs[0].ID, "reviewer", nil, "late")
			return err
		}},
		"request": {"INSERT ON grant_requests", func(ctx context.Context, s *Store) error {
			_, err := s.RequestGrant(ctx, "agent", scopes, "", "facts", nil, "late")
			return err
		}},
		"enrol": {"INSERT ON reviewer_tokens", func(ctx context.Context, s *Store) error {
			_, err := s.CreateReviewerToken(ctx, "late", "token-late", totpSecretA, AuthenticatedReviewer{Label: "test"})
			return err
		}},
		"seal older rows": {"UPDATE ON grant_requests", func(ctx context.Context, s *Store) error {
			_, err := s.SealOlderRows(ctx)
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			v := newStolenVault(t, 1)
			ctx := context.Background()
			_, _, err := v.before.ProposeDiff(ctx, "agent", "pending", scopes, nil, nil, nil)
			require.NoError(t, err)
			if name == "seal older rows" {
				_, err = v.pool.Exec(ctx, `UPDATE grant_requests SET justification_enc = NULL`)
				require.NoError(t, err)
			}
			// The write stops at its own statement until the test lets go of the lock.
			_, err = v.pool.Exec(ctx, `CREATE FUNCTION pause() RETURNS trigger LANGUAGE plpgsql AS
				$$ BEGIN PERFORM pg_advisory_xact_lock_shared(166); RETURN NEW; END $$;
				CREATE TRIGGER pause BEFORE `+tt.pauseOn+` FOR EACH ROW EXECUTE FUNCTION pause()`)
			require.NoError(t, err)
			drop := func() {
				_, err := v.pool.Exec(ctx, `DROP FUNCTION IF EXISTS pause CASCADE`)
				require.NoError(t, err)
			}
			t.Cleanup(drop)
			holder, err := v.pool.Begin(ctx)
			require.NoError(t, err)
			defer holder.Rollback(ctx) //nolint:errcheck // no-op if already committed
			_, err = holder.Exec(ctx, `SELECT pg_advisory_xact_lock(166)`)
			require.NoError(t, err)

			wrote, replaced := make(chan error, 1), make(chan error, 1)
			go func() { wrote <- tt.write(ctx, v.before) }()
			requireWaiting(t, v.pool, "advisory", "")
			with := NewFactors{Custody: testSecretKey(t), Label: "new", Recovery: testSecretKey(t)}
			go func() {
				_, err := v.owner.ReplaceKeys(ctx, v.custodyKey, with, ignoreProgress)
				replaced <- err
			}()
			requireWaiting(t, v.pool, "", "LockDataKeys")
			require.NoError(t, holder.Commit(ctx))
			require.NoError(t, <-wrote)
			require.NoError(t, <-replaced)

			after := unlocked(t, v.pool, with.Custody)
			for b, sealed := range sealedValues(t, v.pool) {
				key := after.keys.Vault
				if b.Table == "reviewer_tokens" {
					key = after.keys.Secrets
				}
				_, err := key.OpenAAD(sealed, b)
				require.NoError(t, err, "%s.%s was missed", b.Table, b.Column)
			}
		})
	}
}

// Approving takes the data key before the proposal's row. The other way round, it
// and ReplaceKeys could each hold what the other waits for.
func TestCommitDiff_TakesTheDataKeyFirst(t *testing.T) {
	v := newStolenVault(t, 1)
	ctx := context.Background()
	pending, _, err := v.before.ProposeDiff(ctx, "agent", "pending", []string{"home"}, nil, nil, nil)
	require.NoError(t, err)
	tx, err := v.pool.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx) //nolint:errcheck // no-op if already committed
	_, err = tx.Exec(ctx, `SELECT 1 FROM data_keys FOR UPDATE`)
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() {
		_, err := v.before.CommitDiff(ctx, pending.ID, "reviewer", nil, "")
		done <- err
	}()
	requireWaiting(t, v.pool, "", "HoldDataKey")
	_, err = tx.Exec(ctx, `SELECT 1 FROM staged_diffs WHERE id = $1 FOR UPDATE NOWAIT`, pending.ID)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(ctx))
	require.NoError(t, <-done)
}

// Under REPEATABLE READ the replacement would not see a write it had waited for.
func TestReplaceKeys_WhateverTheDefaultIsolation(t *testing.T) {
	v := newStolenVault(t, 1)
	ctx := context.Background()
	u, err := db.ParseAddress(os.Getenv("DATABASE_URL"))
	require.NoError(t, err)
	settings := u.Query()
	settings.Set("default_transaction_isolation", "repeatable read")
	u.RawQuery = strings.ReplaceAll(settings.Encode(), "+", "%20")
	pool, err := db.Open(ctx, u.String())
	require.NoError(t, err)
	defer pool.Close()
	var isolation string
	require.NoError(t, pool.QueryRow(ctx, `SHOW transaction_isolation`).Scan(&isolation))
	require.Equal(t, "repeatable read", isolation)

	tx, err := v.before.pool.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx) //nolint:errcheck // no-op if already committed
	sl, err := v.before.sealer(ctx, v.before.q.WithTx(tx), DataKeyPurposeVault)
	require.NoError(t, err)
	with := NewFactors{Custody: testSecretKey(t), Label: "new", Recovery: testSecretKey(t)}
	done := make(chan error, 1)
	go func() {
		_, err := New(pool).ReplaceKeys(ctx, v.custodyKey, with, ignoreProgress)
		done <- err
	}()
	requireWaiting(t, v.pool, "", "LockDataKeys")
	id := insertLateRequest(t, tx, sl)
	require.NoError(t, tx.Commit(ctx))
	require.NoError(t, <-done)
	_, err = unlocked(t, v.pool, with.Custody).open(sealedJustification, id, storedBytes(t, v.pool, sealedJustification, id))
	require.NoError(t, err)
}

func insertLateRequest(t *testing.T, tx pgx.Tx, sl sealer) string {
	t.Helper()
	id, err := newRowID()
	require.NoError(t, err)
	sealed, err := sl.seal(sealedJustification, id, []byte("late"))
	require.NoError(t, err)
	_, err = tx.Exec(context.Background(), `INSERT INTO grant_requests (id, subject, requested_scopes, justification, justification_enc, depth, kind)
		VALUES ($1, 'agent', '{home}', 'late', $2, 'facts', 'memory')`, id, sealed)
	require.NoError(t, err)
	return id
}

// A vault that has been through this before has retired keys in it.
func TestReplaceKeys_Twice(t *testing.T) {
	v := newStolenVault(t, 1)
	first, _ := v.replace(t)
	v.custodyKey = first.Custody
	second, _ := v.replace(t)
	requireTOTP(t, unlocked(t, v.pool, second.Custody), v.deviceA, totpSecretA)
	requireLockedOut(t, v.owner, first.Custody)
}

// requireWaiting waits until something waits for a lock of the given kind ("" for
// any), in a statement that contains query.
func requireWaiting(t *testing.T, pool *pgxpool.Pool, kind, query string) {
	t.Helper()
	require.Eventually(t, func() bool {
		var waiting bool
		err := pool.QueryRow(context.Background(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE datname = current_database() AND pid <> pg_backend_pid() AND wait_event_type = 'Lock'
			AND ($1 = '' OR wait_event = $1) AND query LIKE '%' || $2 || '%')`, kind, query).Scan(&waiting)
		return err == nil && waiting
	}, 5*time.Second, 20*time.Millisecond, "nothing waits for a lock: %s %s", kind, query)
}

func TestReplaceKeys_GivesUpWaitingForAWrite(t *testing.T) {
	v := newStolenVault(t, 1)
	ctx := context.Background()
	defer func(d time.Duration) { vaultLockTimeout = d }(vaultLockTimeout)
	vaultLockTimeout = 100 * time.Millisecond
	tx, err := v.before.pool.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx) //nolint:errcheck // always rolled back
	_, err = v.before.sealer(ctx, v.before.q.WithTx(tx), DataKeyPurposeVault)
	require.NoError(t, err)
	_, err = v.owner.ReplaceKeys(ctx, v.custodyKey, NewFactors{Custody: testSecretKey(t), Recovery: testSecretKey(t)}, ignoreProgress)
	require.ErrorIs(t, err, ErrVaultBusy)
}

// Whatever stops it, the vault is as it was: the old keys work, the new ones do not.
func TestReplaceKeys_FailureChangesNothing(t *testing.T) {
	damage := func(c sealedColumn) func(*testing.T, stolenVault) {
		return func(t *testing.T, v stolenVault) {
			_, err := v.pool.Exec(context.Background(), `UPDATE `+c.table+` SET `+c.column+` = set_byte(`+c.column+`, 20, get_byte(`+c.column+`, 20) # 1)
				WHERE id = (SELECT max(id::text)::uuid FROM `+c.table+` WHERE `+c.column+` IS NOT NULL)`)
			require.NoError(t, err)
		}
	}
	for name, tt := range map[string]struct {
		arrange func(*testing.T, stolenVault)
		with    func(*testing.T, stolenVault) NewFactors
		opener  func(*testing.T, stolenVault) *custody.Key
		stopAt  int
		want    string
	}{
		"damaged fact":          {arrange: damage(sealedFactContent), want: "facts.content_enc of row"},
		"damaged summary":       {arrange: damage(sealedFactSummary), want: "facts.summary_enc of row"},
		"damaged embedding":     {arrange: damage(sealedFactEmbedding), want: "facts.embedding_enc of row"},
		"damaged proposal":      {arrange: damage(sealedDiffContent), want: "staged_diffs.content_enc of row"},
		"damaged justification": {arrange: damage(sealedJustification), want: "grant_requests.justification_enc of row"},
		"damaged device secret": {arrange: damage(sealedColumn{"reviewer_tokens", "totp_secret_enc"}), want: "reviewer_tokens.totp_secret_enc of row"},
		"data key missing": {want: "vault upgrade", arrange: func(t *testing.T, v stolenVault) {
			_, err := v.pool.Exec(context.Background(), `DELETE FROM data_keys WHERE purpose = 'vault'`)
			require.NoError(t, err)
		}},
		"not enrolled":              {want: ErrFactorNotEnrolled.Error(), opener: func(t *testing.T, _ stolenVault) *custody.Key { return testSecretKey(t) }},
		"stopped while sealing":     {stopAt: 5, want: context.Canceled.Error()},
		"stopped while reading it":  {stopAt: 40, want: context.Canceled.Error()},
		"new key is the stolen one": {want: "already enrolled", with: func(_ *testing.T, v stolenVault) NewFactors { return NewFactors{Custody: v.custodyKey} }},
		"new phrase is the stolen one": {want: "already enrolled", with: func(t *testing.T, v stolenVault) NewFactors {
			return NewFactors{Custody: testSecretKey(t), Recovery: v.recovery}
		}},
		"phrase without a new one": {want: ErrPhraseNeedsNew.Error(), with: func(t *testing.T, _ stolenVault) NewFactors {
			return NewFactors{Custody: testSecretKey(t)}
		}},
		"no new key": {want: "no new custody key", with: func(*testing.T, stolenVault) NewFactors { return NewFactors{} }},
	} {
		t.Run(name, func(t *testing.T) {
			v := newStolenVault(t, 7)
			if tt.arrange != nil {
				tt.arrange(t, v)
			}
			with, opener := NewFactors{Custody: testSecretKey(t), Recovery: testSecretKey(t)}, v.custodyKey
			if tt.with != nil {
				with = tt.with(t, v)
			}
			if tt.opener != nil {
				opener = tt.opener(t, v)
			}
			state := `SELECT 'w' || id, wrapped_key FROM kek_wrappings UNION ALL SELECT purpose || id, wrapped_key FROM data_keys`
			keys, values := keyRows(t, v.pool, state), sealedValues(t, v.pool)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			_, err := v.owner.replaceKeys(ctx, opener, with, func(done int) {
				if tt.stopAt > 0 && done >= tt.stopAt {
					cancel()
				}
			}, 3)
			require.ErrorContains(t, err, tt.want)
			require.Equal(t, keys, keyRows(t, v.pool, state))
			require.Equal(t, values, sealedValues(t, v.pool))
		})
	}
}

// The last check has to notice a value that did not survive, whatever the cause.
func TestReplaceKeys_ReadsBackWhatWasStored(t *testing.T) {
	const flip = `UPDATE kek_wrappings SET wrapped_key = set_byte(wrapped_key, 20, get_byte(wrapped_key, 20) # 1) WHERE id = NEW.id`
	for name, tt := range map[string]struct{ when, do string }{
		"value changed":    {`BEFORE UPDATE ON grant_requests`, `NEW.justification_enc := set_byte(NEW.justification_enc, 20, get_byte(NEW.justification_enc, 20) # 1)`},
		"value dropped":    {`BEFORE UPDATE ON grant_requests`, `NEW.justification_enc := NULL`},
		"row not updated":  {`BEFORE UPDATE ON grant_requests`, `RETURN NULL`},
		"data key wrong":   {`BEFORE UPDATE ON data_keys`, `NEW.wrapped_key := set_byte(NEW.wrapped_key, 20, get_byte(NEW.wrapped_key, 20) # 1)`},
		"custody key lost": {`AFTER INSERT ON kek_wrappings`, `IF NEW.kind = 'custody' THEN ` + flip + `; END IF`},
		"phrase lost":      {`AFTER INSERT ON kek_wrappings`, `IF NEW.kind = 'recovery' THEN ` + flip + `; END IF`},
	} {
		t.Run(name, func(t *testing.T) {
			v := newStolenVault(t, 2)
			ctx := context.Background()
			_, err := v.pool.Exec(ctx, `CREATE FUNCTION tamper() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN `+tt.do+`; RETURN NEW; END $$;
				CREATE TRIGGER tamper `+tt.when+` FOR EACH ROW EXECUTE FUNCTION tamper()`)
			require.NoError(t, err)
			t.Cleanup(func() {
				_, err := v.pool.Exec(ctx, `DROP FUNCTION tamper CASCADE`)
				require.NoError(t, err)
			})
			_, err = v.owner.ReplaceKeys(ctx, v.custodyKey, NewFactors{Custody: testSecretKey(t), Recovery: testSecretKey(t)}, ignoreProgress)
			require.ErrorContains(t, err, "nothing was changed")
			requireTOTP(t, unlocked(t, v.pool, v.custodyKey), v.deviceA, totpSecretA)
		})
	}
}

// The connection can be gone while the database still works on the commit.
func TestReplacementSaved_WaitsForTheRunToEnd(t *testing.T) {
	v := newStolenVault(t, 1)
	ctx := context.Background()
	tx, err := v.pool.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx) //nolint:errcheck // no-op if already committed
	_, err = tx.Exec(ctx, `LOCK TABLE kek_wrappings IN SHARE ROW EXCLUSIVE MODE`)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `INSERT INTO audit_log (event_type, subject, detail) VALUES ('vault_keys_replaced', 'x', '{"custody_key": "mine"}')`)
	require.NoError(t, err)
	type answer struct {
		saved bool
		err   error
	}
	got := make(chan answer, 1)
	go func() {
		saved, err := v.owner.ReplacementSaved(ctx, Replacement{CustodyKey: "mine"})
		got <- answer{saved, err}
	}()
	requireWaiting(t, v.pool, "", "kek_wrappings")
	require.NoError(t, tx.Commit(ctx))
	require.Equal(t, answer{saved: true}, <-got)

	saved, err := v.owner.ReplacementSaved(ctx, Replacement{CustodyKey: "another"})
	require.NoError(t, err)
	require.False(t, saved)
}

func TestReplaceKeys_IsAudited(t *testing.T) {
	v := newStolenVault(t, 1)
	old := activeWrappings(t, v.owner)
	_, run := v.replace(t)
	events := keyRows(t, v.pool, `SELECT event_type || ' ' || count(*), convert_to(min(subject), 'UTF8') FROM audit_log
		WHERE event_type LIKE 'vault_key%' GROUP BY event_type`)
	actor := []byte("vault-key:" + old[0].ID)
	if old[0].Kind != FactorCustody {
		actor = []byte("vault-key:" + old[1].ID)
	}
	require.Equal(t, map[string][]byte{"vault_keys_replaced 1": actor, "vault_key_added 3": actor, "vault_key_retired 2": actor}, events)
	var detail string
	require.NoError(t, v.pool.QueryRow(context.Background(), `SELECT detail->>'values' FROM audit_log WHERE event_type = 'vault_keys_replaced'`).Scan(&detail))
	require.Equal(t, strconv.Itoa(run.Values), detail)
}
