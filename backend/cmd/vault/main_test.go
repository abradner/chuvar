package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/abradner/chuvar/backend/internal/custody"
	"github.com/abradner/chuvar/backend/internal/db"
	"github.com/abradner/chuvar/backend/internal/store"
)

var phrasePattern = regexp.MustCompile(`([A-Z2-7]{4}-){8}[A-Z2-7]{4}`)

// session is an operator at a terminal. Each command gets a fresh output, and
// asked questions are answered by answer.
type session struct {
	app
	t      *testing.T
	out    *bytes.Buffer
	answer func(shown string) string
	dir    string
}

func newSession(t *testing.T, st *store.Store) *session {
	t.Helper()
	for _, prefix := range []string{custody.MasterKeyPrefix, custody.NewMasterKeyPrefix} {
		for _, name := range []string{"BACKEND", "FILE", "KEY_FILE", "CREATE", "PASSPHRASE_FILE", "1PASSWORD_REFERENCE"} {
			t.Setenv(prefix+"_"+name, "")
		}
		t.Setenv(prefix+"_BACKEND", "file")
	}
	t.Setenv(custody.MasterKeyPrefix+"_ALLOW_UNSEALED", "1")

	s := &session{t: t, out: &bytes.Buffer{}, dir: t.TempDir()}
	// By default the operator copies down exactly what is shown.
	s.answer = func(shown string) string { return shown }
	s.app = app{st: st, out: s.out, terminal: true, ask: func(string) (string, error) {
		return s.answer(phrasePattern.FindString(s.out.String())), nil
	}}
	return s
}

func (s *session) run(args ...string) (string, error) {
	s.t.Helper()
	s.out.Reset()
	err := s.dispatch(context.Background(), args[0], args[1:])
	return s.out.String(), err
}

func (s *session) mustRun(args ...string) string {
	s.t.Helper()
	out, err := s.run(args...)
	require.NoError(s.t, err, "vault %s", strings.Join(args, " "))
	return out
}

func (s *session) useKey(prefix, name string, create bool) string {
	s.t.Helper()
	path := filepath.Join(s.dir, name)
	s.t.Setenv(prefix+"_FILE", path)
	s.t.Setenv(prefix+"_CREATE", map[bool]string{true: "1"}[create])
	return path
}

// opens reports whether the key the settings describe now opens the vault.
func (s *session) opens() error {
	s.t.Helper()
	key, _, err := openCustodyKey(context.Background(), custody.MasterKeyPrefix, true)
	require.NoError(s.t, err)
	defer key.Destroy()
	keys, err := s.st.Unlock(context.Background(), key)
	keys.Destroy()
	return err
}

func testStore(t *testing.T) (*store.Store, *pgxpool.Pool) {
	t.Helper()
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set; skipping vault integration tests")
	}
	require.NoError(t, db.Migrate(url))
	ctx := context.Background()
	pool, err := db.Open(ctx, url)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	clearKeys := func() {
		_, err := pool.Exec(ctx, `TRUNCATE kek_wrappings, data_keys, reviewer_tokens, facts, staged_diffs, grant_requests CASCADE`)
		require.NoError(t, err)
	}
	clearKeys()
	t.Cleanup(clearKeys)
	return store.New(pool), pool
}

func activeIDs(t *testing.T, st *store.Store, kind string) []string {
	t.Helper()
	all, err := st.ListKeyWrappings(context.Background())
	require.NoError(t, err)
	var ids []string
	for _, w := range all {
		if w.RetiredAt == nil && w.Kind == kind {
			ids = append(ids, w.ID)
		}
	}
	return ids
}

func TestInit_ThenReplaceTheCustodyKey(t *testing.T) {
	st, _ := testStore(t)
	s := newSession(t, st)
	s.useKey(custody.MasterKeyPrefix, "old.key", true)
	phrase := phrasePattern.FindString(s.mustRun("init"))
	require.NoError(t, s.opens())
	oldID := activeIDs(t, st, store.FactorCustody)[0]

	s.useKey(custody.MasterKeyPrefix, "old.key", false)
	s.useKey(custody.NewMasterKeyPrefix, "new.key", true)
	require.Contains(t, s.mustRun("add-key"), "vault retire "+oldID)
	// Run again, as after an interruption: same answer, no third key.
	require.Contains(t, s.mustRun("add-key"), "vault retire "+oldID)
	require.Len(t, activeIDs(t, st, store.FactorCustody), 2)

	_, err := s.run("retire", oldID)
	require.ErrorIs(t, err, store.ErrFactorInUse, "retired the key still configured")

	s.useKey(custody.MasterKeyPrefix, "new.key", false)
	s.answer = func(string) string { return "not the phrase" }
	_, err = s.run("retire", oldID)
	require.ErrorContains(t, err, "nothing was retired")
	require.Len(t, activeIDs(t, st, store.FactorCustody), 2)

	s.answer = func(string) string { return phrase }
	retired := s.mustRun("retire", oldID)
	require.Contains(t, retired, "Retire any you do not recognise")
	require.Contains(t, retired, "go run ./cmd/migrate")
	require.Contains(t, retired, activeIDs(t, st, store.FactorCustody)[0])
	require.NoError(t, s.opens())
	s.useKey(custody.MasterKeyPrefix, "old.key", false)
	require.ErrorIs(t, s.opens(), store.ErrFactorNotEnrolled)
	require.Regexp(t, oldID+`.*retired`, s.mustRun("status"))
}

func TestRecover_WithTheShownPhrase(t *testing.T) {
	st, _ := testStore(t)
	s := newSession(t, st)
	s.useKey(custody.MasterKeyPrefix, "lost.key", true)
	phrase := phrasePattern.FindString(s.mustRun("init"))
	require.NotEmpty(t, phrase)

	// The key is gone; a new one takes its place.
	replacement := s.useKey(custody.MasterKeyPrefix, "replacement.key", true)

	wrong, err := custody.NewRecoveryPhrase()
	require.NoError(t, err)
	s.answer = func(string) string { return wrong }
	_, err = s.run("recover")
	require.ErrorContains(t, err, "does not open this vault")
	require.NoFileExists(t, replacement, "a wrong phrase left a new key behind")

	s.answer = func(string) string { return strings.ToLower(phrase) }
	out := s.mustRun("recover")
	theft, otherwise, found := strings.Cut(out, "Otherwise:")
	require.True(t, found)
	require.Contains(t, theft, "do not start apiserver. Go on with\n\"If a key was stolen\"")
	require.Contains(t, otherwise, "start apiserver")
	require.NoError(t, s.opens())
	require.Contains(t, s.mustRun("recover"), "The recovery phrase works")
}

func TestNewRecoveryPhrase_ReplacesTheOldOne(t *testing.T) {
	st, _ := testStore(t)
	s := newSession(t, st)
	s.useKey(custody.MasterKeyPrefix, "master.key", true)
	first := phrasePattern.FindString(s.mustRun("init"))
	s.useKey(custody.MasterKeyPrefix, "master.key", false)
	out := s.mustRun("new-recovery-phrase")
	require.Contains(t, out, "go run ./cmd/migrate")
	second := phrasePattern.FindString(out)
	require.NotEqual(t, first, second)
	require.Len(t, activeIDs(t, st, store.FactorRecovery), 1)

	s.useKey(custody.MasterKeyPrefix, "other.key", true)
	s.answer = func(string) string { return first }
	_, err := s.run("recover")
	require.ErrorContains(t, err, "does not open this vault")
	s.answer = func(string) string { return second }
	s.mustRun("recover")
}

func TestInit_UnconfirmedPhraseChangesNothing(t *testing.T) {
	st, _ := testStore(t)
	s := newSession(t, st)
	s.useKey(custody.MasterKeyPrefix, "master.key", true)
	s.answer = func(string) string { return "not it" }
	_, err := s.run("init")
	require.ErrorContains(t, err, "nothing was changed")
	require.Empty(t, activeIDs(t, st, store.FactorCustody))

	// And the key file made on the way is picked up by the next attempt.
	s.answer = func(shown string) string { return shown }
	s.mustRun("init")
}

func TestInit_WithoutRecoveryPhraseSaysSo(t *testing.T) {
	st, _ := testStore(t)
	s := newSession(t, st)
	s.useKey(custody.MasterKeyPrefix, "master.key", true)
	require.Contains(t, s.mustRun("init", "-without-recovery-phrase"), "no recovery phrase")
	require.Contains(t, s.mustRun("status"), "no recovery phrase")
}

// On a database that already holds sealed data, a freshly made key would open
// nothing and be left where the right one belongs.
func TestInit_WillNotMakeAKeyForExistingData(t *testing.T) {
	st, pool := testStore(t)
	_, err := pool.Exec(context.Background(), `INSERT INTO data_keys (purpose, wrapped_key) VALUES ('secrets', '\x00')`)
	require.NoError(t, err)
	s := newSession(t, st)
	path := s.useKey(custody.MasterKeyPrefix, "master.key", true)
	_, err = s.run("init")
	require.ErrorContains(t, err, "already holds sealed data")
	require.NoFileExists(t, path)

	s.useKey(custody.MasterKeyPrefix, "master.key", false)
	_, err = s.run("init")
	require.ErrorIs(t, err, custody.ErrNoKeyFile)
	require.NotContains(t, err.Error(), "CREATE", "suggested making a key that would open nothing")
	require.NotContains(t, err.Error(), "vault recover", "no phrase can exist yet")
}

// The key that sealed the devices' secrets is gone. Making a custody key first
// would leave it where the right one belongs once data_keys is restored.
func TestInit_WillNotMakeAKeyWhenTheDataKeyIsLost(t *testing.T) {
	st, pool := testStore(t)
	_, err := pool.Exec(context.Background(), `INSERT INTO reviewer_tokens (label, token_hash, totp_secret_enc) VALUES ('a', 'x', '\x00')`)
	require.NoError(t, err)
	s := newSession(t, st)
	path := s.useKey(custody.MasterKeyPrefix, "master.key", true)
	out, err := s.run("init")
	require.ErrorIs(t, err, store.ErrDataKeyMissing)
	require.NotRegexp(t, phrasePattern, out)
	require.NoFileExists(t, path)
}

// The same for the key that sealed content.
func TestInit_WillNotMakeAKeyWhenTheContentKeyIsLost(t *testing.T) {
	st, pool := testStore(t)
	_, err := pool.Exec(context.Background(), `INSERT INTO staged_diffs (subject, content, content_enc, proposed_scopes) VALUES ('a', 'x', '\x00', '{home}')`)
	require.NoError(t, err)
	s := newSession(t, st)
	path := s.useKey(custody.MasterKeyPrefix, "master.key", true)
	out, err := s.run("init")
	require.ErrorIs(t, err, store.ErrDataKeyMissing)
	require.NotRegexp(t, phrasePattern, out)
	require.NoFileExists(t, path)
}

// A vault that an older version initialised has no key for content.
func TestUpgrade_AddsTheKeyAnOlderVaultLacks(t *testing.T) {
	st, pool := testStore(t)
	s := newSession(t, st)
	s.useKey(custody.MasterKeyPrefix, "master.key", true)
	s.mustRun("init")
	s.useKey(custody.MasterKeyPrefix, "master.key", false)
	require.Contains(t, s.mustRun("upgrade"), "already has every key")

	_, err := pool.Exec(context.Background(), `DELETE FROM data_keys WHERE purpose = $1`, store.DataKeyPurposeVault)
	require.NoError(t, err)
	require.ErrorContains(t, s.opens(), "vault upgrade")
	require.Contains(t, s.mustRun("upgrade"), "Added: vault.")
	require.NoError(t, s.opens())
}

func TestAddKey_RefusesTheKeyInUse(t *testing.T) {
	st, _ := testStore(t)
	s := newSession(t, st)
	s.useKey(custody.MasterKeyPrefix, "master.key", true)
	s.mustRun("init", "-without-recovery-phrase")
	s.useKey(custody.MasterKeyPrefix, "master.key", false)
	s.useKey(custody.NewMasterKeyPrefix, "master.key", false)
	_, err := s.run("add-key")
	require.ErrorContains(t, err, "is the key in use")
}

// The phrase must reach a person and nothing else.
func TestShowNewPhrase_OnlyOnATerminal(t *testing.T) {
	s := newSession(t, nil)
	s.terminal = false
	_, err := s.showNewPhrase(checkPhrases)
	require.ErrorContains(t, err, "only shown on a terminal")
	require.Empty(t, s.out.String())
}

func TestShowNewPhrase_MustBeTypedBack(t *testing.T) {
	t.Run("right at the third attempt", func(t *testing.T) {
		s := newSession(t, nil)
		tries := 0
		s.answer = func(shown string) string {
			if tries++; tries < 3 {
				return "wrong"
			}
			return strings.ReplaceAll(shown, "-", " ")
		}
		key, err := s.showNewPhrase(checkPhrases)
		require.NoError(t, err)
		key.Destroy()
	})
	t.Run("an empty line is one wrong try", func(t *testing.T) {
		s := newSession(t, nil)
		tries := 0
		s.ask = func(string) (string, error) {
			if tries++; tries == 1 {
				return "", custody.ErrNothingTyped
			}
			return phrasePattern.FindString(s.out.String()), nil
		}
		key, err := s.showNewPhrase(checkPhrases)
		require.NoError(t, err)
		key.Destroy()
	})
	t.Run("never right", func(t *testing.T) {
		s := newSession(t, nil)
		other, err := custody.NewRecoveryPhrase()
		require.NoError(t, err)
		s.answer = func(string) string { return other }
		_, err = s.showNewPhrase(checkPhrases)
		require.ErrorContains(t, err, "nothing was changed")
	})
	t.Run("no terminal to type on", func(t *testing.T) {
		s := newSession(t, nil)
		s.ask = func(string) (string, error) { return "", errors.New("no terminal") }
		_, err := s.showNewPhrase(checkPhrases)
		require.ErrorContains(t, err, "no terminal")
		require.ErrorContains(t, err, "throw it away")
	})
}

// After an error the operator holds a phrase and has to know whether to keep it.
// Being wrong in either direction loses the vault later.
func TestPhraseFate(t *testing.T) {
	st, _ := testStore(t)
	s := newSession(t, st)
	ctx := context.Background()
	cause := errors.New("connection lost")
	newKey := func() *custody.Key { return randomKey(t) }
	saved := newKey()
	require.NoError(t, st.InitVault(ctx, newKey(), "test", saved))

	require.ErrorContains(t, s.phraseFate(ctx, cause, saved), "WAS saved")
	require.ErrorContains(t, s.phraseFate(ctx, cause, newKey()), "NOT saved")
	require.ErrorIs(t, s.phraseFate(ctx, cause, saved), cause)
	require.Equal(t, cause, s.phraseFate(ctx, cause, nil))

	gone, err := db.Open(ctx, os.Getenv("DATABASE_URL"))
	require.NoError(t, err)
	gone.Close()
	s.st = store.New(gone)
	require.ErrorContains(t, s.phraseFate(ctx, cause, saved), "not known")
}

// The database saved the phrase, and then the line went quiet.
func TestSave_DoesNotWaitForeverForAnAnswer(t *testing.T) {
	st, _ := testStore(t)
	s := newSession(t, st)
	setSaveTimeout(t, 2*time.Second)
	phrase, err := custody.NewRecoveryPhrase()
	require.NoError(t, err)
	recovery, err := custody.RecoveryKey(phrase)
	require.NoError(t, err)
	defer recovery.Destroy()

	err = s.save(context.Background(), recovery, func(ctx context.Context) error {
		if err := st.InitVault(ctx, randomKey(t), "test", recovery); err != nil {
			return err
		}
		<-ctx.Done()
		return ctx.Err()
	})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.ErrorContains(t, err, "WAS saved")
}

// Both commands that show a phrase go through save.
func TestCommandsThatShowAPhraseHaveADeadline(t *testing.T) {
	st, _ := testStore(t)
	s := newSession(t, st)
	s.useKey(custody.MasterKeyPrefix, "master.key", true)
	normal := saveTimeout
	for _, command := range []string{"init", "new-recovery-phrase"} {
		s.answer = func(shown string) string {
			// Only saving runs out of time. The check afterwards gets its own.
			setSaveTimeout(t, time.Nanosecond)
			return shown
		}
		_, err := s.run(command)
		require.ErrorIs(t, err, context.DeadlineExceeded, command)
		require.ErrorContains(t, err, "Keep it AND any earlier one", command)

		s.answer = func(shown string) string { return shown }
		saveTimeout = normal
		if command == "init" {
			s.mustRun("init")
			s.useKey(custody.MasterKeyPrefix, "master.key", false)
		}
	}
}

// Someone retires the key in use while the new phrase is being typed back.
func TestNewRecoveryPhrase_SaysWhenTheShownPhraseIsVoid(t *testing.T) {
	st, pool := testStore(t)
	s := newSession(t, st)
	s.useKey(custody.MasterKeyPrefix, "master.key", true)
	first := phrasePattern.FindString(s.mustRun("init"))
	s.useKey(custody.MasterKeyPrefix, "master.key", false)
	s.answer = func(shown string) string {
		_, err := pool.Exec(context.Background(),
			`UPDATE kek_wrappings SET retired_at = now(), wrapped_key = NULL WHERE kind = 'custody'`)
		require.NoError(t, err)
		return shown
	}
	_, err := s.run("new-recovery-phrase")
	require.ErrorIs(t, err, store.ErrFactorNotEnrolled)
	require.ErrorContains(t, err, "NOT saved")

	s.answer = func(string) string { return first }
	s.useKey(custody.MasterKeyPrefix, "replacement.key", true)
	s.mustRun("recover")
}

// The key being retired may be the only spare, and that has to be said before it
// is gone.
func TestRetire_WithoutAPhraseMustBeAskedFor(t *testing.T) {
	st, pool := testStore(t)
	s := newSession(t, st)
	s.useKey(custody.MasterKeyPrefix, "old.key", true)
	s.mustRun("init")
	s.useKey(custody.MasterKeyPrefix, "old.key", false)
	s.useKey(custody.NewMasterKeyPrefix, "new.key", true)
	oldID := activeIDs(t, st, store.FactorCustody)[0]
	s.mustRun("add-key")
	s.useKey(custody.MasterKeyPrefix, "new.key", false)

	// The flag does not skip the proof while there is a phrase.
	s.answer = func(string) string { return "not the phrase" }
	_, err := s.run("retire", "-without-recovery-phrase", oldID)
	require.ErrorContains(t, err, "nothing was retired")

	// Someone who can write to the database hides the phrase.
	_, err = pool.Exec(context.Background(), `UPDATE kek_wrappings SET kind = 'custody' WHERE kind = 'recovery'`)
	require.NoError(t, err)
	_, err = s.run("retire", oldID)
	require.ErrorContains(t, err, "no recovery phrase in use")
	require.Contains(t, activeIDs(t, st, store.FactorCustody), oldID)

	s.mustRun("retire", "-without-recovery-phrase", oldID)
	require.NotContains(t, activeIDs(t, st, store.FactorCustody), oldID)
}

func setSaveTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	prev := saveTimeout
	t.Cleanup(func() { saveTimeout = prev })
	saveTimeout = d
}

func randomKey(t *testing.T) *custody.Key {
	t.Helper()
	raw, err := custody.GenerateKey()
	require.NoError(t, err)
	key, err := custody.NewKey(raw)
	require.NoError(t, err)
	t.Cleanup(key.Destroy)
	return key
}

// Someone else initialises the vault while the phrase is being typed back.
func TestInit_SaysWhenTheShownPhraseIsVoid(t *testing.T) {
	st, _ := testStore(t)
	s := newSession(t, st)
	s.useKey(custody.MasterKeyPrefix, "mine.key", true)
	s.answer = func(shown string) string {
		raw, err := custody.GenerateKey()
		require.NoError(t, err)
		other, err := custody.NewKey(raw)
		require.NoError(t, err)
		defer other.Destroy()
		require.NoError(t, st.InitVault(context.Background(), other, "other", nil))
		return shown
	}
	out, err := s.run("init")
	require.ErrorIs(t, err, store.ErrVaultInitialised)
	require.ErrorContains(t, err, "NOT saved")
	require.NotContains(t, out, phraseSaved)
}

// These commands need the key that already works. Making a new one would leave a
// useless key where the right one belongs.
func TestCommandsThatNeedTheCurrentKeyNeverMakeOne(t *testing.T) {
	st, _ := testStore(t)
	s := newSession(t, st)
	s.useKey(custody.MasterKeyPrefix, "real.key", true)
	s.mustRun("init")
	for _, args := range [][]string{{"add-key"}, {"retire", "x"}, {"new-recovery-phrase"}, {"upgrade"}, {"replace-keys"}} {
		t.Run(args[0], func(t *testing.T) {
			newPath := s.useKey(custody.NewMasterKeyPrefix, "new.key", true)
			path := s.useKey(custody.MasterKeyPrefix, "missing.key", true)
			_, err := s.run(args...)
			require.ErrorContains(t, err, "unset "+custody.MasterKeyPrefix+"_CREATE")
			require.NoFileExists(t, path)

			s.useKey(custody.MasterKeyPrefix, "missing.key", false)
			_, err = s.run(args...)
			require.ErrorIs(t, err, custody.ErrNoKeyFile)
			require.NotContains(t, err.Error(), "CREATE")

			// A key that exists but does not open this vault.
			raw, err := (&custody.FileBackend{Path: filepath.Join(s.dir, "wrong.key"), AllowCreate: true}).Unseal(context.Background())
			require.NoError(t, err)
			clear(raw)
			s.useKey(custody.MasterKeyPrefix, "wrong.key", false)
			out, err := s.run(args...)
			require.ErrorIs(t, err, store.ErrFactorNotEnrolled)
			require.Empty(t, phrasePattern.FindString(out), "showed a phrase that cannot be saved")
			require.NoFileExists(t, newPath)
		})
	}
}

// run, rather than dispatch: the checks that surround every command.
func TestRun_ChecksTheTerminalAndTheSchema(t *testing.T) {
	st, pool := testStore(t)
	s := newSession(t, st)
	s.useKey(custody.MasterKeyPrefix, "master.key", true)
	notATerminal, err := os.Create(filepath.Join(s.dir, "out"))
	require.NoError(t, err)
	prev := os.Stdout
	os.Stdout = notATerminal
	t.Cleanup(func() { os.Stdout = prev; notATerminal.Close() })

	require.ErrorContains(t, run([]string{"init"}), "only shown on a terminal")
	require.Empty(t, activeIDs(t, st, store.FactorCustody))

	ctx := context.Background()
	const empty = "chuvar_vault_empty_probe"
	_, err = pool.Exec(ctx, "DROP DATABASE IF EXISTS "+empty)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "CREATE DATABASE "+empty)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DROP DATABASE IF EXISTS "+empty+" WITH (FORCE)") })
	u, err := db.ParseAddress(os.Getenv("DATABASE_URL"))
	require.NoError(t, err)
	u.Path = "/" + empty
	t.Setenv("DATABASE_URL", u.String())
	require.ErrorContains(t, run([]string{"status"}), "migrat")
}

// In a child process, because hardening cannot be undone.
func TestRun_HardensTheProcessFirst(t *testing.T) {
	const childEnv = "CHUVAR_VAULT_TEST_HARDEN_CHILD"
	if os.Getenv(childEnv) == "1" {
		require.Error(t, run(nil))
		assertNonDumpable(t)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestRun_HardensTheProcessFirst$", "-test.v")
	cmd.Env = append(os.Environ(), childEnv+"=1")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
	require.Contains(t, string(out), "--- PASS")
	// Where the protection does not exist, the operator must be told.
	require.Equal(t, runtime.GOOS != "linux", strings.Contains(string(out), "this platform has no protection"), "%s", out)
}

func TestDispatch_RefusesWhatItDoesNotUnderstand(t *testing.T) {
	for _, args := range [][]string{
		{"rotate"}, {"retire"}, {"retire", "a", "b"}, {"status", "extra"},
		{"add-key", "-without-recovery-phrase"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			s := newSession(t, nil)
			_, err := s.run(args...)
			require.ErrorContains(t, err, "usage: vault")
		})
	}
}
