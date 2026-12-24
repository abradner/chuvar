package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/abradner/chuvar/backend/internal/custody"
	"github.com/abradner/chuvar/backend/internal/store"
)

// stolenKeySession has a vault with one proposal in it, and settings for a new key.
func stolenKeySession(t *testing.T) (s *session, pool *pgxpool.Pool, oldPhrase string) {
	t.Helper()
	st, pool := testStore(t)
	s = newSession(t, st)
	s.useKey(custody.MasterKeyPrefix, "old.key", true)
	oldPhrase = phrasePattern.FindString(s.mustRun("init"))
	s.useKey(custody.MasterKeyPrefix, "old.key", false)
	s.useKey(custody.NewMasterKeyPrefix, "new.key", true)
	key, _, err := openCustodyKey(context.Background(), custody.MasterKeyPrefix, false)
	require.NoError(t, err)
	defer key.Destroy()
	keys, err := st.Unlock(context.Background(), key)
	require.NoError(t, err)
	defer keys.Destroy()
	_, _, err = store.NewSealed(pool, keys).ProposeDiff(context.Background(), "agent", "x", []string{"home"}, nil, nil, nil)
	require.NoError(t, err)
	return s, pool, oldPhrase
}

func phraseOpens(t *testing.T, st *store.Store, phrase string) error {
	t.Helper()
	key, err := custody.RecoveryKey(phrase)
	require.NoError(t, err)
	defer key.Destroy()
	_, err = st.CheckFactor(context.Background(), key)
	return err
}

// asksWhoReplaced checks that a record of an earlier replacement is not stated as a fact,
// and that whoever is not sure is told to replace the keys again.
func asksWhoReplaced(t *testing.T, err error, step string) {
	t.Helper()
	require.ErrorContains(t, err, "The record proves nothing: anyone who had one of chuvar's database passwords")
	require.ErrorContains(t, err, "Did you yourself finish a replacement then")
	yes, unsure, found := strings.Cut(err.Error(), "No, or not sure: this may be")
	require.True(t, found)
	require.Contains(t, yes, "from step "+step+" of \"If a key was stolen\"")
	require.NotContains(t, yes, "-again")
	require.Contains(t, unsure, "that never opened this vault")
	require.Contains(t, unsure, "vault replace-keys -again")
	require.Contains(t, unsure, custody.NewMasterKeyPrefix+"_CREATE=1 if that key does not exist yet")
}

// Someone with apiserver's database password can add the record of a replacement that
// never happened, to have the stolen key kept.
func TestReplaceKeys_AFalseRecordIsNotBelieved(t *testing.T) {
	s, pool, _ := stolenKeySession(t)
	stolen := activeIDs(t, s.st, store.FactorCustody)[0]
	ctx := context.Background()
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx) //nolint:errcheck // no-op once committed
	_, err = tx.Exec(ctx, `SET LOCAL ROLE chuvar_app`)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `INSERT INTO audit_log (event_type, subject, detail)
		VALUES ('vault_keys_replaced', 'x', jsonb_build_object('custody_key', $1::text))`, stolen)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `UPDATE kek_wrappings SET created_at = '2026-01-02 03:04Z' WHERE id = $1`, stolen)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(ctx))

	_, err = s.run("replace-keys")
	require.ErrorContains(t, err, "nothing was changed")
	require.ErrorContains(t, err, "January 2026")
	asksWhoReplaced(t, err, "5")

	// The same with the settings swapped: the stolen key is described as the new one.
	s.useKey(custody.MasterKeyPrefix, "other.key", true)
	key, _, err := openCustodyKey(ctx, custody.MasterKeyPrefix, true)
	require.NoError(t, err)
	key.Destroy()
	s.useKey(custody.MasterKeyPrefix, "other.key", false)
	s.useKey(custody.NewMasterKeyPrefix, "old.key", false)
	_, err = s.run("replace-keys")
	require.ErrorContains(t, err, custody.NewMasterKeyPrefix+"_* does. A record in the database says")
	asksWhoReplaced(t, err, "4")

	// What it tells someone who is not sure to do puts the stolen key out.
	s.useKey(custody.MasterKeyPrefix, "old.key", false)
	s.useKey(custody.NewMasterKeyPrefix, "new.key", true)
	require.Contains(t, s.mustRun("replace-keys", "-again"), "Every key is replaced")
	require.ErrorIs(t, s.opens(), store.ErrFactorNotEnrolled)
}

// apiserver's role can also damage the locked keys. The way on is in the guide.
func TestReplaceKeys_DamagedKeysLeadToTheGuide(t *testing.T) {
	for damage, says := range map[string]string{
		`UPDATE kek_wrappings SET wrapped_key = NULL, retired_at = now()`:   "this key does not open the vault",
		`UPDATE data_keys SET wrapped_key = '\x00'`:                         "data key does not open",
		`INSERT INTO data_keys (purpose, wrapped_key) VALUES ('x', '\x00')`: "data key does not open",
	} {
		t.Run(damage, func(t *testing.T) {
			s, pool, _ := stolenKeySession(t)
			_, err := pool.Exec(context.Background(), damage)
			require.NoError(t, err)
			_, err = s.run("replace-keys")
			require.ErrorContains(t, err, says)
			require.ErrorContains(t, err, "see step 3 of \"If a key was stolen\"")
		})
	}
}

func TestReplaceKeys_LeavesOnlyTheNewKeys(t *testing.T) {
	s, _, oldPhrase := stolenKeySession(t)
	out := s.mustRun("replace-keys")
	require.Contains(t, out, "1 values are encrypted again")
	require.Contains(t, out, "Do not start apiserver or brokerd yet")
	require.Contains(t, out, `go on from step 5 of "If a key was stolen"`)
	// With these settings that would enrol the stolen key again.
	require.NotContains(t, out, "check them with `vault recover`")
	require.Contains(t, out, "run it again with the same options: it says which key works")

	require.ErrorIs(t, s.opens(), store.ErrFactorNotEnrolled, "the old key still works")
	require.ErrorIs(t, phraseOpens(t, s.st, oldPhrase), store.ErrFactorNotEnrolled)
	require.NoError(t, phraseOpens(t, s.st, phrasePattern.FindString(out)))
	require.Len(t, activeIDs(t, s.st, store.FactorCustody), 1)

	// Run again without moving the settings, as someone unsure would.
	out, err := s.run("replace-keys")
	require.ErrorContains(t, err, custody.NewMasterKeyPrefix+"_* does. A record in the database says")
	asksWhoReplaced(t, err, "4")
	require.Empty(t, phrasePattern.FindString(out))

	s.useKey(custody.MasterKeyPrefix, "new.key", false)
	require.NoError(t, s.opens())
	// And again after moving them, with the NEW_ ones still there.
	out, err = s.run("replace-keys")
	require.ErrorContains(t, err, custody.MasterKeyPrefix+"_* opens the vault")
	asksWhoReplaced(t, err, "5")
	require.ErrorContains(t, err, time.Now().Format("on 2 January 2006"))
	require.Empty(t, phrasePattern.FindString(out))
	// A key that was only added later did not replace anything.
	s.useKey(custody.NewMasterKeyPrefix, "later.key", true)
	s.mustRun("add-key")
	s.useKey(custody.MasterKeyPrefix, "old.key", false)
	_, err = s.run("replace-keys")
	require.ErrorContains(t, err, "the data keys were not replaced")
}

// After add-key and retire the new key is the only one that works too, but the thief's
// data keys are still in use.
func TestReplaceKeys_AnAddedKeyIsNoReplacement(t *testing.T) {
	s, _, oldPhrase := stolenKeySession(t)
	old := activeIDs(t, s.st, store.FactorCustody)[0]
	s.mustRun("add-key")
	s.useKey(custody.MasterKeyPrefix, "new.key", false)
	s.answer = func(string) string { return oldPhrase }
	s.mustRun("retire", old)
	s.useKey(custody.MasterKeyPrefix, "old.key", false)
	_, err := s.run("replace-keys")
	require.ErrorContains(t, err, "the data keys were not replaced")
	require.NotContains(t, err.Error(), "A record in the database")
	s.useKey(custody.MasterKeyPrefix, "new.key", false)
	s.useKey(custody.NewMasterKeyPrefix, "newer.key", true)
	s.answer = func(shown string) string { return shown }
	require.Contains(t, s.mustRun("replace-keys"), "Every key is replaced")
}

// Someone unsure runs it again. If the settings are swapped or half moved by then, the
// new key is the stolen one.
func TestReplaceKeys_ASecondRunDoesNotBringTheStolenKeyBack(t *testing.T) {
	s, _, _ := stolenKeySession(t)
	require.NotContains(t, s.mustRun("replace-keys"), "was there already")
	s.useKey(custody.MasterKeyPrefix, "new.key", false)
	s.useKey(custody.NewMasterKeyPrefix, "old.key", true)
	refused := func() {
		out, err := s.run("replace-keys")
		require.ErrorContains(t, err, "nothing was changed")
		require.ErrorContains(t, err, custody.MasterKeyPrefix+"_* opens the vault")
		asksWhoReplaced(t, err, "5")
		require.ErrorContains(t, err, "If a run with -again was cut off and this is not the key that you made for it, that run changed\nnothing")
		// The new key may be one that a cut-off run made, and opens nothing.
		require.NotContains(t, err.Error(), "Move the")
		require.Empty(t, phrasePattern.FindString(out))
		require.NoError(t, s.opens())
	}
	refused()
	t.Setenv(custody.NewMasterKeyPrefix+"_BACKEND", "") // moved, and gone
	refused()
	t.Setenv(custody.NewMasterKeyPrefix+"_BACKEND", "file")

	// After a second theft. That run is cut off first, and repeated without the option.
	s.useKey(custody.NewMasterKeyPrefix, "third.key", true)
	works := s.st
	s.st = store.New(breakingPool(t, false, nil))
	_, err := s.run("replace-keys", "-again")
	require.ErrorContains(t, err, "Run this again with the same options")
	s.st = works
	refused()
	require.NoError(t, os.Remove(s.useKey(custody.NewMasterKeyPrefix, "third.key", true)))
	require.NotContains(t, s.mustRun("replace-keys", "-again"), "was there already")
	require.ErrorIs(t, s.opens(), store.ErrFactorNotEnrolled)
	s.useKey(custody.MasterKeyPrefix, "third.key", false)
	require.NoError(t, s.opens())
	s.useKey(custody.NewMasterKeyPrefix, "old.key", true)
	require.Contains(t, s.mustRun("replace-keys", "-again"), "was there already. If it ever opened this vault, stop now")
}

func TestReplaceKeys_RefusesBeforeShowingAPhrase(t *testing.T) {
	s, _, oldPhrase := stolenKeySession(t)
	refused := func(want string, args ...string) {
		t.Helper()
		out, err := s.run(append([]string{"replace-keys"}, args...)...)
		require.ErrorContains(t, err, want)
		require.Empty(t, phrasePattern.FindString(out))
	}
	refused("Leave out -without-recovery-phrase", "-without-recovery-phrase")
	s.useKey(custody.NewMasterKeyPrefix, "old.key", false)
	refused("already opens the vault")
	s.useKey(custody.NewMasterKeyPrefix, "spare.key", true)
	s.mustRun("add-key")
	refused("already opens the vault")
	s.terminal = false
	s.useKey(custody.NewMasterKeyPrefix, "new.key", true)
	refused("only shown on a terminal")
	require.NoError(t, s.opens())
	require.NoError(t, phraseOpens(t, s.st, oldPhrase))
}

func TestReplaceKeys_WithoutAPhrase(t *testing.T) {
	st, _ := testStore(t)
	s := newSession(t, st)
	s.useKey(custody.MasterKeyPrefix, "old.key", true)
	s.mustRun("init", "-without-recovery-phrase")
	s.useKey(custody.MasterKeyPrefix, "old.key", false)
	s.useKey(custody.NewMasterKeyPrefix, "new.key", true)
	require.Contains(t, s.mustRun("replace-keys", "-without-recovery-phrase"), "There is no recovery phrase")
	s.useKey(custody.MasterKeyPrefix, "new.key", false)
	require.NoError(t, s.opens())
}

func TestReplaceKeys_AFailureSaysThatNothingChanged(t *testing.T) {
	s, pool, oldPhrase := stolenKeySession(t)
	_, err := pool.Exec(context.Background(), `UPDATE staged_diffs SET content_enc = '\x00'`)
	require.NoError(t, err)
	out, err := s.run("replace-keys")
	require.ErrorContains(t, err, "the key in use still opens the vault")
	require.NoError(t, s.opens())
	require.NoError(t, phraseOpens(t, s.st, oldPhrase))
	require.ErrorIs(t, phraseOpens(t, s.st, phrasePattern.FindString(out)), store.ErrFactorNotEnrolled)
}

func TestReplaceKeys_GivesUpWhenNothingMoves(t *testing.T) {
	s, pool, _ := stolenKeySession(t)
	defer func(d time.Duration) { replaceStall = d }(replaceStall)
	replaceStall = 200 * time.Millisecond
	tx, err := pool.Begin(context.Background())
	require.NoError(t, err)
	defer tx.Rollback(context.Background()) //nolint:errcheck // always rolled back
	_, err = tx.Exec(context.Background(), `SELECT 1 FROM staged_diffs FOR UPDATE`)
	require.NoError(t, err)
	_, err = s.run("replace-keys")
	require.ErrorIs(t, err, errStalled)
	require.ErrorContains(t, err, "this run changed nothing")
}

// It takes longer than replaceStall in all, but keeps moving.
func TestReplaceKeys_SlowIsNotStalled(t *testing.T) {
	s, pool, _ := stolenKeySession(t)
	ctx := context.Background()
	key, _, err := openCustodyKey(ctx, custody.MasterKeyPrefix, false)
	require.NoError(t, err)
	defer key.Destroy()
	keys, err := s.st.Unlock(ctx, key)
	require.NoError(t, err)
	defer keys.Destroy()
	_, err = store.NewSealed(pool, keys).RequestGrant(ctx, "agent", []string{"home"}, "", "facts", nil, "x")
	require.NoError(t, err)
	// Rows of one page, which together take longer than replaceStall.
	for _, content := range []string{"y", "z"} {
		_, _, err = store.NewSealed(pool, keys).ProposeDiff(ctx, "agent", content, []string{"home"}, nil, nil, nil)
		require.NoError(t, err)
	}
	_, err = pool.Exec(ctx, `CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(1.6); RETURN NEW; END $$;
		CREATE TRIGGER slow BEFORE UPDATE ON staged_diffs FOR EACH ROW EXECUTE FUNCTION slow();
		CREATE TRIGGER slow BEFORE UPDATE ON grant_requests FOR EACH ROW EXECUTE FUNCTION slow()`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := pool.Exec(ctx, `DROP FUNCTION slow CASCADE`)
		require.NoError(t, err)
	})
	defer func(d time.Duration) { replaceStall = d }(replaceStall)
	replaceStall = 3 * time.Second
	s.mustRun("replace-keys")
}

// Something else can change the keys while the operator copies the phrase down.
// None of these runs replaced anything, so none may say that its phrase works.
func TestReplaceKeys_SomethingElseWasFaster(t *testing.T) {
	for name, tt := range map[string]struct {
		meanwhile        func(*session)
		want             string
		oldKeyStillOpens bool
	}{
		"the same key was enrolled": {
			meanwhile:        func(s *session) { require.NoError(s.t, s.dispatch(context.Background(), "add-key", nil)) },
			want:             "the key in use still opens the vault",
			oldKeyStillOpens: true,
		},
		"another run, same new key": {
			meanwhile: func(s *session) { require.NoError(s.t, s.dispatch(context.Background(), "replace-keys", nil)) },
			want:      "the key in use no longer opens the vault",
		},
		"another run, other new key": {
			meanwhile: func(s *session) {
				s.useKey(custody.NewMasterKeyPrefix, "other.key", true)
				require.NoError(s.t, s.dispatch(context.Background(), "replace-keys", nil))
			},
			want: "the key in use no longer opens the vault",
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, _, oldPhrase := stolenKeySession(t)
			var mine string
			s.answer = func(shown string) string {
				if mine != "" { // the other run asking
					return phrasePattern.FindAllString(s.out.String(), -1)[1]
				}
				mine = shown
				tt.meanwhile(s)
				return mine
			}
			out, err := s.run("replace-keys")
			require.ErrorContains(t, err, tt.want)
			require.ErrorContains(t, err, "this run changed nothing")
			if !tt.oldKeyStillOpens {
				require.ErrorContains(t, err, "someone else is in the database: do steps 1 and 2 of")
			}
			require.ErrorIs(t, phraseOpens(t, s.st, mine), store.ErrFactorNotEnrolled)
			last := out[strings.LastIndex(out, "Encrypting everything again"):]
			require.NotContains(t, last, phraseSaved)
			if tt.oldKeyStillOpens {
				require.NoError(t, s.opens())
				require.NoError(t, phraseOpens(t, s.st, oldPhrase))
			}
		})
	}
}

// The database can commit and its answer still be lost, or the connection can break
// before it was asked to.
func TestReplaceKeys_AnswerLost(t *testing.T) {
	for name, committed := range map[string]bool{"after the commit": true, "before the commit": false} {
		t.Run(name, func(t *testing.T) {
			s, _, oldPhrase := stolenKeySession(t)
			s.st = store.New(breakingPool(t, committed, nil))
			out, err := s.run("replace-keys")
			phrase := phrasePattern.FindString(out)
			if !committed {
				require.ErrorContains(t, err, "the key in use still opens the vault")
				require.NotContains(t, out, phraseSaved)
				require.NoError(t, s.opens())
				require.NoError(t, phraseOpens(t, s.st, oldPhrase))
				require.ErrorIs(t, phraseOpens(t, s.st, phrase), store.ErrFactorNotEnrolled)
				return
			}
			require.NoError(t, err)
			require.Contains(t, out, "The database did not confirm it")
			require.Contains(t, out, "If it has more than the new key and its phrase")
			require.NotContains(t, out, "No other key or phrase opens")
			require.Contains(t, out, phraseSaved)
			require.ErrorIs(t, s.opens(), store.ErrFactorNotEnrolled)
			require.NoError(t, phraseOpens(t, s.st, phrase))
		})
	}
}

// While the answer is missing, someone else can change which keys work. That says nothing
// about what this run did.
func TestReplaceKeys_AnswerLostAndKeysChanged(t *testing.T) {
	swapped := func(s *session) {
		s.useKey(custody.MasterKeyPrefix, "new.key", false)
		s.useKey(custody.NewMasterKeyPrefix, "old.key", false)
	}
	for name, tt := range map[string]struct {
		committed     bool
		withoutPhrase bool
		meanwhile     func(s *session, run func(...string))
		want          []string
	}{
		"replaced, and the old key enrolled again": {
			committed: true,
			meanwhile: func(s *session, run func(...string)) { swapped(s); run("add-key") },
			want:      []string{"this run did replace every key", "with another new key"},
		},
		"replaced, and then a newer phrase": {
			committed: true,
			meanwhile: func(s *session, run func(...string)) { swapped(s); run("new-recovery-phrase") },
			want:      []string{"this run did replace every key", "go on from step 4", "with another new key"},
		},
		"not replaced, but the new key added and the old one retired": {
			withoutPhrase: true,
			meanwhile: func(s *session, run func(...string)) {
				old := activeIDs(s.t, s.st, store.FactorCustody)[0]
				s.useKey(custody.NewMasterKeyPrefix, "new.key", false)
				run("add-key")
				swapped(s)
				run("retire", "-without-recovery-phrase", old)
			},
			want: []string{"this run changed nothing", "no longer opens the vault"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			var s *session
			var args []string
			if tt.withoutPhrase {
				st, _ := testStore(t)
				s = newSession(t, st)
				s.useKey(custody.MasterKeyPrefix, "old.key", true)
				s.mustRun("init", "-without-recovery-phrase")
				s.useKey(custody.MasterKeyPrefix, "old.key", false)
				s.useKey(custody.NewMasterKeyPrefix, "new.key", true)
				args = []string{"-without-recovery-phrase"}
			} else {
				s, _, _ = stolenKeySession(t)
			}
			s.answer = func(string) string {
				shown := phrasePattern.FindAllString(s.out.String(), -1)
				return shown[len(shown)-1]
			}
			other := s.app
			s.st = store.New(breakingPool(t, tt.committed, func() {
				tt.meanwhile(s, func(args ...string) {
					require.NoError(t, other.dispatch(context.Background(), args[0], args[1:]))
				})
			}))
			out, err := s.run(append([]string{"replace-keys"}, args...)...)
			for _, want := range tt.want {
				require.ErrorContains(t, err, want)
			}
			if tt.committed {
				require.NotContains(t, err.Error(), "throw it away")
				require.NotContains(t, err.Error(), "changed nothing")
				return
			}
			require.NotContains(t, out, "the keys were replaced")
		})
	}
}

func TestReplaceKeys_AnswerLostWithoutAPhrase(t *testing.T) {
	st, _ := testStore(t)
	s := newSession(t, st)
	s.useKey(custody.MasterKeyPrefix, "old.key", true)
	s.mustRun("init", "-without-recovery-phrase")
	s.useKey(custody.MasterKeyPrefix, "old.key", false)
	s.useKey(custody.NewMasterKeyPrefix, "new.key", true)
	s.st = store.New(breakingPool(t, true, nil))
	require.Contains(t, s.mustRun("replace-keys", "-without-recovery-phrase"), "If it has more than the new key, someone")
	require.ErrorIs(t, s.opens(), store.ErrFactorNotEnrolled)
}

// Another command can make a phrase after this one has looked for one.
func TestReplaceKeys_WithoutAPhraseKeepsOneMadeMeanwhile(t *testing.T) {
	st, _ := testStore(t)
	s := newSession(t, st)
	s.useKey(custody.MasterKeyPrefix, "old.key", true)
	s.mustRun("init", "-without-recovery-phrase")
	s.useKey(custody.MasterKeyPrefix, "old.key", false)
	s.useKey(custody.NewMasterKeyPrefix, "new.key", true)
	key, _, err := openCustodyKey(context.Background(), custody.MasterKeyPrefix, false)
	require.NoError(t, err)
	defer key.Destroy()
	phrase, err := custody.NewRecoveryPhrase()
	require.NoError(t, err)
	recovery, err := custody.RecoveryKey(phrase)
	require.NoError(t, err)
	defer recovery.Destroy()
	s.app.out = &onText{Writer: s.out, text: "Encrypting everything again", do: func() {
		require.NoError(t, st.ReplaceRecoveryPhrase(context.Background(), key, recovery))
	}}
	_, err = s.run("replace-keys", "-without-recovery-phrase")
	require.ErrorIs(t, err, errPhraseNeedsNew)
	require.NoError(t, s.opens())
	require.NoError(t, phraseOpens(t, st, phrase))
}

// onText calls do when text is written.
type onText struct {
	io.Writer
	text string
	do   func()
}

func (w *onText) Write(b []byte) (int, error) {
	if bytes.Contains(b, []byte(w.text)) {
		w.do()
	}
	return w.Writer.Write(b)
}

// breakingPool loses its connection at the commit that would replace the keys:
// before the database is asked to, or after it was but before it answers. meanwhile, if
// there is one, runs before the command learns of it.
func breakingPool(t *testing.T, afterCommit bool, meanwhile func()) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(os.Getenv("DATABASE_URL"))
	require.NoError(t, err)
	// Not DialFunc: with TLS that one sees only what is encrypted already.
	cfg.ConnConfig.AfterNetConnect = func(_ context.Context, _ *pgconn.Config, conn net.Conn) (net.Conn, error) {
		return &breakingConn{Conn: conn, afterCommit: afterCommit, meanwhile: meanwhile}, nil
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return pool
}

type breakingConn struct {
	net.Conn
	afterCommit, replacing bool
	meanwhile              func()
}

func (c *breakingConn) Write(b []byte) (int, error) {
	c.replacing = c.replacing || bytes.Contains(b, []byte(`"custody_key"`))
	if !c.replacing || !bytes.Contains(b, []byte("commit")) {
		return c.Conn.Write(b)
	}
	n, err := 0, net.ErrClosed
	if c.afterCommit {
		n, err = c.Conn.Write(b)
	}
	_ = c.Conn.Close() // broken on purpose
	if c.meanwhile != nil {
		c.meanwhile()
	}
	return n, err
}

// The run's own record decides what it did, and only for an answer that was lost. Without a
// recovery phrase, add-key and retire could leave the same keys working.
func TestReplacementFate(t *testing.T) {
	s, pool, _ := stolenKeySession(t)
	works, _, err := openCustodyKey(context.Background(), custody.MasterKeyPrefix, false)
	require.NoError(t, err)
	defer works.Destroy()
	_, err = pool.Exec(context.Background(), `INSERT INTO audit_log (event_type, subject, detail)
		VALUES ('vault_keys_replaced', 'x', '{"custody_key": "saved"}')`)
	require.NoError(t, err)
	fails := randomKey(t)
	lost, saved, not := store.ErrCommitUnconfirmed, "saved", "not saved"
	const did, step4, throw = "this run did replace every key", "go on from step 4", "throw it away"
	for name, tt := range map[string]struct {
		cause                error
		record               string
		current, key, phrase *custody.Key
		want, never          []string
	}{
		"replaced":                   {lost, saved, fails, works, works, nil, nil},
		"replaced, no phrase":        {lost, saved, fails, works, nil, nil, nil},
		"no record, but its phrase":  {lost, not, fails, works, works, nil, nil},
		"the old key works again":    {lost, saved, works, works, works, []string{did}, []string{step4, throw, "vault recover"}},
		"another phrase since":       {lost, saved, fails, works, fails, []string{did, step4}, []string{throw}},
		"another new key since":      {lost, saved, fails, fails, nil, []string{did}, []string{step4, throw, "vault recover"}},
		"only the new phrase":        {lost, saved, fails, fails, works, []string{did, "vault recover with the phrase"}, []string{step4, throw}},
		"refused, not lost":          {store.ErrFactorNotEnrolled, saved, fails, works, nil, []string{"changed nothing", "no longer opens"}, []string{did, throw}},
		"only the keys look like it": {lost, not, fails, works, nil, []string{"changed nothing", "no longer opens"}, []string{did, throw}},
		"not replaced":               {lost, not, works, fails, fails, []string{"changed nothing", "still opens", throw}, []string{did}},
	} {
		err := s.replacementFate(context.Background(), tt.cause, tt.current, store.NewFactors{Custody: tt.key, Recovery: tt.phrase},
			store.Replacement{CustodyKey: tt.record})
		if tt.want == nil {
			require.NoError(t, err, name)
			continue
		}
		require.ErrorIs(t, err, tt.cause, name)
		for _, text := range tt.want {
			require.ErrorContains(t, err, text, name)
		}
		for _, text := range tt.never {
			require.NotContains(t, err.Error(), text, name)
		}
	}
}

func TestReplacementFate_Unknown(t *testing.T) {
	s, _, _ := stolenKeySession(t)
	setSaveTimeout(t, time.Nanosecond)
	err := s.replacementFate(context.Background(), context.DeadlineExceeded, randomKey(t), store.NewFactors{Custody: randomKey(t)}, store.Replacement{})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.ErrorContains(t, err, "Keep both custody keys")
}
