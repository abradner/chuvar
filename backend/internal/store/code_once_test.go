package store

import (
	"context"
	"errors"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"
)

func TestCodesWorkOnce(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	const secret = "JBSWY3DPEHPK3PXP" // as above, not a real credential
	tok, err := s.CreateReviewerToken(ctx, "phone", "plaintext", secret, AuthenticatedReviewer{Label: "admin"})
	require.NoError(t, err)
	phone := AuthenticatedReviewer{ID: tok.ID, Label: tok.Label}
	code := func(at time.Time) string {
		c, err := totp.GenerateCode(secret, at)
		require.NoError(t, err)
		return c
	}
	present := func(c string) (context.Context, *CodeInUse, error) {
		ctx, inUse := WithCode(ctx)
		ok, err := s.VerifyReviewerTOTP(ctx, phone, "test", c)
		require.Equal(t, err == nil, ok)
		return ctx, inUse, err
	}
	grant := func(ctx context.Context, scope string) error {
		_, err := s.CreateGrant(ctx, "agent", []string{scope}, "memory", "facts", nil, "phone")
		return err
	}
	// Stay clear of the moment at which the next step begins.
	if left := 30 - time.Now().Unix()%30; left < 8 {
		time.Sleep(time.Duration(left) * time.Second)
	}
	now := code(time.Now())

	// An action that fails does not use it up.
	first, inUse, err := present(now)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `ALTER TABLE audit_log ADD CONSTRAINT not_this_one CHECK (event_type <> 'grant_created') NOT VALID`)
	require.NoError(t, err)
	allow := func() {
		_, err := pool.Exec(ctx, `ALTER TABLE audit_log DROP CONSTRAINT IF EXISTS not_this_one`)
		require.NoError(t, err)
	}
	t.Cleanup(allow)
	require.ErrorContains(t, grant(first, "work"), "not_this_one")
	require.True(t, inUse.Forgotten())
	allow()
	// Nor one that fails only when it is saved.
	_, err = pool.Exec(ctx, `CREATE FUNCTION public.too_late() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'too late'; END $$;
		CREATE CONSTRAINT TRIGGER too_late AFTER INSERT ON grants DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.too_late()`)
	require.NoError(t, err)
	inTime := func() {
		_, err := pool.Exec(ctx, `DROP FUNCTION IF EXISTS public.too_late CASCADE`)
		require.NoError(t, err)
	}
	t.Cleanup(inTime)
	require.ErrorContains(t, grant(first, "work"), "too late")
	require.True(t, inUse.Forgotten())
	inTime()

	// Two requests with the same code: both get as far as their action, and one is carried out.
	second, _, err := present(now)
	require.NoError(t, err)
	require.NoError(t, grant(first, "work"))
	require.False(t, inUse.Forgotten())
	require.ErrorIs(t, grant(second, "home"), ErrCodeUsed)
	var n int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM grants`).Scan(&n))
	require.Equal(t, 1, n)

	for name, c := range map[string]string{"the same": now, "the one before": code(time.Now().Add(-30 * time.Second))} {
		_, _, err = present(c)
		require.ErrorIs(t, err, ErrCodeUsed, name)
	}
	require.Len(t, auditRows(t, pool, "second_factor_reused"), 3, "also the one that lost the race")
	require.Empty(t, auditRows(t, pool, "second_factor_failed"), "a right code counts as a wrong one")
	_, _, err = present(code(time.Now().Add(30 * time.Second)))
	require.NoError(t, err, "the next one")

	// Without a request to belong to, it is used at once.
	later := code(time.Now().Add(30 * time.Second))
	ok, err := s.VerifyReviewerTOTP(ctx, phone, "test", later)
	require.NoError(t, err)
	require.True(t, ok)
	_, err = s.VerifyReviewerTOTP(ctx, phone, "test", later)
	require.ErrorIs(t, err, ErrCodeUsed)
}

func TestCodesWorkOnce_AtTheSameTime(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	const secret = "JBSWY3DPEHPK3PXP" // as above, not a real credential
	tok, err := s.CreateReviewerToken(ctx, "phone", "plaintext", secret, AuthenticatedReviewer{Label: "admin"})
	require.NoError(t, err)
	code, err := totp.GenerateCode(secret, time.Now())
	require.NoError(t, err)
	var granted atomic.Int32
	var passed, done sync.WaitGroup
	passed.Add(4) // as many as may try without waiting
	for range 4 {
		done.Go(func() {
			ctx, _ := WithCode(ctx)
			ok, err := s.VerifyReviewerTOTP(ctx, AuthenticatedReviewer{ID: tok.ID, Label: tok.Label}, "test", code)
			passed.Done()
			if !ok {
				t.Errorf("not checked: %v", err)
				return
			}
			passed.Wait() // all of them are past the check
			switch _, err := s.CreateGrant(ctx, "agent", []string{"work"}, "memory", "facts", nil, "phone"); {
			case err == nil:
				granted.Add(1)
			case !errors.Is(err, ErrCodeUsed):
				t.Errorf("error = %v", err)
			}
		})
	}
	done.Wait()
	require.EqualValues(t, 1, granted.Load())
}

// The clock was ahead, and has been put right.
func TestCodesWorkOnce_AfterTheClockJumpedBack(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	const secret = "JBSWY3DPEHPK3PXP" // as above, not a real credential
	tok, err := s.CreateReviewerToken(ctx, "phone", "plaintext", secret, AuthenticatedReviewer{Label: "admin"})
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `UPDATE reviewer_tokens SET last_code_step = $1`, time.Now().Unix()/30+100)
	require.NoError(t, err)
	try := func() error {
		code, err := totp.GenerateCode(secret, time.Now())
		require.NoError(t, err)
		_, err = s.VerifyReviewerTOTP(ctx, AuthenticatedReviewer{ID: tok.ID, Label: tok.Label}, "test", code)
		return err
	}
	require.ErrorIs(t, try(), ErrCodeClock)
	require.Empty(t, auditRows(t, pool, "second_factor_reused"), "the guide calls that a theft")
	require.Len(t, auditRows(t, pool, "second_factor_ahead"), 1)
	_, err = pool.Exec(ctx, `UPDATE reviewer_tokens SET last_code_step = $1`, time.Now().Unix()/30-2) // time has caught up
	require.NoError(t, err)
	require.NoError(t, try())
}

// Only begin marks a code as used, so a transaction that starts in another way would let it work again.
func TestEveryTransactionStartsWithBegin(t *testing.T) {
	allowed := map[string]string{
		"code_once.go":  "begin itself",
		"snapshot.go":   "read-only, so it changes nothing that a code would have to allow",
		"seal_older.go": "runs when apiserver starts, for no request",
		"vault_keys.go": "vault commands, and the unlocking, for no request",
	}
	files, err := os.ReadDir(".")
	require.NoError(t, err)
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".go") || strings.HasSuffix(f.Name(), "_test.go") || allowed[f.Name()] != "" {
			continue
		}
		source, err := os.ReadFile(f.Name())
		require.NoError(t, err)
		require.Empty(t, regexp.MustCompile(`pool\.Begin\w*\(|pgx\.Begin\w*\(`).FindString(string(source)), f.Name())
	}
}
