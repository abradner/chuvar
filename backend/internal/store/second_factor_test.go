package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"
)

func TestAttempts(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	a := &attempts{now: func() time.Time { return now }, wrong: map[string][]time.Time{}, before: func(context.Context, string) ([]time.Duration, error) { return nil, nil }}
	try := func(wantCount int, wantWait time.Duration) {
		t.Helper()
		_, count, wait, err := a.take(ctx, "phone")
		require.NoError(t, err)
		require.Equal(t, wantCount, count)
		require.Equal(t, wantWait, wait)
	}
	for i := 1; i < wrongCodesAllowed; i++ {
		try(i, 0)
	}
	try(5, time.Minute)
	try(0, time.Minute)
	now = now.Add(59 * time.Second)
	try(0, time.Second)
	now = now.Add(time.Second)
	// Only one more, and a longer wait each time, but never longer than an hour.
	for i, wait := range []time.Duration{2, 4, 8, 16, 32, 60, 60, 60} {
		try(6+i, wait*time.Minute)
		try(0, wait*time.Minute)
		now = now.Add(wait * time.Minute)
	}
	_, count, wait, err := a.take(ctx, "laptop")
	require.NoError(t, err)
	require.Equal(t, 1, count, "another token waits too")
	require.Zero(t, wait)

	// One that was right is not counted, and does not clear the others.
	try(14, time.Hour)
	a.giveBack("phone", now)
	try(14, time.Hour)
	now = now.Add(wrongForgotten)
	try(1, 0)

	// The stated chance: someone who never stops, over some days.
	a.wrong = map[string][]time.Time{}
	var tried []time.Time
	most := 0
	for end := now.Add(5 * 24 * time.Hour); now.Before(end); now = now.Add(time.Second) {
		if _, count, _, _ := a.take(ctx, "phone"); count > 0 {
			tried = append(tried, now)
			for now.Sub(tried[0]) >= 24*time.Hour {
				tried = tried[1:]
			}
			most = max(most, len(tried))
		}
	}
	require.Equal(t, 33, most, "in any 24 hours")
}

// A check can be under way for longer than the wait, if the database stalls. Another one may have been wrong meanwhile, and that one has to stay.
func TestAttempts_GivesBackItsOwn(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	a := &attempts{now: func() time.Time { return now }, wrong: map[string][]time.Time{}, before: func(context.Context, string) ([]time.Duration, error) { return nil, nil }}
	var slow time.Time
	for range wrongCodesAllowed {
		at, count, _, err := a.take(ctx, "phone")
		slow = at
		require.NoError(t, err)
		require.NotZero(t, count)
	}
	now = now.Add(time.Minute)
	_, count, _, err := a.take(ctx, "phone")
	require.NoError(t, err)
	require.Equal(t, 6, count)
	now = now.Add(time.Second)
	a.giveBack("phone", slow)
	_, count, wait, err := a.take(ctx, "phone")
	require.NoError(t, err)
	require.Zero(t, count, "the wait for the last wrong one is gone")
	require.Equal(t, 59*time.Second, wait)
}

// A thief can send as many at once as they like.
func TestAttempts_AtTheSameTime(t *testing.T) {
	a := &attempts{now: time.Now, wrong: map[string][]time.Time{}, before: func(context.Context, string) ([]time.Duration, error) { return nil, nil }}
	var mu sync.Mutex
	checked := 0
	var wg sync.WaitGroup
	for range 200 {
		wg.Go(func() {
			if _, count, _, _ := a.take(context.Background(), "phone"); count > 0 {
				mu.Lock()
				defer mu.Unlock()
				checked++
			}
		})
	}
	wg.Wait()
	require.Equal(t, wrongCodesAllowed, checked)
}

type auditRow struct {
	Event, Subject string
	Detail         map[string]any
}

func auditRows(t *testing.T, pool *pgxpool.Pool, event string) (rows []auditRow) {
	t.Helper()
	found, err := pool.Query(context.Background(), `SELECT event_type, subject, detail FROM audit_log WHERE event_type = $1 ORDER BY id`, event)
	require.NoError(t, err)
	defer found.Close()
	for found.Next() {
		var r auditRow
		var detail []byte
		require.NoError(t, found.Scan(&r.Event, &r.Subject, &detail))
		require.NoError(t, json.Unmarshal(detail, &r.Detail))
		rows = append(rows, r)
	}
	require.NoError(t, found.Err())
	return rows
}

func TestVerifyReviewerTOTP_RecordsAndLimitsWrongCodes(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	now := time.Now()
	s.codes.now = func() time.Time { return now }
	const secret = "JBSWY3DPEHPK3PXP" // as above, not a real credential
	device := func(plaintext string) AuthenticatedReviewer {
		tok, err := s.CreateReviewerToken(ctx, "phone", plaintext, secret, AuthenticatedReviewer{Label: "admin"})
		require.NoError(t, err)
		return AuthenticatedReviewer{ID: tok.ID, Label: tok.Label}
	}
	phone := device("one")
	right := func() string {
		code, err := totp.GenerateCode(secret, time.Now())
		require.NoError(t, err)
		return code
	}
	const wrong = "00000x"
	send := func(s *Store, by AuthenticatedReviewer, code string) bool {
		t.Helper()
		forgetUsedCodes(t, s)
		ok, err := s.VerifyReviewerTOTP(ctx, by, "POST /api/grants", code)
		require.NoError(t, err)
		return ok
	}
	// A right one in between changes nothing: its owner approves things while someone else is guessing.
	for i := range wrongCodesAllowed {
		require.False(t, send(s, phone, wrong))
		if i == 2 {
			require.True(t, send(s, phone, right()))
		}
	}
	restarted := NewSealed(pool, s.keys)
	restarted.codes.now = func() time.Time { return now }
	for name, s := range map[string]*Store{"running": s, "restarted": restarted} {
		for _, code := range []string{wrong, right()} {
			ok, err := s.VerifyReviewerTOTP(ctx, phone, "POST /api/grants", code)
			var tooMany *TooManyCodesError
			require.ErrorAs(t, err, &tooMany, "%s: the right code passes too, and tells that it is right", name)
			require.InDelta(t, time.Minute, tooMany.Wait, float64(20*time.Second))
			require.False(t, ok)
		}
	}
	rows := auditRows(t, pool, "second_factor_failed")
	require.Len(t, rows, wrongCodesAllowed, "what was not looked at is recorded")
	for i, r := range rows {
		want := map[string]any{"factor": "code", "token_id": phone.ID, "action": "POST /api/grants", "wrong_in_24h": float64(i + 1)}
		if i == wrongCodesAllowed-1 {
			want["paused_seconds"] = float64(60)
		}
		require.Equal(t, auditRow{"second_factor_failed", "phone", want}, r)
	}
	require.Equal(t, []auditRow{{"second_factor_used", "phone", map[string]any{"factor": "code", "token_id": phone.ID, "action": "POST /api/grants"}}}, auditRows(t, pool, "second_factor_used"))

	// Enrolled again after the theft, under the same name.
	require.True(t, send(s, device("two"), right()))
	now = now.Add(time.Minute)
	require.True(t, send(s, phone, right()))
}

// Whoever sends a code may hang up before the answer. It is recorded all the same.
func TestLogFactor_AfterTheCallerHungUp(t *testing.T) {
	s, pool := testStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.NoError(t, s.logFactor(ctx, "second_factor_failed", AuthenticatedReviewer{ID: "id", Label: "phone"}, factorDetail{Factor: "code"}))
	require.Len(t, auditRows(t, pool, "second_factor_failed"), 1)
}

// Whoever has the password of apiserver's role can add entries, with any date.
func TestVerifyReviewerTOTP_ForgedEntries(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	const secret = "JBSWY3DPEHPK3PXP" // as above, not a real credential
	tok, err := s.CreateReviewerToken(ctx, "phone", "plaintext", secret, AuthenticatedReviewer{Label: "admin"})
	require.NoError(t, err)
	forge := func(when string) {
		_, err := pool.Exec(ctx, `INSERT INTO audit_log (event_type, subject, detail, created_at)
			SELECT 'second_factor_failed', 'phone', jsonb_build_object('token_id', $1::text, 'factor', 'code'), `+when+` FROM generate_series(1, 50)`, tok.ID)
		require.NoError(t, err)
	}
	try := func() error {
		code, err := totp.GenerateCode(secret, time.Now())
		require.NoError(t, err)
		_, err = NewSealed(pool, s.keys).VerifyReviewerTOTP(ctx, AuthenticatedReviewer{ID: tok.ID, Label: tok.Label}, "test", code)
		return err
	}
	forge(`'2100-01-01'`)
	forge(`'infinity'`)
	forge(`'-infinity'`)
	require.NoError(t, try(), "they keep the token waiting")
	forge(`now()`)
	var tooMany *TooManyCodesError
	require.ErrorAs(t, try(), &tooMany, "those from the future hide the others")
	require.LessOrEqual(t, tooMany.Wait, time.Hour)

	var plan string
	require.NoError(t, pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL enable_seqscan = off; SET LOCAL enable_bitmapscan = off`); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `EXPLAIN SELECT 1 FROM audit_log WHERE event_type = 'second_factor_failed' AND created_at > now() - interval '24 hours' AND created_at <= now()
			AND detail->>'token_id' = 'x' AND detail->>'factor' = 'code' ORDER BY created_at DESC LIMIT 33`)
		if err != nil {
			return err
		}
		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		plan = strings.Join(lines, "\n")
		return err
	}))
	require.Contains(t, plan, "audit_log_failed_factors_idx")
}

// Reading the earlier ones of one token can take long. The others must not wait for it.
func TestAttempts_OneDoesNotHoldUpAnother(t *testing.T) {
	waiting, goOn := make(chan struct{}), make(chan struct{})
	a := &attempts{now: time.Now, wrong: map[string][]time.Time{}, before: func(_ context.Context, tokenID string) ([]time.Duration, error) {
		if tokenID == "slow" {
			close(waiting)
			<-goOn
		}
		return nil, nil
	}}
	done := make(chan struct{})
	go func() { defer close(done); _, _, _, _ = a.take(context.Background(), "slow") }()
	<-waiting
	_, count, _, err := a.take(context.Background(), "phone")
	require.NoError(t, err)
	require.Equal(t, 1, count)
	close(goOn)
	<-done
}

// Without the earlier ones it cannot know whether the token has to wait.
func TestVerifyReviewerTOTP_NeedsTheEarlierOnes(t *testing.T) {
	s, _ := testStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := s.VerifyReviewerTOTP(ctx, AuthenticatedReviewer{ID: "id", Label: "phone"}, "test", "000000")
	require.ErrorContains(t, err, "earlier wrong factors")
}

// A secret that does not open is no wrong code, however often it is tried.
func TestVerifyReviewerTOTP_DoesNotCountWhatItCouldNotCheck(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	tok, err := s.CreateReviewerToken(ctx, "phone", "plaintext", "JBSWY3DPEHPK3PXP", AuthenticatedReviewer{Label: "admin"})
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `UPDATE reviewer_tokens SET totp_secret_enc = '\x00' WHERE id = $1`, tok.ID)
	require.NoError(t, err)
	for range 2 * wrongCodesAllowed {
		_, err := s.VerifyReviewerTOTP(ctx, AuthenticatedReviewer{ID: tok.ID, Label: tok.Label}, "test", "000000")
		require.ErrorContains(t, err, "does not open")
	}
	require.Empty(t, auditRows(t, pool, "second_factor_failed"))
}

func TestNoteFailedAssertion_LimitsOnlyTheEntries(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	for range 3 * wrongCodesAllowed {
		require.NoError(t, s.NoteFailedAssertion(ctx, AuthenticatedReviewer{ID: "id", Label: "phone"}, "POST /api/grants"))
	}
	rows := auditRows(t, pool, "second_factor_failed")
	require.Len(t, rows, wrongCodesAllowed)
	require.Equal(t, "passkey", rows[0].Detail["factor"])
	require.NotContains(t, rows[wrongCodesAllowed-1].Detail, "paused_seconds", "nothing waits")
	for _, s := range []*Store{s, New(pool)} {
		_, count, _, err := s.codes.take(ctx, "id")
		require.NoError(t, err)
		require.Equal(t, 1, count, "a failed passkey counts as a wrong code")
	}
}

// Each of these is recorded with whoever did it, and does not happen if it cannot be recorded.
func TestWhoDidIt(t *testing.T) {
	ctx := context.Background()
	by := AuthenticatedReviewer{ID: "0190a000-0000-7000-8000-000000000001", Label: "laptop"}
	count := func(t *testing.T, pool *pgxpool.Pool, where string) (n int) {
		t.Helper()
		require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM `+where).Scan(&n))
		return n
	}
	token := func(t *testing.T, s *Store) ReviewerToken {
		t.Helper()
		tok, err := s.CreateReviewerToken(ctx, "phone", "plaintext", "", by)
		require.NoError(t, err)
		return tok
	}
	agent := func(t *testing.T, s *Store) AgentToken {
		t.Helper()
		tok, err := s.CreateAgentToken(ctx, "agent", "its label", "agent-plaintext", by)
		require.NoError(t, err)
		return tok
	}
	for event, c := range map[string]struct {
		done    string // what there is once it has happened
		subject string
		do      func(t *testing.T, s *Store, pool *pgxpool.Pool) (act func() error, detail map[string]any)
	}{
		"reviewer_token_created": {`reviewer_tokens`, "laptop", func(t *testing.T, s *Store, _ *pgxpool.Pool) (func() error, map[string]any) {
			detail := map[string]any{"label": "phone", "factor": "none", "by_token": by.ID}
			return func() error {
				tok, err := s.CreateReviewerToken(ctx, "phone", "plaintext", "", by)
				detail["token_id"] = tok.ID
				return err
			}, detail
		}},
		"reviewer_token_revoked": {`reviewer_tokens WHERE revoked_at IS NOT NULL`, "laptop", func(t *testing.T, s *Store, _ *pgxpool.Pool) (func() error, map[string]any) {
			id := token(t, s).ID
			return func() error { return s.RevokeReviewerToken(ctx, id, by) }, map[string]any{"token_id": id, "by_token": by.ID}
		}},
		"agent_token_created": {`agent_tokens`, "laptop", func(t *testing.T, s *Store, _ *pgxpool.Pool) (func() error, map[string]any) {
			detail := map[string]any{"subject": "agent", "label": "its label", "by_token": by.ID}
			return func() error {
				tok, err := s.CreateAgentToken(ctx, "agent", "its label", "agent-plaintext", by)
				detail["token_id"] = tok.ID
				return err
			}, detail
		}},
		"agent_token_revoked": {`agent_tokens WHERE revoked_at IS NOT NULL`, "laptop", func(t *testing.T, s *Store, _ *pgxpool.Pool) (func() error, map[string]any) {
			id := agent(t, s).ID
			return func() error { return s.RevokeAgentToken(ctx, id, by) }, map[string]any{"token_id": id, "by_token": by.ID}
		}},
		"webauthn_credential_revoked": {`webauthn_credentials WHERE revoked_at IS NOT NULL`, "phone", func(t *testing.T, s *Store, pool *pgxpool.Pool) (func() error, map[string]any) {
			owner := token(t, s)
			var id string
			require.NoError(t, pool.QueryRow(ctx, `INSERT INTO webauthn_credentials (reviewer_token_id, label, credential_id, public_key, attestation_type)
				VALUES ($1, 'passkey', '\x01', '\x02', 'none') RETURNING id`, owner.ID).Scan(&id))
			return func() error {
				return s.RevokeWebAuthnCredential(ctx, id, AuthenticatedReviewer{ID: owner.ID, Label: owner.Label})
			}, map[string]any{"id": id, "by_token": owner.ID}
		}},
		"grant_requested": {`grant_requests`, "agent", func(_ *testing.T, s *Store, _ *pgxpool.Pool) (func() error, map[string]any) {
			return func() error {
				_, err := s.RequestGrant(ctx, "agent", []string{"work"}, "memory", "facts", nil, "a private reason")
				return err
			}, map[string]any{}
		}},
		"diff_staged": {`staged_diffs`, "agent", func(_ *testing.T, s *Store, _ *pgxpool.Pool) (func() error, map[string]any) {
			return func() error {
				_, _, err := s.ProposeDiff(ctx, "agent", "a private fact", []string{"work"}, nil, nil, nil)
				return err
			}, map[string]any{}
		}},
	} {
		t.Run(event, func(t *testing.T) {
			s, pool := testStore(t)
			act, detail := c.do(t, s, pool)
			forbid := fmt.Sprintf(`ALTER TABLE audit_log ADD CONSTRAINT not_this_one CHECK (event_type <> '%s') NOT VALID`, event)
			_, err := pool.Exec(ctx, forbid)
			require.NoError(t, err)
			allow := func() {
				_, err := pool.Exec(ctx, `ALTER TABLE audit_log DROP CONSTRAINT IF EXISTS not_this_one`)
				require.NoError(t, err)
			}
			t.Cleanup(allow)
			require.ErrorContains(t, act(), "not_this_one")
			require.Zero(t, count(t, pool, c.done), "it happened without an entry")
			allow()
			require.NoError(t, act())
			require.Equal(t, 1, count(t, pool, c.done))
			require.Equal(t, []auditRow{{event, c.subject, detail}}, auditRows(t, pool, event))
			require.Zero(t, count(t, pool, `audit_log WHERE audit_log::text LIKE '%private%' OR audit_log::text LIKE '%plaintext%'`), "the log has content or a secret in it")
			if strings.HasPrefix(event, "grant") || strings.HasPrefix(event, "diff") {
				require.Equal(t, 1, count(t, pool, `audit_log WHERE event_type = '`+event+`' AND scopes = '{work}' AND coalesce(staged_diff_id, grant_request_id) IS NOT NULL`))
			}
		})
	}
	s, _ := testStore(t)
	require.ErrorContains(t, s.RevokeAgentToken(ctx, "x", AuthenticatedReviewer{}), "needs to know who acts")
}

// The last one decides how long to wait, and the first one goes first.
func TestAttempts_KnowsTheOrderOfEarlierOnes(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	a := &attempts{now: func() time.Time { return now }, wrong: map[string][]time.Time{}, before: func(context.Context, string) ([]time.Duration, error) {
		return []time.Duration{20 * time.Second, time.Hour, 2 * time.Hour, 3 * time.Hour, 23 * time.Hour}, nil
	}}
	_, count, wait, err := a.take(context.Background(), "phone")
	require.NoError(t, err)
	require.Zero(t, count)
	require.Equal(t, 40*time.Second, wait)
	now = now.Add(61 * time.Minute)
	_, count, wait, err = a.take(context.Background(), "phone")
	require.NoError(t, err)
	require.Equal(t, 5, count, "the first one is forgotten")
	require.Equal(t, time.Minute, wait)
}
