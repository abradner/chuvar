package store

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/abradner/chuvar/backend/internal/store/sqlcgen"
)

// wrongCodesAllowed is how many wrong codes a token may send before it has to wait. The wait doubles with each one after that, up to
// longestWait, and each is forgotten after a day. That is at most 33 in any 24 hours. Three codes are valid at any time, so someone who
// keeps guessing has about one chance in 10,000 a day.
const (
	wrongCodesAllowed = 5
	shortestWait      = time.Minute
	longestWait       = time.Hour
	wrongForgotten    = 24 * time.Hour
)

// waitAfter is how long a token waits after that many wrong codes.
func waitAfter(wrong int) time.Duration {
	if wrong < wrongCodesAllowed {
		return 0
	}
	return min(shortestWait<<min(wrong-wrongCodesAllowed, 10), longestWait)
}

// TooManyCodesError means that a token has sent so many wrong codes that it has to wait. The code was not looked at.
type TooManyCodesError struct{ Wait time.Duration }

func (e *TooManyCodesError) Error() string {
	return fmt.Sprintf("too many wrong codes for this device: try again in %s, or use a passkey", e.Wait.Round(time.Second))
}

// attempts holds when each token last sent a wrong second factor. Each token has a secret of its own, so wrong codes for one say nothing
// about another. A right code clears nothing: otherwise whoever has the token as well could go on guessing each time that its owner
// approves something. What was before a restart comes from the audit log, which apiserver's own database role cannot change.
type attempts struct {
	mu     sync.Mutex
	now    func() time.Time
	before func(ctx context.Context, tokenID string) ([]time.Duration, error) // how long ago each was, the newest first
	wrong  map[string][]time.Time
}

func (s *Store) newAttempts(factor string) *attempts {
	return &attempts{now: time.Now, wrong: map[string][]time.Time{}, before: func(ctx context.Context, tokenID string) (ages []time.Duration, err error) {
		seconds, err := s.q.FailedFactorAges(ctx, sqlcgen.FailedFactorAgesParams{TokenID: tokenID, Factor: factor})
		if err != nil {
			return nil, fmt.Errorf("store: read earlier wrong factors: %w", err)
		}
		for _, n := range seconds {
			ages = append(ages, time.Duration(n*float64(time.Second)))
		}
		return ages, nil
	}}
}

// remember reads what was before the start, once. It doesn't hold the lock meanwhile, so that no other token has to wait for it.
func (a *attempts) remember(ctx context.Context, tokenID string) error {
	known := func() bool { _, ok := a.wrong[tokenID]; return ok }
	a.mu.Lock()
	done := known()
	a.mu.Unlock()
	if done {
		return nil
	}
	ages, err := a.before(ctx, tokenID)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !known() { // or someone else was faster, and there may be new ones already
		wrong := make([]time.Time, 0, len(ages))
		for _, age := range slices.Backward(ages) {
			wrong = append(wrong, a.now().Add(-age))
		}
		a.wrong[tokenID] = wrong
	}
	return nil
}

// take counts an attempt as wrong before it is checked, so that many at the same time cannot get past the limit. count is how many
// there were in 24 hours with this one, and wait how long the token waits if it is wrong. If it is waiting already, count is 0. at is for
// giveBack.
func (a *attempts) take(ctx context.Context, tokenID string) (at time.Time, count int, wait time.Duration, err error) {
	if err := a.remember(ctx, tokenID); err != nil {
		return at, 0, 0, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now, wrong := a.now(), a.wrong[tokenID]
	for len(wrong) > 0 && now.Sub(wrong[0]) >= wrongForgotten {
		wrong = wrong[1:]
	}
	a.wrong[tokenID] = wrong
	if n := len(wrong); n > 0 {
		if left := wrong[n-1].Add(waitAfter(n)).Sub(now); left > 0 {
			return at, 0, left, nil
		}
	}
	a.wrong[tokenID] = append(wrong, now)
	return now, len(wrong) + 1, waitAfter(len(wrong) + 1), nil
}

// giveBack is for an attempt that was not wrong, or could not be checked. It takes back that one, and not one that came later. Two of the same
// moment are as good as each other.
func (a *attempts) giveBack(tokenID string, at time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if i := slices.Index(a.wrong[tokenID], at); i >= 0 {
		a.wrong[tokenID] = slices.Delete(a.wrong[tokenID], i, i+1)
	}
}

// factorDetail is the JSON shape of a "second_factor_failed" or "second_factor_used" event. It never has the code in it.
type factorDetail struct {
	Factor  string `json:"factor"`
	TokenID string `json:"token_id"`
	Action  string `json:"action"`
	// WrongIn24h is how many wrong ones there were, this one included.
	WrongIn24h int `json:"wrong_in_24h,omitempty"`
	// PausedSeconds is there once the limit is reached. Codes that are sent while a token waits are not recorded.
	PausedSeconds int `json:"paused_seconds,omitempty"`
}

func (s *Store) logFactor(ctx context.Context, event string, by AuthenticatedReviewer, d factorDetail) error {
	d.TokenID = by.ID
	detail, err := json.Marshal(d)
	if err != nil {
		return fmt.Errorf("store: encode audit detail: %w", err)
	}
	// Whoever sent it may have hung up by now. That must not leave it unrecorded.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return s.LogAudit(ctx, event, by.Label, nil, nil, nil, nil, nil, detail)
}

// NoteFailedAssertion records that by sent a passkey assertion that did not hold. It limits only the entries: an assertion cannot be
// guessed, and a passkey has to go on working while codes are paused.
func (s *Store) NoteFailedAssertion(ctx context.Context, by AuthenticatedReviewer, action string) error {
	_, count, _, err := s.assertions.take(ctx, by.ID)
	if err != nil || count == 0 {
		return err
	}
	return s.logFactor(ctx, "second_factor_failed", by, factorDetail{Factor: "passkey", Action: action, WrongIn24h: count})
}
