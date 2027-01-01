package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/abradner/chuvar/backend/internal/store/sqlcgen"
)

// ErrCodeUsed means that this one-time code, or a later one of the same device, has been used already.
var ErrCodeUsed = errors.New("this code has been used: wait for the next one, or use a passkey")

// ErrCodeClock means that the last code of this device is from the future. The clock was ahead then or is behind now, or someone changed the
// database.
var ErrCodeClock = errors.New("the last code of this device is from the future: see \"Reviewer devices and the second factor\" in docs/operations.md, or use a passkey")

// CodeInUse is the one-time code that a request was let through with. The transaction of whatever the request does marks it as used (see
// Store.begin). So a code works for one action, and an action that fails does not use it up.
type CodeInUse struct {
	by     AuthenticatedReviewer
	action string
	step   int64
	used   bool
}

type codeKey struct{}

// WithCode makes room for the code of one request.
func WithCode(ctx context.Context) (context.Context, *CodeInUse) {
	c := &CodeInUse{}
	return context.WithValue(ctx, codeKey{}, c), c
}

// Forgotten reports whether the request was let through with a code that nothing has marked as used.
func (c *CodeInUse) Forgotten() bool { return c.by.ID != "" && !c.used }

func (c *CodeInUse) mark(ctx context.Context, q *sqlcgen.Queries) error {
	n, err := q.UseCodeStep(ctx, sqlcgen.UseCodeStepParams{ID: c.by.ID, Step: c.step})
	if err != nil {
		return fmt.Errorf("store: mark the code as used: %w", err)
	}
	if n == 0 {
		return ErrCodeUsed
	}
	return nil
}

// UseNow marks the code as used by itself, for an action that has no transaction of its own.
func (s *Store) UseNow(ctx context.Context, c *CodeInUse) error {
	if err := c.mark(ctx, s.q); err != nil {
		return err
	}
	c.used = true
	return nil
}

// begin starts a transaction. Every one that changes something has to start here: it marks the request's code as used.
func (s *Store) begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: begin tx: %w", err)
	}
	c, _ := ctx.Value(codeKey{}).(*CodeInUse)
	if c == nil || !c.Forgotten() {
		return tx, nil
	}
	if err := c.mark(ctx, s.q.WithTx(tx)); err != nil {
		tx.Rollback(ctx) //nolint:errcheck // the other error says more
		return nil, s.noteRefused(ctx, err, c.by, c.action)
	}
	return &codeTx{Tx: tx, code: c}, nil
}

// noteRefused records that a right code was refused, if that is what err says, and returns err. If it was used before, whoever sent it may
// have seen someone else use it, or the other way round.
func (s *Store) noteRefused(ctx context.Context, err error, by AuthenticatedReviewer, action string) error {
	var event string
	switch {
	case errors.Is(err, ErrCodeUsed):
		event = "second_factor_reused"
	case errors.Is(err, ErrCodeClock):
		event = "second_factor_ahead"
	default:
		return err
	}
	if logErr := s.logFactor(ctx, event, by, factorDetail{Factor: "code", Action: action}); logErr != nil {
		return fmt.Errorf("store: could not record that a code was refused: %w", logErr)
	}
	return err
}

// codeTx knows that the code is used only once the transaction is committed.
type codeTx struct {
	pgx.Tx
	code *CodeInUse
}

func (t *codeTx) Commit(ctx context.Context) error {
	err := t.Tx.Commit(ctx)
	if err == nil {
		t.code.used = true
	}
	return err
}
