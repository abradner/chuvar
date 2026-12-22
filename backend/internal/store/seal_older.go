package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/pgvector/pgvector-go"

	"github.com/abradner/chuvar/backend/internal/store/sqlcgen"
)

// sealPageSize is how many rows are read, and sealed in one transaction, at a time.
const sealPageSize = 200

// ErrSealedCopyWrong means a sealed value is missing, does not open, or differs
// from the readable value beside it.
var ErrSealedCopyWrong = errors.New("store: sealed copies do not match the readable values")

// SealReport counts rows, over all tables.
type SealReport struct{ Sealed, Checked int }

// SealOlderRows seals every row that was written before the _enc columns existed,
// then opens every sealed value and compares it with the readable one. The
// readable columns are to be dropped one day, and from then on the sealed value is
// the only one, so being present is not enough. A pass covers the rows it saw: it
// says nothing about what another process writes during or after it.
//
// Each page of rows is its own transaction, so a run that is interrupted keeps
// what it finished, and the next one carries on. A value that is already there is
// never replaced, even if it is wrong: that is for the operator to look into
// (docs/operations.md, "When sealed copies do not match").
func (s *Store) SealOlderRows(ctx context.Context) (SealReport, error) {
	return s.sealOlderRows(ctx, sealPageSize)
}

func (s *Store) sealOlderRows(ctx context.Context, pageSize int32) (report SealReport, err error) {
	for _, seal := range []func(context.Context, int32) (int, error){s.sealOlderFacts, s.sealOlderDiffs, s.sealOlderGrantRequests} {
		n, err := seal(ctx, pageSize)
		report.Sealed += n
		if err != nil {
			return report, err
		}
	}
	var wrong wrongCopies
	for _, check := range []func(context.Context, int32, *wrongCopies) (int, error){s.checkFacts, s.checkDiffs, s.checkGrantRequests} {
		n, err := check(ctx, pageSize, &wrong)
		report.Checked += n
		if err != nil {
			return report, err
		}
	}
	return report, wrong.err()
}

// eachPage calls do with every page of a table that list returns in id order.
func eachPage[T any](list func(after *string) ([]T, error), id func(T) string, do func([]T) error) error {
	var after *string
	for {
		rows, err := list(after)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		if err := do(rows); err != nil {
			return err
		}
		last := id(rows[len(rows)-1])
		after = &last
	}
}

// sealPages runs seal, in one transaction per page, for the rows list returns.
// seal returns how many rows it changed.
func sealPages[T any](ctx context.Context, s *Store, table string, list func(after *string) ([]T, error), id func(T) string, seal func(*sqlcgen.Queries, sealer, T) (int64, error)) (int, error) {
	total := 0
	err := eachPage(list, id, func(rows []T) error {
		tx, err := s.pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback(ctx) //nolint:errcheck // no-op if already committed
		q := s.q.WithTx(tx)
		sl, err := s.sealer(ctx, q, DataKeyPurposeVault)
		if err != nil {
			return err
		}
		sealed := 0
		for _, row := range rows {
			n, err := seal(q, sl, row)
			if err != nil {
				return fmt.Errorf("row %s: %w", id(row), err)
			}
			sealed += int(n)
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		total += sealed
		return nil
	})
	if err != nil {
		return total, fmt.Errorf("store: seal older rows of %s: %w", table, err)
	}
	return total, nil
}

func (s *Store) sealOlderFacts(ctx context.Context, pageSize int32) (int, error) {
	return sealPages(ctx, s, "facts",
		func(after *string) ([]sqlcgen.ListUnsealedFactsRow, error) {
			return s.q.ListUnsealedFacts(ctx, sqlcgen.ListUnsealedFactsParams{After: after, Lim: pageSize})
		},
		func(r sqlcgen.ListUnsealedFactsRow) string { return r.ID },
		func(q *sqlcgen.Queries, sl sealer, r sqlcgen.ListUnsealedFactsRow) (int64, error) {
			sealed, err := sl.sealFact(r.ID, r.Content, deref(r.Summary), vectorSlice(r.Embedding))
			if err != nil {
				return 0, err
			}
			return q.SealFactRow(ctx, sqlcgen.SealFactRowParams{
				ID: r.ID, ContentEnc: sealed.content, SummaryEnc: sealed.summary, EmbeddingEnc: sealed.embedding,
			})
		})
}

func (s *Store) sealOlderDiffs(ctx context.Context, pageSize int32) (int, error) {
	return sealPages(ctx, s, "staged_diffs",
		func(after *string) ([]sqlcgen.ListUnsealedDiffsRow, error) {
			return s.q.ListUnsealedDiffs(ctx, sqlcgen.ListUnsealedDiffsParams{After: after, Lim: pageSize})
		},
		func(r sqlcgen.ListUnsealedDiffsRow) string { return r.ID },
		func(q *sqlcgen.Queries, sl sealer, r sqlcgen.ListUnsealedDiffsRow) (int64, error) {
			sealed, err := sl.seal(sealedDiffContent, r.ID, []byte(r.Content))
			if err != nil {
				return 0, err
			}
			return q.SealDiffRow(ctx, sqlcgen.SealDiffRowParams{ID: r.ID, ContentEnc: sealed})
		})
}

func (s *Store) sealOlderGrantRequests(ctx context.Context, pageSize int32) (int, error) {
	return sealPages(ctx, s, "grant_requests",
		func(after *string) ([]sqlcgen.ListUnsealedGrantRequestsRow, error) {
			return s.q.ListUnsealedGrantRequests(ctx, sqlcgen.ListUnsealedGrantRequestsParams{After: after, Lim: pageSize})
		},
		func(r sqlcgen.ListUnsealedGrantRequestsRow) string { return r.ID },
		func(q *sqlcgen.Queries, sl sealer, r sqlcgen.ListUnsealedGrantRequestsRow) (int64, error) {
			sealed, err := sl.seal(sealedJustification, r.ID, []byte(r.Justification))
			if err != nil {
				return 0, err
			}
			return q.SealGrantRequestRow(ctx, sqlcgen.SealGrantRequestRowParams{ID: r.ID, JustificationEnc: sealed})
		})
}

func (s *Store) checkFacts(ctx context.Context, pageSize int32, wrong *wrongCopies) (n int, err error) {
	err = eachPage(
		func(after *string) ([]sqlcgen.ListFactsToCheckRow, error) {
			return s.q.ListFactsToCheck(ctx, sqlcgen.ListFactsToCheckParams{After: after, Lim: pageSize})
		},
		func(r sqlcgen.ListFactsToCheckRow) string { return r.ID },
		func(rows []sqlcgen.ListFactsToCheckRow) error {
			for _, r := range rows {
				n++
				wrong.add(sealedFactContent, r.ID, s.checkCopy(sealedFactContent, r.ID, r.ContentEnc, []byte(r.Content), false))
				wrong.add(sealedFactSummary, r.ID, s.checkCopy(sealedFactSummary, r.ID, r.SummaryEnc, []byte(deref(r.Summary)), true))
				wrong.add(sealedFactEmbedding, r.ID, s.checkCopy(sealedFactEmbedding, r.ID, r.EmbeddingEnc, encodeEmbedding(vectorSlice(r.Embedding)), true))
			}
			return nil
		})
	if err != nil {
		return n, fmt.Errorf("store: check facts: %w", err)
	}
	return n, nil
}

func (s *Store) checkDiffs(ctx context.Context, pageSize int32, wrong *wrongCopies) (n int, err error) {
	err = eachPage(
		func(after *string) ([]sqlcgen.ListDiffsToCheckRow, error) {
			return s.q.ListDiffsToCheck(ctx, sqlcgen.ListDiffsToCheckParams{After: after, Lim: pageSize})
		},
		func(r sqlcgen.ListDiffsToCheckRow) string { return r.ID },
		func(rows []sqlcgen.ListDiffsToCheckRow) error {
			for _, r := range rows {
				n++
				wrong.add(sealedDiffContent, r.ID, s.checkCopy(sealedDiffContent, r.ID, r.ContentEnc, []byte(r.Content), false))
			}
			return nil
		})
	if err != nil {
		return n, fmt.Errorf("store: check staged_diffs: %w", err)
	}
	return n, nil
}

func (s *Store) checkGrantRequests(ctx context.Context, pageSize int32, wrong *wrongCopies) (n int, err error) {
	err = eachPage(
		func(after *string) ([]sqlcgen.ListGrantRequestsToCheckRow, error) {
			return s.q.ListGrantRequestsToCheck(ctx, sqlcgen.ListGrantRequestsToCheckParams{After: after, Lim: pageSize})
		},
		func(r sqlcgen.ListGrantRequestsToCheckRow) string { return r.ID },
		func(rows []sqlcgen.ListGrantRequestsToCheckRow) error {
			for _, r := range rows {
				n++
				wrong.add(sealedJustification, r.ID, s.checkCopy(sealedJustification, r.ID, r.JustificationEnc, []byte(r.Justification), false))
			}
			return nil
		})
	if err != nil {
		return n, fmt.Errorf("store: check grant_requests: %w", err)
	}
	return n, nil
}

// checkCopy reports what is wrong with a sealed value, without quoting any of it.
// optional is for the columns where an absent value is NULL in both forms.
func (s *Store) checkCopy(c sealedColumn, id string, sealed, readable []byte, optional bool) error {
	if sealed == nil {
		if optional && len(readable) == 0 {
			return nil
		}
		return errors.New("is missing")
	}
	got, err := s.open(c, id, sealed)
	if err != nil {
		return errors.New("does not open")
	}
	defer clear(got)
	if !bytes.Equal(got, readable) {
		return errors.New("differs")
	}
	return nil
}

// wrongCopies counts bad sealed values and keeps the first few to show.
type wrongCopies struct {
	n     int
	shown []string
}

func (w *wrongCopies) add(c sealedColumn, id string, problem error) {
	if problem == nil {
		return
	}
	w.n++
	if len(w.shown) < 5 {
		w.shown = append(w.shown, fmt.Sprintf("%s.%s of row %s %s", c.table, c.column, id, problem))
	}
}

func (w *wrongCopies) err() error {
	if w.n == 0 {
		return nil
	}
	return fmt.Errorf("%w: %d wrong, starting with: %s. See \"When sealed copies do not match\" in docs/operations.md",
		ErrSealedCopyWrong, w.n, strings.Join(w.shown, "; "))
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func vectorSlice(v *pgvector.Vector) []float32 {
	if v == nil {
		return nil
	}
	return v.Slice()
}
