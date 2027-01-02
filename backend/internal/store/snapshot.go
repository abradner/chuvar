package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/abradner/chuvar/backend/internal/store/sqlcgen"
)

// snapshot runs read with queries that all see the database as it was at the first
// of them. It is read-only, so it has no code to use up and nothing to commit
// (compare Store.begin). Use q for everything in read: a second connection would see
// something newer, and waiting for one while holding the first can block every
// request.
func (s *Store) snapshot(ctx context.Context, read func(q *sqlcgen.Queries) error) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return fmt.Errorf("store: begin tx: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // it has only read
	return read(s.q.WithTx(tx))
}
