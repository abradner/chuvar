package store

import (
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pgvector/pgvector-go"

	"github.com/abradner/chuvar/backend/internal/ranker"
	"github.com/abradner/chuvar/backend/internal/store/sqlcgen"
)

type Store struct {
	pool *pgxpool.Pool
	q    *sqlcgen.Queries

	// keys seal and open the sealed columns. Empty is a legitimate state: a
	// caller that never touches a sealed value shouldn't have to hold key
	// material to get a Store. The methods that do need a key fail closed rather
	// than falling back to plaintext; see VerifyReviewerTOTP and seal.
	keys Keys

	// facts are the decrypted facts that search and the duplicate checks compare.
	// Only what has been committed goes in.
	facts *ranker.Ranker

	// codes limits wrong one-time codes, assertions only how many failed ones are recorded.
	codes, assertions *attempts
}

// New returns a Store with no sealing key. Methods that read or write sealed
// columns will refuse to run — deliberately, since the alternative to sealing
// is storing the secret in the clear.
func New(pool *pgxpool.Pool) *Store {
	s := &Store{pool: pool, q: sqlcgen.New(pool), facts: ranker.New(embeddingDim)}
	s.codes, s.assertions = s.newAttempts("code"), s.newAttempts("passkey")
	return s
}

// NewSealed returns a Store that can seal and open columns under the given data
// keys, which callers obtain from Unlock.
func NewSealed(pool *pgxpool.Pool, keys Keys) *Store {
	s := New(pool)
	s.keys = keys
	return s
}

// embeddingDim must match the `vector(384)` column in the facts table
// (internal/db/migrations) and embed.Dim. Not imported from the embed package
// directly — store shouldn't depend on it just for a constant it can state
// locally, since store's job is to persist whatever embedding it's handed, not to
// know how embeddings are produced.
const embeddingDim = 384

// checkEmbedding refuses an embedding of the wrong size. An empty one is allowed: that
// is the degraded mode without an embedder.
func checkEmbedding(embedding []float32) error {
	if len(embedding) != 0 && len(embedding) != embeddingDim {
		return fmt.Errorf("store: embedding has %d dimensions, want %d", len(embedding), embeddingDim)
	}
	return nil
}

// toVectorParam converts an embedding into a query parameter: nil (SQL NULL) for
// an empty embedding or a pgvector.Vector for a correctly-sized one. Only writing
// the readable column of a new fact needs it.
func toVectorParam(embedding []float32) (*pgvector.Vector, error) {
	if err := checkEmbedding(embedding); err != nil || len(embedding) == 0 {
		return nil, err
	}
	v := pgvector.NewVector(embedding)
	return &v, nil
}

// toTimestamptz adapts a nullable Go time into the pgtype wrapper sqlc generates
// for a couple of INSERT/UPDATE parameters bound to nullable timestamptz columns
// (input-side nullability inference doesn't consistently pick up this package's
// sqlc.yaml overrides the way output-column scanning does — see grants.go and
// staged_diffs.go's two call sites).
func toTimestamptz(t *time.Time) pgtype.Timestamptz {
	if t == nil {
		return pgtype.Timestamptz{}
	}
	return pgtype.Timestamptz{Time: *t, Valid: true}
}
