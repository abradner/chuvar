package store

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/abradner/chuvar/backend/internal/custody"
	"github.com/abradner/chuvar/backend/internal/store/sqlcgen"
)

// Keys are the data keys a Store seals columns with.
type Keys struct {
	// Secrets seals reviewer TOTP secrets.
	Secrets DataKey
	// Vault seals what chuvar was told: facts, proposals, justifications.
	Vault DataKey
}

// DataKey is a data key and the id of its row in data_keys. The id is how a write
// finds out that the key has been replaced since the Store got it.
type DataKey struct {
	ID string
	*custody.Key
}

// Destroy wipes both keys.
func (k Keys) Destroy() {
	for _, key := range []DataKey{k.Secrets, k.Vault} {
		if key.Key != nil {
			key.Destroy()
		}
	}
}

// The columns sealed under Keys.Vault. The names are part of the stored format
// (custody.Binding): a value sealed for one of them opens only there, so they
// must stay as they are even if a migration renames the column.
type sealedColumn struct{ table, column string }

var (
	sealedFactContent   = sealedColumn{"facts", "content_enc"}
	sealedFactSummary   = sealedColumn{"facts", "summary_enc"}
	sealedFactEmbedding = sealedColumn{"facts", "embedding_enc"}
	sealedDiffContent   = sealedColumn{"staged_diffs", "content_enc"}
	sealedJustification = sealedColumn{"grant_requests", "justification_enc"}
)

func (c sealedColumn) binding(rowID string) custody.Binding {
	return custody.Binding{Table: c.table, Column: c.column, RowID: rowID}
}

// padStep is the granularity of a sealed value's length, which anyone reading
// the database can see.
const padStep = 64

// pad prefixes plain with its length and fills up with zeros to a multiple of
// padStep.
func pad(plain []byte) []byte {
	n := 4 + len(plain)
	out := make([]byte, (n+padStep-1)/padStep*padStep)
	binary.BigEndian.PutUint32(out, uint32(len(plain)))
	copy(out[4:], plain)
	return out
}

func unpad(padded []byte) ([]byte, error) {
	if len(padded) < 4 || uint64(binary.BigEndian.Uint32(padded)) > uint64(len(padded)-4) {
		return nil, errors.New("store: a sealed value opened but its length is wrong")
	}
	return padded[4 : 4+binary.BigEndian.Uint32(padded)], nil
}

// newRowID makes the id of a row that will hold a sealed value. The value is
// sealed for the id, so the database cannot be the one to choose it.
func newRowID() (string, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return "", fmt.Errorf("store: new row id: %w", err)
	}
	return id.String(), nil
}

// ErrDataKeyReplaced means this process unlocked the vault before
// Store.ReplaceKeys ran. What it would seal now, nobody could open.
var ErrDataKeyReplaced = errors.New("store: the vault's keys have been replaced since this process started; " +
	"restart it with the new custody key")

// sealer encrypts what one transaction writes. Store.sealer is the only way to
// get one, so nothing is sealed under a key that has been replaced.
type sealer struct{ key *custody.Key }

// sealer returns the sealer for the transaction q belongs to, and holds off a
// replacement of the key until that transaction ends. Call it before the
// transaction locks anything else, or it and Store.ReplaceKeys can deadlock.
// Store.begin is an exception: it has locked the reviewer's own row by then, if
// the request came with a one-time code. Then Postgres ends one of the two, and
// undoes it. Apiserver has to be stopped for a replacement anyway.
//
// Without a key it refuses: leaving a sealed column empty would look like a row
// nobody has sealed yet, and writing a secret readable is what sealing prevents.
func (s *Store) sealer(ctx context.Context, q *sqlcgen.Queries, purpose string) (sealer, error) {
	key := s.keys.Vault
	if purpose == DataKeyPurposeSecrets {
		key = s.keys.Secrets
	}
	if key.Key == nil {
		return sealer{}, fmt.Errorf("store: cannot write a sealed value without the %q data key (build the Store with NewSealed)", purpose)
	}
	switch _, err := q.HoldDataKey(ctx, sqlcgen.HoldDataKeyParams{Purpose: purpose, ID: key.ID}); {
	case errors.Is(err, pgx.ErrNoRows):
		return sealer{}, ErrDataKeyReplaced
	case err != nil:
		return sealer{}, fmt.Errorf("store: check the %q data key: %w", purpose, err)
	}
	return sealer{key: key.Key}, nil
}

// seal encrypts plain for one column of one row.
func (sl sealer) seal(c sealedColumn, rowID string, plain []byte) ([]byte, error) {
	padded := pad(plain)
	defer clear(padded)
	sealed, err := sl.key.SealAAD(padded, c.binding(rowID))
	if err != nil {
		return nil, fmt.Errorf("store: seal %s.%s: %w", c.table, c.column, err)
	}
	return sealed, nil
}

// open reverses seal.
func (s *Store) open(c sealedColumn, rowID string, sealed []byte) ([]byte, error) {
	if s.keys.Vault.Key == nil {
		return nil, fmt.Errorf("store: cannot read %s.%s without the vault key (build the Store with NewSealed)", c.table, c.column)
	}
	padded, err := s.keys.Vault.OpenAAD(sealed, c.binding(rowID))
	if err != nil {
		return nil, fmt.Errorf("store: open %s.%s of row %s: %w", c.table, c.column, rowID, err)
	}
	return unpad(padded)
}

// sealedFact is the content of one facts row, sealed for it. summary and
// embedding are nil if the fact has none.
type sealedFact struct{ content, summary, embedding []byte }

func (sl sealer) sealFact(id, content, summary string, embedding []float32) (out sealedFact, err error) {
	if out.content, err = sl.seal(sealedFactContent, id, []byte(content)); err != nil {
		return sealedFact{}, err
	}
	if summary != "" {
		if out.summary, err = sl.seal(sealedFactSummary, id, []byte(summary)); err != nil {
			return sealedFact{}, err
		}
	}
	if len(embedding) > 0 {
		if out.embedding, err = sl.seal(sealedFactEmbedding, id, encodeEmbedding(embedding)); err != nil {
			return sealedFact{}, err
		}
	}
	return out, nil
}

// encodeEmbedding is the stored form of an embedding: its numbers as
// little-endian float32.
func encodeEmbedding(v []float32) []byte {
	out := make([]byte, 0, 4*len(v))
	for _, f := range v {
		out = binary.LittleEndian.AppendUint32(out, math.Float32bits(f))
	}
	return out
}

func decodeEmbedding(b []byte) ([]float32, error) {
	if len(b)%4 != 0 {
		return nil, fmt.Errorf("store: a sealed embedding has %d bytes, which is not a whole number of values", len(b))
	}
	out := make([]float32, len(b)/4)
	for i := range out {
		out[i] = math.Float32frombits(binary.LittleEndian.Uint32(b[4*i:]))
	}
	return out, nil
}
