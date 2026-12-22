package store

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"github.com/google/uuid"

	"github.com/abradner/chuvar/backend/internal/custody"
)

// Keys are the data keys a Store seals columns with.
type Keys struct {
	// Secrets seals reviewer TOTP secrets.
	Secrets *custody.Key
	// Vault seals what chuvar was told: facts, proposals, justifications.
	Vault *custody.Key
}

// Destroy wipes both keys.
func (k Keys) Destroy() {
	for _, key := range []*custody.Key{k.Secrets, k.Vault} {
		if key != nil {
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

// seal encrypts plain for one column of one row. Without a key it refuses:
// leaving the sealed column empty would look like a row nobody has sealed yet.
func (s *Store) seal(c sealedColumn, rowID string, plain []byte) ([]byte, error) {
	if s.keys.Vault == nil {
		return nil, fmt.Errorf("store: cannot write %s.%s without the vault key (build the Store with NewSealed)", c.table, c.column)
	}
	padded := pad(plain)
	defer clear(padded)
	sealed, err := s.keys.Vault.SealAAD(padded, c.binding(rowID))
	if err != nil {
		return nil, fmt.Errorf("store: seal %s.%s: %w", c.table, c.column, err)
	}
	return sealed, nil
}

// open reverses seal.
func (s *Store) open(c sealedColumn, rowID string, sealed []byte) ([]byte, error) {
	if s.keys.Vault == nil {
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

func (s *Store) sealFact(id, content, summary string, embedding []float32) (out sealedFact, err error) {
	if out.content, err = s.seal(sealedFactContent, id, []byte(content)); err != nil {
		return sealedFact{}, err
	}
	if summary != "" {
		if out.summary, err = s.seal(sealedFactSummary, id, []byte(summary)); err != nil {
			return sealedFact{}, err
		}
	}
	if len(embedding) > 0 {
		if out.embedding, err = s.seal(sealedFactEmbedding, id, encodeEmbedding(embedding)); err != nil {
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
