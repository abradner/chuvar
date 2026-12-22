package custody

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// bindingVersion prefixes every encoded Binding, so that a later change to the
// encoding cannot produce bytes that collide with this one.
const bindingVersion = "chuvar/binding/v1"

// ErrIncompleteBinding is returned when a Binding is missing a field. A sealed
// value whose place is only partly named can be moved within the unnamed part,
// so an empty field is a caller bug and never a wildcard.
var ErrIncompleteBinding = errors.New("custody: binding needs a table, a column and a row id")

// Binding names the one place a sealed value belongs: a column of a row.
//
// SealAAD authenticates it alongside the ciphertext without storing it, and
// OpenAAD must be given the same Binding to succeed. The adversary is someone
// who can write to the database but does not hold the key. Without a binding
// they can copy a sealed value onto another row, and this process will decrypt
// it there: a fact sealed under one scope gets disclosed under another row's
// scopes, with no key ever leaving custody.
//
// What it does not cover: putting an older sealed value back into the same
// column of the same row (a rollback), deleting a row, or editing readable
// data such as a fact's scopes. None of those is noticed here.
//
// These strings are part of the stored format even though they are not stored.
// Renaming a table or column in a migration, or spelling the same id another
// way (a UUID in upper case), makes every value sealed under the old spelling
// unopenable. Keep the names as they were when the value was sealed, or seal it
// again.
type Binding struct {
	Table  string
	Column string
	// RowID is the row's stable identity, normally its primary key. It has to be
	// known before sealing, so callers generate the id rather than leaving it to
	// a database default.
	RowID string
}

// aad encodes the binding as additional authenticated data. Each field carries
// its own length: joining them with a separator would let two different places
// encode alike whenever a field contains that separator.
func (b Binding) aad() ([]byte, error) {
	if b.Table == "" || b.Column == "" || b.RowID == "" {
		return nil, ErrIncompleteBinding
	}
	out := []byte(bindingVersion)
	for _, field := range []string{b.Table, b.Column, b.RowID} {
		out = binary.BigEndian.AppendUint64(out, uint64(len(field)))
		out = append(out, field...)
	}
	return out, nil
}

// SealAAD encrypts plaintext so that it opens only under the same key and the
// same Binding. The output has Seal's shape, nonce||ciphertext||tag; the
// binding is not stored in it.
func (k *Key) SealAAD(plaintext []byte, b Binding) ([]byte, error) {
	aad, err := b.aad()
	if err != nil {
		return nil, err
	}
	return k.seal(plaintext, aad)
}

// OpenAAD reverses SealAAD. It fails when the key is wrong, the blob was
// altered, or the blob was sealed for a different place. AES-GCM reports all
// three as the same failure, so the error names the place that was asked for
// and does not guess which of them happened.
func (k *Key) OpenAAD(blob []byte, b Binding) ([]byte, error) {
	aad, err := b.aad()
	if err != nil {
		return nil, err
	}
	plaintext, err := k.open(blob, aad)
	if err != nil {
		return nil, fmt.Errorf("%w (expected a value sealed for %s.%s, row %q)", err, b.Table, b.Column, b.RowID)
	}
	return plaintext, nil
}

// WrapAAD is Wrap with a Binding: a wrapped key copied onto another row of its
// table does not unwrap there.
func (k *Key) WrapAAD(dek []byte, b Binding) ([]byte, error) {
	if err := checkKeyMaterial(dek); err != nil {
		return nil, err
	}
	return k.SealAAD(dek, b)
}

// UnwrapAAD recovers a key wrapped by WrapAAD and returns it ready to use.
func (k *Key) UnwrapAAD(wrapped []byte, b Binding) (*Key, error) {
	raw, err := k.OpenAAD(wrapped, b)
	if err != nil {
		return nil, err
	}
	return NewKey(raw)
}
