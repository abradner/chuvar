// Package custody holds chuvar's root key material and the AEAD primitive that
// seals secrets under it.
//
// The shape is an envelope: a Backend supplies the master key (KEK) at service
// boot; that key wraps a data-encryption key (DEK) stored alongside the data it
// protects. Rotating the master key rewraps the DEK — it does not re-encrypt
// the data. That property is why the envelope exists at all, and it's what
// makes the eventual multi-factor story (passphrase, cold-stored recovery
// phrase, hardware token — each wrapping the same DEK independently) additive
// rather than a migration.
//
// Threat model: this package defends the at-rest case — an attacker who reads
// `pgdata` bytes, a stolen backup, or a process holding DB credentials but not
// the master key. See CLAUDE.md principles 3 and 9, and the Agent Capability
// Broker decision log (2026-08-01 entries) in docs/capability-broker.md for
// the full statement.
//
// In memory, a Key's raw bytes live in one guarded, locked page (memguard) and
// are wiped by Destroy. That narrows the exposure and does not close it, stated
// plainly because an aspirational security claim is a bug (CLAUDE.md
// principle 8):
//
//   - Every Seal and Open expands the raw key into an AES key schedule on the
//     ordinary heap. Go offers no way to wipe it, so copies linger until the
//     memory is reused, including for a while after Destroy.
//   - A Backend hands its key over in an ordinary slice. NewKey clears that
//     slice, but not copies made on the way (an age passphrase, for one, is a
//     string, which cannot be cleared).
//   - The page lock keeps the raw key out of swap, not the copies above.
//
// The control that covers all of these against another process of the same user
// is process-wide: internal/memhygiene, which a binary holding keys calls first
// thing at boot.
package custody

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"sync"

	"github.com/awnumar/memguard"
)

// KeyLen is the length of every key this package handles — master keys and
// DEKs alike — in bytes. 32 bytes selects AES-256 in NewKey below.
const KeyLen = 32

// ErrKeyLen is returned when key material is the wrong size. Callers reading
// keys from storage should treat this as corruption, not as a retryable error.
var ErrKeyLen = fmt.Errorf("custody: key must be exactly %d bytes", KeyLen)

// ErrZeroKey is returned for key material that is all zero bytes. Random key
// material never is, but a slice that NewKey has already cleared always is, and
// wrapping or using one would seal data under a key anybody can guess.
var ErrZeroKey = errors.New("custody: key material is all zeroes; was this slice already handed to NewKey?")

// checkKeyMaterial refuses raw bytes that cannot be a key.
func checkKeyMaterial(raw []byte) error {
	if len(raw) != KeyLen {
		return ErrKeyLen
	}
	if subtle.ConstantTimeCompare(raw, make([]byte, KeyLen)) == 1 {
		return ErrZeroKey
	}
	return nil
}

// ErrKeyDestroyed is returned by every operation on a Key after Destroy.
var ErrKeyDestroyed = errors.New("custody: key has been destroyed")

// Key is symmetric key material held in guarded memory. The same type serves as
// both master key and DEK: wrapping a DEK is just sealing its bytes under the
// master key, so one primitive covers both jobs.
//
// A Key is safe for concurrent use, including Destroy during a Seal or Open:
// the operation in flight finishes and later ones return ErrKeyDestroyed. The
// exception is running out of locked memory; see NewKey.
//
// Each Key occupies one locked page until Destroy. Dropping one without calling
// it leaks the page for the life of the process.
type Key struct {
	// mu keeps Destroy from unmapping the page while an operation reads it.
	// Reading an unmapped page is a crash Go cannot recover from.
	mu  sync.RWMutex
	buf *memguard.LockedBuffer
}

// NewKey moves raw key material into guarded memory. It takes ownership of raw
// and clears it, on failure as well as success, so the caller's slice is not
// left behind as a second copy.
//
// Locked memory is limited per process. Running out makes memguard wipe and
// unmap every guarded buffer in the process before it panics. NewKey turns the
// panic into an error, but every Key created earlier is gone by then, and an
// operation using one at that moment crashes the process, because memguard does
// not take the Key's lock. So create keys at boot or in an operator command,
// before anything uses them, and treat this error as fatal. Do not call NewKey
// while serving requests.
func NewKey(raw []byte) (key *Key, err error) {
	defer clear(raw)
	if err := checkKeyMaterial(raw); err != nil {
		return nil, err
	}
	defer func() {
		if r := recover(); r != nil {
			key, err = nil, fmt.Errorf("custody: allocating guarded memory failed, most likely because the "+
				"locked-memory limit (ulimit -l) is exhausted; every key held by this process has been wiped: %v", r)
		}
	}()

	buf := memguard.NewBuffer(KeyLen)
	if buf.Size() != KeyLen {
		return nil, errors.New("custody: guarded memory returned no usable buffer")
	}
	buf.Copy(raw)

	return &Key{buf: buf}, nil
}

// Destroy wipes the raw key and releases its page. It waits for operations in
// flight and may be called more than once. See the package comment for the
// copies it cannot reach.
func (k *Key) Destroy() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.buf.Destroy()
}

// cipher expands the guarded key for a single operation. The expanded form is
// not kept: a Key that held on to it would go on working after Destroy. Callers
// hold k.mu.
func (k *Key) cipher() (cipher.AEAD, error) {
	if !k.buf.IsAlive() {
		return nil, ErrKeyDestroyed
	}
	block, err := aes.NewCipher(k.buf.Bytes())
	if err != nil {
		return nil, fmt.Errorf("custody: new cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("custody: new gcm: %w", err)
	}
	return aead, nil
}

// GenerateKey returns fresh random key material suitable for NewKey.
func GenerateKey() ([]byte, error) {
	raw := make([]byte, KeyLen)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("custody: generate key: %w", err)
	}
	return raw, nil
}

// Seal encrypts plaintext, returning nonce||ciphertext||tag as one blob.
//
// The nonce is random per call rather than a counter: a counter would have to
// survive process restarts and be coordinated across whoever holds the key,
// and getting that wrong silently destroys GCM's security. Random 96-bit
// nonces are safe well past any volume chuvar will see for a single key.
//
// Seal does not tie the value to where it is stored. For anything kept in a
// database row, use SealAAD.
func (k *Key) Seal(plaintext []byte) ([]byte, error) {
	return k.seal(plaintext, nil)
}

func (k *Key) seal(plaintext, aad []byte) ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	aead, err := k.cipher()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("custody: nonce: %w", err)
	}
	// Seal appends to its first argument, so passing the nonce itself both
	// prefixes the output and avoids a second allocation.
	return aead.Seal(nonce, nonce, plaintext, aad), nil
}

// Open reverses Seal. A failure here means the blob was produced under a
// different key or has been tampered with; both are fatal to the caller, and
// neither is distinguishable from the other by design.
func (k *Key) Open(blob []byte) ([]byte, error) {
	return k.open(blob, nil)
}

func (k *Key) open(blob, aad []byte) ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	aead, err := k.cipher()
	if err != nil {
		return nil, err
	}
	ns := aead.NonceSize()
	if len(blob) < ns {
		return nil, errors.New("custody: sealed blob is shorter than its nonce")
	}
	plaintext, err := aead.Open(nil, blob[:ns], blob[ns:], aad)
	if err != nil {
		return nil, fmt.Errorf("custody: open: %w", err)
	}
	return plaintext, nil
}

// Wrap seals a DEK's raw bytes under this key. Named separately from Seal
// because the distinction is load-bearing when reading call sites: wrapped
// DEKs are safe to store next to the data, sealed values are the data.
func (k *Key) Wrap(dek []byte) ([]byte, error) {
	if err := checkKeyMaterial(dek); err != nil {
		return nil, err
	}
	return k.Seal(dek)
}

// Unwrap recovers a DEK wrapped by Wrap and returns it ready to use.
func (k *Key) Unwrap(wrapped []byte) (*Key, error) {
	raw, err := k.Open(wrapped)
	if err != nil {
		return nil, err
	}
	return NewKey(raw)
}
