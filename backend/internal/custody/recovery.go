package custody

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
)

// A recovery phrase is the way back in when the custody key is lost: 160 random
// bits, written as 36 letters and digits, the last 4 of which are a checksum.
//
// Chuvar generates it and never accepts one a person made up. A copy of the
// database lets anyone guess at the phrase offline for as long as they like,
// which is hopeless against 160 random bits and quick against a memorable
// sentence. That is also why RecoveryKey does not stretch it with a slow hash:
// stretching buys time only for secrets that can be guessed.
const (
	recoverySecretLen   = 20 // bytes; 32 characters of base32
	recoveryChecksumLen = 4  // characters; 20 bits
	recoveryGroupLen    = 4

	// Both strings are part of what a phrase means. Changing either makes every
	// phrase already written down useless.
	recoveryChecksumDomain = "chuvar/recovery-phrase/v1"
	recoveryKeyInfo        = "chuvar/recovery-key/v1"
)

// ErrRecoveryPhrase means the phrase was mistyped or is incomplete. It says
// nothing about whether a correctly typed phrase opens a given vault.
var ErrRecoveryPhrase = errors.New("custody: that is not a recovery phrase")

// A–Z and 2–7: no 0, 1, 8 or 9, so nothing in it can be misread as O, I or B.
var recoveryEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewRecoveryPhrase returns a fresh phrase, in groups of four for copying by
// hand. It is a string, so it cannot be cleared from memory afterwards.
func NewRecoveryPhrase() (string, error) {
	secret := make([]byte, recoverySecretLen)
	defer clear(secret)
	if _, err := rand.Read(secret); err != nil {
		return "", fmt.Errorf("custody: generate recovery phrase: %w", err)
	}
	return formatRecoveryPhrase(secret), nil
}

func formatRecoveryPhrase(secret []byte) string {
	chars := recoveryEncoding.EncodeToString(secret) + recoveryChecksum(secret)
	var groups []string
	for len(chars) > 0 {
		groups = append(groups, chars[:recoveryGroupLen])
		chars = chars[recoveryGroupLen:]
	}
	return strings.Join(groups, "-")
}

// RecoveryKey derives the wrapping key from a phrase. Case, spaces and hyphens
// do not matter.
func RecoveryKey(phrase string) (*Key, error) {
	secret, err := parseRecoveryPhrase(phrase)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	raw, err := hkdf.Key(sha256.New, secret, nil, recoveryKeyInfo, KeyLen)
	if err != nil {
		return nil, fmt.Errorf("custody: derive recovery key: %w", err)
	}
	return NewKey(raw)
}

func parseRecoveryPhrase(phrase string) ([]byte, error) {
	chars := strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "\t", "").Replace(strings.TrimSpace(phrase)))
	dataLen := recoveryEncoding.EncodedLen(recoverySecretLen)
	if want := dataLen + recoveryChecksumLen; len(chars) != want {
		return nil, fmt.Errorf("%w: it has %d letters and digits, want %d", ErrRecoveryPhrase, len(chars), want)
	}
	secret, err := recoveryEncoding.DecodeString(chars[:dataLen])
	if err != nil {
		// Not the decoder's own error, which would quote part of the phrase.
		return nil, fmt.Errorf("%w: only the letters A to Z and the digits 2 to 7 appear in one", ErrRecoveryPhrase)
	}
	if recoveryChecksum(secret) != chars[dataLen:] {
		clear(secret)
		return nil, fmt.Errorf("%w: the last group does not match the rest, so something is mistyped", ErrRecoveryPhrase)
	}
	return secret, nil
}

func recoveryChecksum(secret []byte) string {
	h := sha256.New()
	h.Write([]byte(recoveryChecksumDomain))
	h.Write(secret)
	return recoveryEncoding.EncodeToString(h.Sum(nil))[:recoveryChecksumLen]
}
