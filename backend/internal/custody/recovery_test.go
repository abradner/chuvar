package custody

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRecoveryPhrase_OpensWhatItSealed(t *testing.T) {
	phrase, err := NewRecoveryPhrase()
	require.NoError(t, err)
	require.Regexp(t, `^([A-Z2-7]{4}-){8}[A-Z2-7]{4}$`, phrase)

	k, err := RecoveryKey(phrase)
	require.NoError(t, err)
	t.Cleanup(k.Destroy)
	sealed, err := k.Seal([]byte("x"))
	require.NoError(t, err)

	for name, typed := range map[string]string{
		"as shown":            phrase,
		"lower case":          strings.ToLower(phrase),
		"no hyphens":          strings.ReplaceAll(phrase, "-", ""),
		"spaces and new line": " " + strings.ReplaceAll(phrase, "-", " ") + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			again, err := RecoveryKey(typed)
			require.NoError(t, err)
			defer again.Destroy()
			got, err := again.Open(sealed)
			require.NoError(t, err)
			require.Equal(t, []byte("x"), got)
		})
	}

	other, err := NewRecoveryPhrase()
	require.NoError(t, err)
	require.NotEqual(t, phrase, other)
}

func TestRecoveryKey_CatchesTypingMistakes(t *testing.T) {
	phrase := formatRecoveryPhrase(bytes.Repeat([]byte{0x5a}, recoverySecretLen))
	swapped := phrase[:5] + string(phrase[6]) + string(phrase[5]) + phrase[7:]
	require.NotEqual(t, phrase, swapped)

	for name, typed := range map[string]string{
		"empty":               "",
		"group missing":       phrase[5:],
		"group twice":         phrase + "-" + phrase[:4],
		"letters swapped":     swapped,
		"a zero for an O":     "0" + phrase[1:],
		"one letter changed":  flip(phrase, 0),
		"checksum changed":    flip(phrase, len(phrase)-1),
		"a sentence of words": "correct horse battery staple correct horse",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := RecoveryKey(typed)
			require.ErrorIs(t, err, ErrRecoveryPhrase)
			if len(typed) >= 8 {
				require.NotContains(t, err.Error(), typed[:8], "the error repeats part of the phrase")
			}
		})
	}
}

func flip(s string, i int) string {
	c := byte('A')
	if s[i] == c {
		c = 'B'
	}
	return s[:i] + string(c) + s[i+1:]
}

// Phrases live on paper. If this fails, the change makes every existing one
// useless, so it needs a new version and not a new expected value.
func TestRecoveryPhrase_FormatIsPinned(t *testing.T) {
	secret := make([]byte, recoverySecretLen)
	for i := range secret {
		secret[i] = byte(i)
	}
	const want = "AAAQ-EAYE-AUDA-OCAJ-BIFQ-YDIO-B4IB-CEQT-GAKH"
	require.Equal(t, want, formatRecoveryPhrase(secret))

	k, err := RecoveryKey(want)
	require.NoError(t, err)
	defer k.Destroy()
	require.Equal(t, "0b1301ec8eedb083f1a5f51f165b6927b38248c5dbbfd1881840c756ce681f9a", hex.EncodeToString(k.buf.Bytes()))
}
