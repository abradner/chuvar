package custody

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestNewKeyClearsItsInput(t *testing.T) {
	t.Run("on success", func(t *testing.T) {
		raw, err := GenerateKey()
		require.NoError(t, err)
		_, err = NewKey(raw)
		require.NoError(t, err)
		require.Equal(t, make([]byte, KeyLen), raw)
	})
	t.Run("on failure", func(t *testing.T) {
		raw := bytes.Repeat([]byte{7}, KeyLen+1)
		_, err := NewKey(raw)
		require.ErrorIs(t, err, ErrKeyLen)
		require.Equal(t, make([]byte, KeyLen+1), raw)
	})
}

// A slice NewKey has cleared must not be usable as a key again: it would seal
// data under 32 zero bytes, and everything would appear to work.
func TestAllZeroKeyMaterialIsRefused(t *testing.T) {
	zero := make([]byte, KeyLen)

	_, err := NewKey(bytes.Clone(zero))
	require.ErrorIs(t, err, ErrZeroKey, "NewKey")

	_, err = newTestKey(t).Wrap(zero)
	require.ErrorIs(t, err, ErrZeroKey, "Wrap")

	_, err = newTestKey(t).WrapAAD(zero, Binding{Table: "data_keys", Column: "wrapped_key", RowID: "vault"})
	require.ErrorIs(t, err, ErrZeroKey, "WrapAAD")
}

func TestDestroyedKeyRefusesEveryOperation(t *testing.T) {
	b := Binding{Table: "facts", Column: "content", RowID: "id1"}
	dek, err := GenerateKey()
	require.NoError(t, err)

	k := newTestKey(t)
	sealed, err := k.Seal([]byte("x"))
	require.NoError(t, err)
	bound, err := k.SealAAD([]byte("x"), b)
	require.NoError(t, err)

	k.Destroy()
	k.Destroy() // a deferred Destroy after an explicit one must be harmless

	ops := map[string]func() error{
		"Seal":      func() error { _, err := k.Seal([]byte("x")); return err },
		"Open":      func() error { _, err := k.Open(sealed); return err },
		"SealAAD":   func() error { _, err := k.SealAAD([]byte("x"), b); return err },
		"OpenAAD":   func() error { _, err := k.OpenAAD(bound, b); return err },
		"Wrap":      func() error { _, err := k.Wrap(dek); return err },
		"Unwrap":    func() error { _, err := k.Unwrap(sealed); return err },
		"WrapAAD":   func() error { _, err := k.WrapAAD(dek, b); return err },
		"UnwrapAAD": func() error { _, err := k.UnwrapAAD(bound, b); return err },
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, op(), ErrKeyDestroyed)
		})
	}
}

// Reading the key's page after it is unmapped kills the whole process, so the
// failure this guards against is a crashed test run and not a failed assertion.
func TestDestroyIsSafeDuringUse(t *testing.T) {
	for range 50 {
		k := newTestKey(t)
		var wg, using sync.WaitGroup
		using.Add(8)
		for range 8 {
			wg.Go(func() {
				// Destroy must arrive while every worker is in the loop. Called
				// any earlier it only meets keys nobody is using.
				if _, err := k.Seal([]byte("x")); err != nil {
					t.Errorf("Seal before Destroy: %v", err)
				}
				using.Done()
				for {
					sealed, err := k.Seal([]byte("x"))
					if err == nil {
						_, err = k.Open(sealed)
					}
					if errors.Is(err, ErrKeyDestroyed) {
						return
					}
					if err != nil {
						t.Errorf("Seal/Open during Destroy: %v", err)
						return
					}
				}
			})
		}
		using.Wait()
		k.Destroy()
		wg.Wait()
	}
}

const lockLimitChildEnv = "CHUVAR_CUSTODY_TEST_LOCK_LIMIT_CHILD"

// Running out of locked memory must be an error the caller can report. It runs
// in a child process because it wipes every guarded key in the process and
// lowers a limit that cannot be raised again.
func TestNewKeyReportsLockedMemoryExhaustion(t *testing.T) {
	if os.Getenv(lockLimitChildEnv) == "1" {
		require.NoError(t, unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{Cur: 0, Max: 0}))
		raw := bytes.Repeat([]byte{7}, KeyLen)
		_, err := NewKey(raw)
		require.ErrorContains(t, err, "locked-memory limit")
		require.Equal(t, make([]byte, KeyLen), raw, "input is cleared on this path too")
		return
	}
	if os.Getuid() == 0 {
		t.Skip("running as root, which the locked-memory limit does not bind")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestNewKeyReportsLockedMemoryExhaustion$", "-test.v")
	cmd.Env = append(os.Environ(), lockLimitChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "child process:\n%s", out)
	require.True(t, strings.Contains(string(out), "--- PASS"), "child ran nothing:\n%s", out)
}

func BenchmarkSealOpen(b *testing.B) {
	raw, err := GenerateKey()
	require.NoError(b, err)
	k, err := NewKey(raw)
	require.NoError(b, err)
	plaintext := bytes.Repeat([]byte("x"), 1024)
	for b.Loop() {
		sealed, err := k.Seal(plaintext)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := k.Open(sealed); err != nil {
			b.Fatal(err)
		}
	}
}
