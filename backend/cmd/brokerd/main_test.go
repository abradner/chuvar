package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/abradner/chuvar/backend/internal/broker"
	"github.com/abradner/chuvar/backend/internal/custody"
	"github.com/abradner/chuvar/backend/internal/db"
)

// TestMain lets a test start this binary as brokerd itself, in a process of its
// own.
func TestMain(m *testing.M) {
	if os.Getenv("CHUVAR_TEST_RUN_AS_BROKERD") == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// output collects what a program prints, for reading while it still runs.
type output struct {
	mu sync.Mutex
	b  strings.Builder
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

// brokerdProcess is a running brokerd. Its exited channel gives the result of
// Wait, once.
type brokerdProcess struct {
	cmd    *exec.Cmd
	out    *output
	exited chan error
}

func startBrokerd(t *testing.T, dir, databaseURL string, more ...string) brokerdProcess {
	t.Helper()
	p := brokerdProcess{cmd: exec.Command(os.Args[0]), out: &output{}, exited: make(chan error, 1)}
	p.cmd.Env = append([]string{
		"CHUVAR_TEST_RUN_AS_BROKERD=1",
		"HOME=" + dir,
		"DATABASE_URL=" + databaseURL,
		"BROKERD_SOCKET_PATH=" + filepath.Join(dir, "run", "brokerd.sock"),
		"CHUVAR_BROKER_SIGNING_KEY_BACKEND=file",
		"CHUVAR_BROKER_SIGNING_KEY_FILE=" + filepath.Join(dir, "signing.key"),
		"CHUVAR_BROKER_SIGNING_KEY_CREATE=1",
		"CHUVAR_BROKER_ALLOW_UNSEALED_KEY=1",
	}, more...)
	p.cmd.Stdout, p.cmd.Stderr = p.out, p.out
	require.NoError(t, p.cmd.Start())
	go func() { p.exited <- p.cmd.Wait() }()
	t.Cleanup(func() { p.cmd.Process.Kill() }) //nolint:errcheck // it has usually ended by itself
	return p
}

// requireAnswer checks that a brokerd answers on the socket in dir.
func requireAnswer(t *testing.T, dir string) {
	t.Helper()
	conn, err := net.Dial("unix", filepath.Join(dir, "run", "brokerd.sock"))
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(30*time.Second)))
	require.NoError(t, json.NewEncoder(conn).Encode(broker.Request{Op: "preflight", Token: "x", Scope: "git.sign:example.com/a/b"}))
	var res broker.Result
	require.NoError(t, json.NewDecoder(conn).Decode(&res))
	require.Equal(t, broker.NoGrant, res.Code)
}

// The second brokerd has to end, and before it asks for the signing key: nobody
// should unlock a key for a start that cannot succeed.
func TestBrokerd_ASecondOneEndsAndTheFirstGoesOn(t *testing.T) {
	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		t.Skip("DATABASE_URL not set; skipping brokerd integration tests (see docker-compose.yml)")
	}
	require.NoError(t, db.Migrate(databaseURL))
	dir := t.TempDir()

	first := startBrokerd(t, dir, databaseURL)
	require.Eventually(t, func() bool { return strings.Contains(first.out.String(), "brokerd: listening") },
		time.Minute, 20*time.Millisecond, "the first brokerd did not start")
	requireAnswer(t, dir)

	untouched := filepath.Join(dir, "second.key")
	second := startBrokerd(t, dir, databaseURL, "CHUVAR_BROKER_SIGNING_KEY_FILE="+untouched)
	select {
	case err := <-second.exited:
		require.Error(t, err, "it was meant to fail")
		require.Contains(t, second.out.String(), "another brokerd")
	case <-time.After(time.Minute):
		t.Fatalf("the second brokerd is still running; it printed:\n%s", second.out)
	}
	require.NoFileExists(t, untouched, "the second brokerd got as far as its key")
	requireAnswer(t, dir)

	require.NoError(t, first.cmd.Process.Signal(syscall.SIGTERM))
	select {
	case err := <-first.exited:
		require.NoError(t, err, "%s", first.out)
	case <-time.After(time.Minute):
		t.Fatalf("the first brokerd did not stop when asked; it printed:\n%s", first.out)
	}

	third := startBrokerd(t, dir, databaseURL)
	require.Eventually(t, func() bool { return strings.Contains(third.out.String(), "brokerd: listening") },
		time.Minute, 20*time.Millisecond, "no brokerd starts after the first one stopped")
	requireAnswer(t, dir)
}

// clearBrokerSigningKeyEnv unsets every var loadSigningKey or
// custody.BackendFromEnv might read, so each test starts from "operator
// configured nothing" regardless of what's in the real environment this
// test binary happens to run in.
func clearBrokerSigningKeyEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"CHUVAR_BROKER_SIGNING_KEY_BACKEND",
		"CHUVAR_BROKER_SIGNING_KEY_FILE",
		"CHUVAR_BROKER_SIGNING_KEY_CREATE",
		"CHUVAR_BROKER_SIGNING_KEY_PASSPHRASE_FILE",
		"CHUVAR_BROKER_SIGNING_KEY_1PASSWORD_REFERENCE",
		"CHUVAR_BROKER_ALLOW_UNSEALED_KEY",
		"XDG_STATE_HOME",
	} {
		v, ok := os.LookupEnv(k)
		t.Cleanup(func() {
			if ok {
				os.Setenv(k, v) //nolint:errcheck
			} else {
				os.Unsetenv(k) //nolint:errcheck
			}
		})
		os.Unsetenv(k) //nolint:errcheck
	}
}

// These four cases are round-2 review's explicit test list for the
// signing-key custody fix (TASK 1): no config refuses to boot; an unsealed
// backend without the escape hatch refuses; an unsealed backend WITH the
// escape hatch boots and warns; a sealed backend boots. internal/custody's
// select_test.go already covers this matrix at the BackendFromEnv level in
// more depth (including the warning text and the age-backend variants);
// these exercise the same gate through brokerd's actual entrypoint,
// loadSigningKey, including the real keyring.Load step the selector-level
// tests don't reach.

func TestLoadSigningKey_NoConfigRefusesToBoot(t *testing.T) {
	clearBrokerSigningKeyEnv(t)
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	_, err := loadSigningKey(context.Background())
	require.Error(t, err)
	require.ErrorContains(t, err, "CHUVAR_BROKER_SIGNING_KEY_BACKEND")
	require.ErrorContains(t, err, "is not set")
}

func TestLoadSigningKey_UnsealedFileBackendRefusedWithoutEscapeHatch(t *testing.T) {
	clearBrokerSigningKeyEnv(t)
	dir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", dir)
	t.Setenv("CHUVAR_BROKER_SIGNING_KEY_BACKEND", "file")
	t.Setenv("CHUVAR_BROKER_SIGNING_KEY_FILE", filepath.Join(dir, "signing.key"))
	t.Setenv("CHUVAR_BROKER_SIGNING_KEY_CREATE", "1")

	_, err := loadSigningKey(context.Background())
	require.Error(t, err)
	require.ErrorContains(t, err, "NOT sealed")
	require.ErrorContains(t, err, "forge arbitrary git commit signatures")
	require.ErrorContains(t, err, "CHUVAR_BROKER_ALLOW_UNSEALED_KEY")
}

func TestLoadSigningKey_UnsealedFileBackendBootsAndWarnsWithEscapeHatch(t *testing.T) {
	clearBrokerSigningKeyEnv(t)
	dir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", dir)
	t.Setenv("CHUVAR_BROKER_SIGNING_KEY_BACKEND", "file")
	t.Setenv("CHUVAR_BROKER_SIGNING_KEY_FILE", filepath.Join(dir, "signing.key"))
	t.Setenv("CHUVAR_BROKER_SIGNING_KEY_CREATE", "1")
	t.Setenv("CHUVAR_BROKER_ALLOW_UNSEALED_KEY", "1")

	key, err := loadSigningKey(context.Background())
	require.NoError(t, err)
	require.NotNil(t, key)
	key.Destroy()
}

// TestLoadSigningKey_SealedOnePasswordBackendBoots exercises the "a sealed
// backend boots" case through the real entrypoint, using a stub `op` on
// PATH (same technique as internal/custody's onepassword_test.go and
// select_test.go) rather than a live 1Password session.
func TestLoadSigningKey_SealedOnePasswordBackendBoots(t *testing.T) {
	clearBrokerSigningKeyEnv(t)
	dir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", dir)

	raw, err := custody.GenerateKey()
	require.NoError(t, err)
	validB64 := base64.StdEncoding.EncodeToString(raw)

	stubDir := t.TempDir()
	stubPath := filepath.Join(stubDir, "op")
	require.NoError(t, os.WriteFile(stubPath, []byte("#!/bin/sh\nprintf %s '"+validB64+"'\n"), 0o700))
	t.Setenv("PATH", stubDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	t.Setenv("CHUVAR_BROKER_SIGNING_KEY_BACKEND", "1password")
	t.Setenv("CHUVAR_BROKER_SIGNING_KEY_1PASSWORD_REFERENCE", "op://Private/chuvar-broker-signing-key/password")
	// Deliberately no CHUVAR_BROKER_ALLOW_UNSEALED_KEY — a sealed backend
	// must not need it.

	key, err := loadSigningKey(context.Background())
	require.NoError(t, err)
	require.NotNil(t, key)
	key.Destroy()
}
