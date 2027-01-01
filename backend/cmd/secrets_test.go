// Package cmd_test runs the real programs, for what has to hold for all of them.
package cmd_test

import (
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// marker stands for a secret. It sits on both sides of the character that breaks a
// setting, since an error may quote either half.
const marker = "MARKERSECRET"

// A mistyped setting must not put the secret in it into a log, and the message has to
// name the setting, or nobody can fix it.
func TestPrograms_NeverPrintASecretSetting(t *testing.T) {
	programs := []string{"apiserver", "approver", "grants", "mcpserver", "migrate", "pushbridge", "vault"}
	if runtime.GOOS == "linux" {
		programs = append(programs, "brokerd") // builds only there
	}
	// Go repeats an earlier pass unless a file that the test itself looked at has changed.
	for _, dir := range []string{".", "../internal", "../go.mod", "../go.sum"} {
		require.NoError(t, filepath.WalkDir(dir, func(path string, _ fs.DirEntry, err error) error {
			if err == nil {
				_, err = os.Stat(path)
			}
			return err
		}))
	}
	bin := t.TempDir()
	args := []string{"build", "-o", bin + string(filepath.Separator)}
	for _, p := range programs {
		args = append(args, "./"+p)
	}
	out, err := exec.Command("go", args...).CombinedOutput()
	require.NoError(t, err, "%s", out)

	type setting struct{ name, value, says string }
	addresses := map[string]setting{
		"a bad percent sign":              {"DATABASE_URL", "postgres://u:" + marker + "%zz" + marker + "@127.0.0.1:1/db", "percent-encoded"},
		"an at sign":                      {"DATABASE_URL", "postgres://u:x@" + marker + "@127.0.0.1:1/db", "percent-encoded"},
		"another option after a password": {"DATABASE_URL", "postgres://u@127.0.0.1:1/db?password=x&" + marker + "=x", "connect"},
		"no scheme, but an option":        {"DATABASE_URL", "u:" + marker + "@127.0.0.1:1/db?sslmode=disable", "percent-encoded"},
		"a hash":                          {"DATABASE_URL", "postgres://u:" + marker + "#" + marker + "@127.0.0.1:1/db", "127.0.0.1:1|percent-encoded"},
		"a slash after a number":          {"DATABASE_URL", "postgres://u:12/" + marker + "@127.0.0.1:1/db", "percent-encoded"},
		"a slash after an at sign":        {"DATABASE_URL", "postgres://u:x@127.0.0.1:1/" + marker + "@127.0.0.1:1/db", "percent-encoded"},
		"no scheme":                       {"DATABASE_URL", "u:" + marker + "@127.0.0.1:1/db", "DATABASE_URL"},
		"only the password":               {"DATABASE_URL", marker, "DATABASE_URL"},
		"the password as the scheme":      {"DATABASE_URL", marker + "://127.0.0.1:1/db", "DATABASE_URL"},
		"a bad port":                      {"DATABASE_URL", "postgres://u:" + marker + "@127.0.0.1:99999/db", "DATABASE_URL"},
		"a server that does not answer":   {"DATABASE_URL", "postgres://u:" + marker + "%21@127.0.0.1:1/db", "connect"},
		"a password among the options":    {"DATABASE_URL", "postgres://u@127.0.0.1:1/db?password=" + marker, "connect"},
		"the address instead of its file": {"DATABASE_URL_FILE", "postgres://u:" + marker + "@127.0.0.1:1/db", "DATABASE_URL_FILE"},
	}
	for _, p := range programs {
		settings := addresses
		switch p {
		case "approver", "grants", "pushbridge":
			settings = map[string]setting{"the token instead of its file": {"CHUVAR_API_TOKEN_FILE", marker, "CHUVAR_API_TOKEN_FILE"}}
		case "mcpserver":
			settings = map[string]setting{"the token instead of its file": {"CHUVAR_AGENT_TOKEN_FILE", marker, "CHUVAR_AGENT_TOKEN_FILE"}}
		}
		for name, s := range settings {
			t.Run(p+"/"+name, func(t *testing.T) {
				out := runProgram(t, 30*time.Second, filepath.Join(bin, p), s.name+"="+s.value)
				require.NotContains(t, strings.ToUpper(out), marker)
				require.Regexp(t, s.says, out)
			})
		}
	}

	// It starts and keeps trying to reach the API. Whoever knows the topic can read
	// every notification.
	t.Run("pushbridge/its topic", func(t *testing.T) {
		env := []string{"CHUVAR_API_TOKEN=x", "CHUVAR_API_BASE_URL=http://127.0.0.1:1",
			"NTFY_TOPIC=" + marker, "NTFY_URL=http://u:" + marker + "@127.0.0.1:1"}
		var out string
		for limit := 2 * time.Second; limit < time.Minute && !strings.Contains(out, "reconnecting"); limit *= 3 {
			out = runProgram(t, limit, filepath.Join(bin, "pushbridge"), env...)
		}
		require.NotContains(t, strings.ToUpper(out), marker)
		require.Contains(t, out, "reconnecting", "it did not start, so this proves nothing")
	})
}

// runProgram returns everything that a program prints until it stops, or for as long
// as limit.
func runProgram(t *testing.T, limit time.Duration, path string, env ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, path)
	switch filepath.Base(path) {
	case "grants":
		cmd.Args = append(cmd.Args, "list", "agent-a")
	case "vault":
		cmd.Args = append(cmd.Args, "status")
	}
	cmd.Env = append([]string{"HOME=" + t.TempDir(), "PATH=" + os.Getenv("PATH")}, env...)
	out, err := cmd.CombinedOutput()
	require.Error(t, err, "it was meant to fail")
	return string(out)
}
