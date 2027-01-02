//go:build darwin || linux

package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestTerminal_IsNotAPipeOrAFile(t *testing.T) {
	null, err := os.Open(os.DevNull)
	require.NoError(t, err)
	old := os.Stdin
	os.Stdin = null
	t.Cleanup(func() { os.Stdin = old; _ = null.Close() })
	require.False(t, terminal{}.here())
	_, err = terminal{}.ask(context.Background(), "", true)
	require.Error(t, err)
}

// atTerminal makes a pseudo-terminal this process's stdin and stderr. What is written to keyboard is typed there.
func atTerminal(t *testing.T) (keyboard, tty *os.File) {
	t.Helper()
	keyboard, tty = openTerminal(t)
	stdin, stderr := os.Stdin, os.Stderr
	os.Stdin, os.Stderr = tty, tty
	t.Cleanup(func() {
		os.Stdin, os.Stderr = stdin, stderr
		_ = keyboard.Close()
		_ = tty.Close()
	})
	require.True(t, terminal{}.here())
	return keyboard, tty
}

func shows(t *testing.T, tty *os.File) bool {
	t.Helper()
	settings, err := unix.IoctlGetTermios(int(tty.Fd()), readTermios)
	require.NoError(t, err)
	return settings.Lflag&unix.ECHO != 0
}

func TestTerminal_HidesTheCode(t *testing.T) {
	keyboard, tty := atTerminal(t)
	type result struct {
		answer string
		err    error
	}
	done := make(chan result, 1)
	go func() {
		answer, err := terminal{}.ask(context.Background(), "code: ", true)
		done <- result{answer, err}
	}()
	var screen bytes.Buffer
	for part := make([]byte, 100); !strings.Contains(screen.String(), "code: "); {
		n, err := keyboard.Read(part)
		require.NoError(t, err)
		screen.Write(part[:n])
	}
	require.False(t, shows(t, tty), "before the question is there")
	_, err := io.WriteString(keyboard, goodCode+"\n")
	require.NoError(t, err)
	got := <-done
	require.NoError(t, got.err)
	require.Equal(t, goodCode, got.answer)
	require.True(t, shows(t, tty))

	// Something to read up to, so that an echo could not come later.
	_, err = io.WriteString(tty, "END")
	require.NoError(t, err)
	for part := make([]byte, 100); !strings.Contains(screen.String(), "END"); {
		n, err := keyboard.Read(part)
		require.NoError(t, err)
		screen.Write(part[:n])
	}
	require.NotContains(t, screen.String(), goodCode)
}

// Ctrl-C can come right when the question appears. Nothing may turn the echo off after ask has turned it on again.
func TestTerminal_ShowsWhatIsTypedAfterCtrlC(t *testing.T) {
	_, tty := atTerminal(t)
	stopped, stop := context.WithCancel(context.Background())
	stop()
	_, err := terminal{}.ask(stopped, "code: ", true)
	require.ErrorIs(t, err, errStopped)
	for range 50 {
		require.True(t, shows(t, tty))
		time.Sleep(5 * time.Millisecond)
	}
}
