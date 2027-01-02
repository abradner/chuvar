package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// person is whoever can answer a question. Tests have their own.
type person interface {
	here() bool
	// ask reads one line. What is typed after a hidden question does not appear on the screen.
	ask(ctx context.Context, question string, hidden bool) (string, error)
}

type terminal struct{}

// here also wants the questions to be seen: they go to stderr, so that the output can go to a file.
func (terminal) here() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stderr.Fd()))
}

func (terminal) ask(ctx context.Context, question string, hidden bool) (string, error) {
	fd := int(os.Stdin.Fd())
	before, err := term.GetState(fd)
	if err != nil {
		return "", fmt.Errorf("reading from the terminal: %w", err)
	}
	// Ctrl-C can come while the terminal hides what is typed. Without this it would go on doing so. It has to be the last change,
	// so the reader below makes none, as term.ReadPassword would: after Ctrl-C it is still there.
	defer func() { _ = term.Restore(fd, before) }()
	if hidden {
		if err := hideTyping(fd); err != nil {
			return "", fmt.Errorf("the terminal would show the answer: %w", err)
		}
	}

	fmt.Fprint(os.Stderr, question)
	in := bufio.NewReader(os.Stdin)
	type answer struct {
		line []byte
		err  error
	}
	answered := make(chan answer, 1)
	go func() {
		line, err := in.ReadBytes('\n')
		answered <- answer{line, err}
	}()
	select {
	case <-ctx.Done():
		fmt.Fprintln(os.Stderr)
		return "", errStopped
	case a := <-answered:
		if hidden || a.err != nil {
			fmt.Fprintln(os.Stderr)
		}
		return strings.TrimSpace(string(a.line)), a.err
	}
}

// hideTyping turns off the echo. Lines and Ctrl-C go on working.
func hideTyping(fd int) error {
	settings, err := unix.IoctlGetTermios(fd, readTermios)
	if err != nil {
		return err
	}
	settings.Lflag &^= unix.ECHO
	settings.Lflag |= unix.ICANON | unix.ISIG
	settings.Iflag |= unix.ICRNL
	return unix.IoctlSetTermios(fd, writeTermios, settings)
}

// safe, isBidiControl and truncate are copies of cmd/approver's. Scopes and subjects can come from an agent, and a control character
// in one could rewrite what the person reads before they decide.
func safe(s string) string {
	return strings.Map(func(r rune) rune {
		if r <= 0x1f || (r >= 0x7f && r <= 0x9f) || isBidiControl(r) { // C0, DEL and C1
			return ' '
		}
		return r
	}, s)
}

// isBidiControl reports whether r changes the direction of the text around it, and with it the order in which a line is read.
func isBidiControl(r rune) bool {
	switch r {
	case 0x061c, // Arabic Letter Mark
		0x200e, 0x200f, // LRM, RLM
		0x202a, 0x202b, 0x202c, 0x202d, 0x202e, // LRE, RLE, PDF, LRO, RLO
		0x2066, 0x2067, 0x2068, 0x2069: // LRI, RLI, FSI, PDI
		return true
	}
	return false
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
