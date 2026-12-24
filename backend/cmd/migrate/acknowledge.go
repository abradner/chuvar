package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/abradner/chuvar/backend/internal/config"
	"github.com/abradner/chuvar/backend/internal/db"
)

var errNotAcknowledged = errors.New("not acknowledged")

func acknowledgeTripwire(event string, out io.Writer, ask func(question string) (string, error)) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	confirm := func(shown string) error {
		if _, err := fmt.Fprintf(out, "%s\n\nBefore you go on, find out what happened (docs/operations.md, \"When a tripwire stopped chuvar\").\n", shown); err != nil {
			return fmt.Errorf("what is to be acknowledged could not be shown: %w", err)
		}
		answer, err := ask("Type yes if you have: ")
		if err != nil {
			return err
		}
		if answer != "yes" {
			return errNotAcknowledged
		}
		return nil
	}
	ctx := context.Background()
	var left error
	if event == "all" {
		err = db.SetTripwireRecordAside(ctx, cfg.DatabaseURL, confirm)
	} else {
		left, err = db.AcknowledgeTripwire(ctx, cfg.DatabaseURL, event, confirm)
	}
	if err != nil {
		return err
	}
	result := "Done. No tripwire event keeps apiserver from starting now."
	if left != nil {
		result = fmt.Sprintf("Done, but chuvar still does not start: %v", left)
	}
	if _, err := fmt.Fprintln(out, result); err != nil {
		return fmt.Errorf("the acknowledgement was saved, but the result could not be shown: %w", err)
	}
	return nil
}

// askAtTerminal is there for the agent that finds chuvar down and means well: the
// guide that the error names leads here, and the decision is a person's. It protects
// nothing. Whoever has the owner's password can also change the row directly.
func askAtTerminal(question string) (string, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", errors.New("a person has to do this, at a terminal")
	}
	if _, err := fmt.Print(question); err != nil {
		return "", err
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimSpace(line), err
}
