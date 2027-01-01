// Command migrate applies pending schema migrations and exits.
//
// It exists so migrating is something an operator does on purpose, rather than
// a side effect of whichever process happened to start first. cmd/apiserver
// still migrates on boot (it runs inside the trust boundary and its startup is
// an operator action anyway); cmd/mcpserver deliberately does not, because an
// agent host spawns it — see db.CheckSchema.
//
// Separating it also unblocks the operational cases where starting the API is
// the wrong move: migrating before a deploy switches over, or migrating a
// database whose apiserver cannot start yet because its custody key is not in
// place.
//
// It then rewrites the tables that hold the vault's locked keys, so that no old
// copy stays in their files. That takes the owner's rights, which nothing else has,
// so `vault retire` asks the operator to run this again. After `vault replace-keys`,
// -rewrite-sealed does the same for everything that was encrypted, with chuvar stopped.
//
// -acknowledge does neither of these. It lets apiserver start again after a tripwire,
// and is here because apiserver's own database role must not be able to do that.
//
// -reset-rights takes back what apiserver's database role should not have, for instance
// after a restore.
package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/abradner/chuvar/backend/internal/config"
	"github.com/abradner/chuvar/backend/internal/db"
)

func main() {
	// Without this, a report to a pipe that nobody reads any more would end the program on the spot, and what it did would be lost.
	signal.Ignore(syscall.SIGPIPE)
	rewriteSealed := flag.Bool("rewrite-sealed", false, "also remove old encrypted values from Postgres's files; stop chuvar first")
	acknowledge := flag.String("acknowledge", "", "say that a person has looked into this tripwire event, by its id, so that apiserver "+
		"can start again; \"all\" sets the whole record of events aside, also when it is damaged")
	resetRights := flag.Bool("reset-rights", false, "give apiserver's database role the rights on tables that the migrations do, and no other")
	flag.Parse()
	var err error
	switch {
	case flag.NArg() > 0:
		err = fmt.Errorf("unexpected argument %q", flag.Arg(0))
	case given("acknowledge") && (*rewriteSealed || *resetRights) || *rewriteSealed && *resetRights:
		err = errors.New("one flag at a time")
	case given("acknowledge"):
		err = acknowledgeTripwire(*acknowledge, os.Stdout, askAtTerminal)
	case *resetRights:
		err = resetApiserverRights(os.Stdout)
	default:
		err = run(*rewriteSealed)
	}
	if err != nil {
		slog.Error("migrate: fatal", "error", err)
		os.Exit(1)
	}
}

// given tells an empty value from a flag that is not there: `-acknowledge "$id"` with
// no id must not go on to migrate.
func given(name string) (found bool) {
	flag.Visit(func(f *flag.Flag) { found = found || f.Name == name })
	return found
}

func run(rewriteSealed bool) error {
	// config.Load rather than reading DATABASE_URL directly, so this binary
	// fails the same way as every other one when it is unset.
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	err = db.Migrate(cfg.DatabaseURL)
	if errors.Is(err, db.ErrNothingDone) {
		return err // looking again would report what was there all along as a break-in
	}
	if err == nil {
		err = cleanUp(cfg.DatabaseURL, rewriteSealed)
	}
	again := db.LookAgain(context.Background(), cfg.DatabaseURL)
	return both(err, again)
}

// both puts what may be a break-in first.
func both(err, again error) error {
	if err == nil || again == nil {
		return cmp.Or(err, again)
	}
	return fmt.Errorf("%w; and before that: %w", again, err)
}

// cleanUp removes what old values leave in Postgres's files.
func cleanUp(databaseURL string, rewriteSealed bool) error {
	slog.Info("migrate: schema is current")

	if rewriteSealed {
		err := db.RewriteSealedTables(context.Background(), databaseURL)
		if errors.Is(err, db.ErrOthersConnected) {
			return fmt.Errorf("nothing was rewritten; stop chuvar and close every psql, then run this again: %w", err)
		}
		if err != nil {
			return fmt.Errorf("old encrypted values may still be in Postgres's files: %w", err)
		}
		slog.Info("migrate: no old encrypted value or key is left in the tables' files")
		return nil
	}
	// Not an error: the schema is what a deploy waits for.
	if err := db.RewriteKeyTables(context.Background(), databaseURL); err != nil {
		slog.Warn("migrate: copies of retired keys may still be in Postgres's files; see the error, then run this again", "error", err)
		return nil
	}
	slog.Info("migrate: no copy of a retired key is left in the files of the key tables")
	return nil
}

func resetApiserverRights(out io.Writer) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	taken, left, err := db.ResetRights(context.Background(), cfg.DatabaseURL)
	did := "Taken away from"
	if errors.Is(err, db.ErrOutcomeUnknown) {
		did = "Perhaps taken away from"
	}
	var report strings.Builder
	for _, right := range taken {
		fmt.Fprintln(&report, did, right)
	}
	for i, right := range left {
		if i == 0 {
			fmt.Fprintln(&report, "\nLeft for you to judge, and to take away by hand:")
		}
		fmt.Fprintln(&report, right)
	}
	if err == nil {
		fmt.Fprintf(&report, "Done. %d rights taken away. chuvar_app has the rights that the migrations give it, and no others.\n", len(taken))
	}
	if report.Len() == 0 {
		return err
	}
	if _, writeErr := io.WriteString(out, report.String()); writeErr != nil {
		// Another run could not say again what this one took.
		return errors.Join(err, fmt.Errorf("the command has run, but its report could not be written: %w. It was: %s", writeErr, report.String()))
	}
	return err
}
