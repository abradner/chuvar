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
package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"

	"github.com/abradner/chuvar/backend/internal/config"
	"github.com/abradner/chuvar/backend/internal/db"
)

func main() {
	rewriteSealed := flag.Bool("rewrite-sealed", false, "also remove old encrypted values from Postgres's files; stop chuvar first")
	acknowledge := flag.String("acknowledge", "", "say that a person has looked into this tripwire event, by its id, so that apiserver "+
		"can start again; \"all\" sets the whole record of events aside, also when it is damaged")
	flag.Parse()
	var err error
	switch {
	case flag.NArg() > 0:
		err = fmt.Errorf("unexpected argument %q", flag.Arg(0))
	case given("acknowledge") && *rewriteSealed:
		err = errors.New("-acknowledge and -rewrite-sealed do not go together")
	case given("acknowledge"):
		err = acknowledgeTripwire(*acknowledge, os.Stdout, askAtTerminal)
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
