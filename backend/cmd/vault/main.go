// Command vault creates and replaces the keys that open chuvar's sealed data.
//
// It is an operator command: a person at a terminal runs it, and it exits. It
// needs the database (as chuvar_app) and the custody key, the same authority
// apiserver has, and nothing more. See AGENTS.md §3.6 for where it stands among
// the other binaries and docs/operations.md, "The master key", for how to use it.
//
// Every command can be run again after an interruption; if one left an empty key
// file, the next run says to delete it. A new key is stored in its backend first
// and enrolled second. An old key is retired only when others have been shown to
// work: in a separate step, or, by replace-keys, in the one that adds them.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/abradner/chuvar/backend/internal/config"
	"github.com/abradner/chuvar/backend/internal/custody"
	"github.com/abradner/chuvar/backend/internal/db"
	"github.com/abradner/chuvar/backend/internal/memhygiene"
	"github.com/abradner/chuvar/backend/internal/store"
)

const usage = `usage: vault <command>

  status                 list the keys that open the vault
  init                   create the vault's keys and show a recovery phrase
                         (-without-recovery-phrase: development only)
  add-key                enrol a second custody key, described by CHUVAR_CUSTODY_NEW_*
  retire <id>            stop an old custody key from opening the vault; asks for
                         the recovery phrase, to prove it still works
                         (-without-recovery-phrase <id>: the vault has none)
  new-recovery-phrase    replace the recovery phrase
  recover                enrol a new custody key using the recovery phrase
  upgrade                add the keys that a newer version of chuvar needs
  replace-keys           after a theft: replace every key, and encrypt everything
                         again. The new custody key is described by
                         CHUVAR_CUSTODY_NEW_* (-without-recovery-phrase: the vault
                         has none; -again: replace them once more, although a record
                         says that it was done)

The key in use is described by CHUVAR_CUSTODY_*. See docs/operations.md,
"The master key".
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "vault:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	// Before anything reads a key: it protects only what comes after it.
	protection, err := memhygiene.HardenProcess()
	if err != nil {
		return err
	}
	if !protection.NonDumpable {
		slog.Warn("vault: this platform has no protection against another process of the same user reading " +
			"this one's memory, keys included; use Linux for anything but development")
	}
	if len(args) == 0 {
		return errors.New("no command given\n\n" + usage)
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.CheckSchema(ctx, pool); err != nil {
		return err
	}
	db.WarnIfOverprivileged(ctx, pool, "vault")

	a := &app{
		st:       store.New(pool),
		out:      os.Stdout,
		ask:      custody.PromptHidden,
		terminal: term.IsTerminal(int(os.Stdout.Fd())),
	}
	return a.dispatch(ctx, args[0], args[1:])
}

const phraseSaved = "The recovery phrase is saved. Clear this window, including what has scrolled off the top."

// cleanUp follows whatever retires a key. Only the database owner can do it.
const cleanUp = `Postgres's files still hold a copy that
it opens. To remove that, run this now, as the database owner:

    go run ./cmd/migrate

Then make a new backup. Copies made before that may still open with it, and so may
Postgres's write-ahead log for a while (docs/operations.md, "What stays on the disk").`

type app struct {
	st  *store.Store
	out io.Writer
	// ask reads a secret from the terminal without showing it.
	ask func(prompt string) (string, error)
	// terminal is whether out is one. A recovery phrase is shown nowhere else: in
	// a file, a pipe or a log it would be one more copy nobody remembers.
	terminal bool
}

func (a *app) dispatch(ctx context.Context, command string, args []string) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	withoutPhrase := false
	if command == "init" || command == "retire" || command == "replace-keys" {
		flags.BoolVar(&withoutPhrase, "without-recovery-phrase", false, "")
	}
	again := false
	if command == "replace-keys" {
		flags.BoolVar(&again, "again", false, "")
	}
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w\n\n%s", err, usage)
	}
	wantArgs := 0
	if command == "retire" {
		wantArgs = 1
	}
	if flags.NArg() != wantArgs {
		return fmt.Errorf("%s takes %d argument(s), got %d\n\n%s", command, wantArgs, flags.NArg(), usage)
	}

	switch command {
	case "status":
		return a.status(ctx)
	case "init":
		return a.initVault(ctx, withoutPhrase)
	case "add-key":
		return a.addKey(ctx)
	case "retire":
		return a.retire(ctx, flags.Arg(0), withoutPhrase)
	case "new-recovery-phrase":
		return a.newRecoveryPhrase(ctx)
	case "recover":
		return a.recover(ctx)
	case "upgrade":
		return a.upgrade(ctx)
	case "replace-keys":
		return a.replaceKeys(ctx, withoutPhrase, again)
	default:
		return fmt.Errorf("unknown command %q\n\n%s", command, usage)
	}
}

func (a *app) status(ctx context.Context) error {
	wrappings, err := a.st.ListKeyWrappings(ctx)
	if err != nil {
		return err
	}
	if len(wrappings) == 0 {
		fmt.Fprintln(a.out, "The vault has no keys yet. Run `vault init`.")
		return nil
	}
	a.printWrappings(wrappings, false)
	return nil
}

func (a *app) initVault(ctx context.Context, withoutPhrase bool) error {
	wrappings, err := a.st.ListKeyWrappings(ctx)
	if err != nil {
		return err
	}
	if len(wrappings) > 0 {
		return fmt.Errorf("%w; `vault status` lists its keys", store.ErrVaultInitialised)
	}
	// With data keys present, the custody key must be the one that sealed them. A
	// new one would open nothing, and be left where the right one belongs.
	existing, err := a.st.HasDataKeys(ctx)
	if err != nil {
		return err
	}
	key, label, err := openCustodyKey(ctx, custody.MasterKeyPrefix, !existing)
	if err != nil && existing {
		return fmt.Errorf("this database already holds sealed data, so init needs the key that sealed it: %w", err)
	}
	if err != nil {
		return err
	}
	defer key.Destroy()

	var recovery *custody.Key
	if !withoutPhrase {
		if recovery, err = a.showNewPhrase(checkPhrases); err != nil {
			return err
		}
		defer recovery.Destroy()
	}
	if err := a.save(ctx, recovery, func(ctx context.Context) error {
		return a.st.InitVault(ctx, key, label, recovery)
	}); err != nil {
		return err
	}
	if recovery != nil {
		fmt.Fprintln(a.out, phraseSaved)
	}
	fmt.Fprintln(a.out, "The vault is ready. Unset "+custody.MasterKeyPrefix+"_CREATE if it was set, and start apiserver.")
	if withoutPhrase {
		fmt.Fprintln(a.out, "There is no recovery phrase: losing the custody key loses everything sealed.")
	}
	return nil
}

func (a *app) addKey(ctx context.Context) error {
	current, err := openCurrentKey(ctx)
	if err != nil {
		return fmt.Errorf("the key in use: %w", err)
	}
	defer current.Destroy()
	// Before the new key is created, so a wrong current key leaves nothing behind.
	using, err := a.st.CheckFactor(ctx, current)
	if err != nil {
		return fmt.Errorf("the key in use: %w", err)
	}

	added, label, err := openCustodyKey(ctx, custody.NewMasterKeyPrefix, true)
	if err != nil {
		return fmt.Errorf("the new key: %w", err)
	}
	defer added.Destroy()

	w, err := a.st.AddCustodyKey(ctx, current, added, label)
	var already *store.AlreadyEnrolledError
	switch {
	case errors.As(err, &already) && already.Existing.ID == using.ID:
		return fmt.Errorf("the new key is the key in use; check the %s_* settings", custody.NewMasterKeyPrefix)
	case errors.As(err, &already):
		w = already.Existing
		fmt.Fprintln(a.out, "The new key was already enrolled.")
	case err != nil:
		return err
	}
	fmt.Fprintf(a.out, `The new key opens the vault (%s).

The old key still works too. To finish:
  1. Move the %s_* settings to %s_*, without _CREATE.
  2. Restart apiserver and check that it starts.
  3. Run: vault retire %s
`, w.ID, custody.NewMasterKeyPrefix, custody.MasterKeyPrefix, using.ID)
	return a.showActiveKeys(ctx)
}

func (a *app) retire(ctx context.Context, id string, withoutPhrase bool) error {
	key, err := openCurrentKey(ctx)
	if err != nil {
		return err
	}
	defer key.Destroy()

	// Checked here too, so that nobody types a phrase for something that is
	// going to be refused anyway.
	using, err := a.st.CheckFactor(ctx, key)
	if err != nil {
		return err
	}
	if strings.EqualFold(using.ID, id) {
		return fmt.Errorf("%w; switch the %s_* settings to another enrolled key first", store.ErrFactorInUse, custody.MasterKeyPrefix)
	}
	hasPhrase, err := a.hasRecoveryPhrase(ctx)
	if err != nil {
		return err
	}
	var recovery *custody.Key
	if hasPhrase {
		fmt.Fprintln(a.out, "Retiring cannot be undone, so first show that the recovery phrase still works.")
		if recovery, err = a.askPhrase(ctx); err != nil {
			return fmt.Errorf("nothing was retired: %w (if the phrase is lost, make a new one with `vault new-recovery-phrase`)", err)
		}
		defer recovery.Destroy()
	} else if !withoutPhrase {
		return errors.New("nothing was retired: this vault has no recovery phrase in use, and the key you are retiring " +
			"may be the only spare. Run `vault new-recovery-phrase` first, or give -without-recovery-phrase before the id")
	}

	err = a.st.RetireKey(ctx, key, recovery, id)
	if errors.Is(err, store.ErrNotCustodyKey) {
		return fmt.Errorf("%w; `vault new-recovery-phrase` replaces the recovery phrase", err)
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(a.out, "Retired: chuvar no longer accepts that key. "+cleanUp)
	fmt.Fprintln(a.out, "The old key may be the only thing that opens an older backup: keep it until every one is gone.")
	return a.showActiveKeys(ctx)
}

func (a *app) upgrade(ctx context.Context) error {
	key, err := openCurrentKey(ctx)
	if err != nil {
		return err
	}
	defer key.Destroy()
	added, err := a.st.AddMissingDataKeys(ctx, key)
	if err != nil {
		return err
	}
	if len(added) == 0 {
		fmt.Fprintln(a.out, "The vault already has every key it needs.")
		return nil
	}
	fmt.Fprintf(a.out, "Added: %s. Custody keys and the recovery phrase are unchanged. Make a new backup.\n", strings.Join(added, ", "))
	return nil
}

// replaceStall is how long replacing the keys may go without progress. Without a
// limit, a database that stops answering would leave the operator watching.
var replaceStall = 2 * time.Minute

var errStalled = errors.New("the database stopped answering")

var errPhraseNeedsNew = errors.New("nothing was changed: this vault has a recovery phrase, and it would stop working with " +
	"nothing in its place. Leave out -without-recovery-phrase")

func (a *app) replaceKeys(ctx context.Context, withoutPhrase, again bool) error {
	current, err := openCurrentKey(ctx)
	if err != nil {
		return fmt.Errorf("the key in use: %w", err)
	}
	defer current.Destroy()
	// The settings are checked before a key or a phrase is made; what is stored in the
	// vault, by ReplaceKeys.
	inUse, err := a.st.CheckFactor(ctx, current)
	if errors.Is(err, store.ErrFactorNotEnrolled) {
		return fmt.Errorf("the key in use: %w. %s", err, a.earlierRun(ctx))
	}
	if err != nil {
		return fmt.Errorf("the key in use: %w", err)
	}
	// Someone unsure runs this again, with settings that may be half moved. The new key
	// could then be the stolen one, and nothing else here would notice: it no longer
	// opens the vault, like any key that never did. The record is a reason to stop and
	// ask, never proof.
	replaced, err := a.st.KeysReplacedWith(ctx, inUse.ID)
	if err != nil {
		return err
	}
	if replaced && !again {
		return fmt.Errorf(`nothing was changed. The key described by %[1]s_* opens the vault.
%[3]s

  Yes: keep this key and its phrase, and go on from step 5 of "If a key was stolen" in
  docs/operations.md.

  No, or not sure: this may be the stolen key, so replace every key again. That does no
  harm if it was done already. Describe with %[2]s_* a key that never opened this vault.
  chuvar cannot check that for you, and a stolen key there would open the vault again. Then run,
  with %[2]s_CREATE=1 if that key does not exist yet:
    vault replace-keys -again

If a run with -again was cut off and this is not the key that you made for it, that run changed
nothing, and its key and phrase open nothing. Run it again with -again.`, custody.MasterKeyPrefix, custody.NewMasterKeyPrefix, claimedReplacement(inUse))
	}
	if withoutPhrase {
		hasPhrase, err := a.hasRecoveryPhrase(ctx)
		if err != nil {
			return err
		}
		if hasPhrase {
			return errPhraseNeedsNew
		}
	}
	added, label, created, err := openOrCreateKey(ctx, custody.NewMasterKeyPrefix, true)
	if err != nil {
		return fmt.Errorf("the new key: %w", err)
	}
	defer added.Destroy()
	switch _, err := a.st.CheckFactor(ctx, added); {
	case err == nil:
		return fmt.Errorf("the key described by %s_* already opens the vault, so it may be one of those that were stolen; "+
			"use one that never has", custody.NewMasterKeyPrefix)
	case !errors.Is(err, store.ErrFactorNotEnrolled):
		return fmt.Errorf("the new key: %w", err)
	}

	if !created {
		fmt.Fprintf(a.out, "The key described by %s_* was there already. If it ever opened this vault, stop now: whoever\n"+
			"has it could open the vault again. chuvar cannot check that for you.\n", custody.NewMasterKeyPrefix)
	}

	with := store.NewFactors{Custody: added, Label: label}
	if !withoutPhrase {
		if with.Recovery, err = a.showNewPhrase("run it again with the same options: it says which key works"); err != nil {
			return err
		}
		defer with.Recovery.Destroy()
	}
	only := "No other key or phrase opens this database now."
	run, err := a.reseal(ctx, current, with)
	if errors.Is(err, store.ErrPhraseNeedsNew) { // made since the look above
		return errPhraseNeedsNew
	}
	if err != nil {
		if err := a.replacementFate(ctx, err, current, with, run); err != nil {
			return err
		}
		fmt.Fprintln(a.out, "The database did not confirm it at first, but the keys were replaced.")
		only = "Look at the list below. If it has more than the new key, someone added that since."
		if with.Recovery != nil {
			only = "Look at the list below. If it has more than the new key and its phrase, someone added that since."
		}
	} else {
		fmt.Fprintf(a.out, "Every key is replaced, and %d values are encrypted again.\n", run.Values)
	}
	if with.Recovery != nil {
		fmt.Fprintln(a.out, phraseSaved)
	}
	fmt.Fprintln(a.out, "\n"+only+finishReplacing)
	return a.showActiveKeys(ctx)
}

// finishReplacing is only what cannot wait. The rest is in one place, the guide. The
// settings are moved first: until then `vault recover` would enrol the stolen key again.
const finishReplacing = `

This is not finished:
  - Do not start apiserver or brokerd yet. If one is running, stop it now: it has the old keys.
  - Move the ` + custody.NewMasterKeyPrefix + `_* settings to ` + custody.MasterKeyPrefix + `_*, without _CREATE. Never run
    vault recover with the old key there: that would let it open the vault again.
  - Then go on from step 5 of "If a key was stolen" in docs/operations.md. The thief may still
    have a device, a token or a grant, and Postgres's files still hold the old values.
If you have not shut the thief out of the database yet, do steps 1 and 2 there first.`

// earlierRun looks at the new key when the one in use does not open the vault, for
// someone who runs replace-keys again after an interruption, before moving the settings.
func (a *app) earlierRun(ctx context.Context) string {
	// This run is over, so it must not make the new key.
	if err := os.Unsetenv(custody.NewMasterKeyPrefix + "_CREATE"); err != nil {
		return err.Error()
	}
	var enrolled store.KeyWrapping
	key, _, err := custody.OpenMasterKey(ctx, custody.NewMasterKeyPrefix)
	if err == nil {
		defer key.Destroy()
		enrolled, err = a.st.CheckFactor(ctx, key)
	}
	if err != nil {
		return fmt.Sprintf("Nor could the one described by %s_* be shown to (%v). If neither opens it, and you did not "+
			"replace the keys, see step 3 of \"If a key was stolen\" in docs/operations.md", custody.NewMasterKeyPrefix, err)
	}
	replaced, err := a.st.KeysReplacedWith(ctx, enrolled.ID)
	does := fmt.Sprintf("The key described by %s_* does. ", custody.NewMasterKeyPrefix)
	switch {
	case err != nil:
		return does + fmt.Sprintf("It is not known whether every key was replaced with it (%v); run this again", err)
	case replaced:
		return does + claimedReplacement(enrolled) + fmt.Sprintf(`

  Yes: the phrase it showed is the recovery phrase, unless you have replaced it since. Go on
  from step 4 of "If a key was stolen" in docs/operations.md, and do not start apiserver yet.

  No, or not sure: this may be a stolen key, so replace every key again. That does no harm if
  it was done already. Move the %[1]s_* settings to %[2]s_*, and describe with
  %[1]s_* another key, one that never opened this vault. Then run, with
  %[1]s_CREATE=1 if that key does not exist yet:
    vault replace-keys -again`, custody.NewMasterKeyPrefix, custody.MasterKeyPrefix)
	default:
		return does + fmt.Sprintf("But the data keys were not replaced with it. To replace them, move the %s_* settings to "+
			"%s_*, describe another new key with %s_*, and run this again",
			custody.NewMasterKeyPrefix, custody.MasterKeyPrefix, custody.NewMasterKeyPrefix)
	}
}

// claimedReplacement asks whether to believe the record that key came with a replacement
// of every key. Every service's role can write that record, and apiserver's the key's
// date, so only the operator knows. Whoever is not sure has to be told to replace the keys again.
func claimedReplacement(key store.KeyWrapping) string {
	return fmt.Sprintf(`A record in the database says that every key was replaced on %s, and that this key
came with that. The record proves nothing: anyone who had one of chuvar's database passwords
could have written it, and with apiserver's the date too.

Did you yourself finish a replacement then, after the latest theft, and make this key for it?`,
		key.CreatedAt.Format("2 January 2006 at 15:04 MST"))
}

// reseal runs ReplaceKeys, says how far it is, and gives up if it stops moving.
func (a *app) reseal(ctx context.Context, current *custody.Key, with store.NewFactors) (store.Replacement, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stall := time.AfterFunc(replaceStall, func() { cancel(errStalled) })
	defer stall.Stop()
	said := time.Now()
	fmt.Fprintln(a.out, "Encrypting everything again. You can stop this at any moment. Then keep the old and the new keys and phrases\n"+
		"until you have run it again with the same options: it will say which key works.")
	run, err := a.st.ReplaceKeys(ctx, current, with, func(done int) {
		stall.Reset(replaceStall)
		if time.Since(said) > 5*time.Second {
			said = time.Now()
			fmt.Fprintf(a.out, "  %d steps done; there are two for each value\n", done)
		}
	})
	if err != nil && errors.Is(context.Cause(ctx), errStalled) {
		err = fmt.Errorf("%w: %w", errStalled, err)
	}
	return run, err
}

// replacementFate finds out what an error from ReplaceKeys means. It returns nil if this
// run did replace the keys, and they work: the database can commit and the answer still get
// lost. What this run did and which keys work now are two questions, because another
// command can have changed the keys while this one ran.
func (a *app) replacementFate(ctx context.Context, cause error, current *custody.Key, with store.NewFactors, run store.Replacement) error {
	ctx, cancel := context.WithTimeout(ctx, saveTimeout)
	defer cancel()
	var checkErr error
	opens := func(key *custody.Key) bool {
		_, err := a.st.CheckFactor(ctx, key)
		if err != nil && !errors.Is(err, store.ErrFactorNotEnrolled) {
			checkErr = err
		}
		return err == nil
	}
	replaced := false
	if errors.Is(cause, store.ErrCommitUnconfirmed) {
		replaced, checkErr = a.st.ReplacementSaved(ctx, run)
	}
	oldKey, newKey := opens(current), opens(with.Custody)
	newPhrase := with.Recovery == nil || opens(with.Recovery)
	if with.Recovery != nil && newPhrase {
		replaced = true // nobody else could enrol the phrase that this run made
	}
	switch {
	case checkErr != nil:
		return fmt.Errorf("%w\nit is not known which keys work now (%w). Keep both custody keys and both "+
			"recovery phrases. When the database answers again, run this again with the same options: it will "+
			"say which key works", cause, checkErr)
	case replaced && newKey && newPhrase && !oldKey:
		return nil
	case replaced:
		return changedSince(cause, oldKey, newKey, with.Recovery != nil, newPhrase)
	}
	phrase := ""
	if with.Recovery != nil {
		phrase = " The recovery phrase shown above was not saved and opens nothing; throw it away."
	}
	if oldKey {
		return fmt.Errorf("%w\nthis run changed nothing, and the key in use still opens the vault.%s Run this again "+
			"with the same options. If it says again that a data key does not open, see step 3 of \"If a key was "+
			"stolen\" in docs/operations.md", cause, phrase)
	}
	return fmt.Errorf("%w\nthis run changed nothing, but the key in use no longer opens the vault: something else "+
		"changed the keys in the meantime, such as another run of this command.%s Use the key and the phrase from "+
		"that other command. If you know of none, someone else is in the database: do steps 1 and 2 of \"If a key was "+
		"stolen\" in docs/operations.md", cause, phrase)
}

// changedSince is for a run that did replace every key, after which something else changed
// them before this command could look.
func changedSince(cause error, oldKey, newKey, madePhrase, newPhrase bool) error {
	now := func(opens bool) string {
		if opens {
			return "opens the vault"
		}
		return "does not open the vault"
	}
	phrase := ""
	if madePhrase {
		phrase = "\n  - the recovery phrase shown above " + now(newPhrase) + ";"
	}
	next := "Someone else may be in the database"
	switch {
	case madePhrase && newPhrase && !newKey && !oldKey:
		next = "The phrase still opens the vault. Point " + custody.MasterKeyPrefix + "_* at a key that never opened this vault, run\n" +
			"vault recover with the phrase, and then, because someone else may be in the database"
	case newKey && !oldKey:
		next = "If you made another recovery phrase just now, keep that one and go on from step 4 of \"If a key was stolen\" in\n" +
			"docs/operations.md, with the new key. Otherwise someone else may be in the database"
	}
	return fmt.Errorf(`%w
this run did replace every key, but something else has changed them since. Now:
  - the key described by %s_* %s;
  - the key described by %s_* %s;%s
Keep all of them. %s:
do "If a key was stolen" from step 1, with another new key`,
		cause, custody.MasterKeyPrefix, now(oldKey), custody.NewMasterKeyPrefix, now(newKey), phrase, next)
}

func (a *app) hasRecoveryPhrase(ctx context.Context) (bool, error) {
	wrappings, err := a.st.ListKeyWrappings(ctx)
	if err != nil {
		return false, err
	}
	for _, w := range wrappings {
		if w.Kind == store.FactorRecovery && w.RetiredAt == nil {
			return true, nil
		}
	}
	return false, nil
}

// askPhrase asks for the recovery phrase and checks that it opens the vault.
func (a *app) askPhrase(ctx context.Context) (*custody.Key, error) {
	phrase, err := a.ask("recovery phrase: ")
	if err != nil {
		return nil, err
	}
	recovery, err := custody.RecoveryKey(phrase)
	if err != nil {
		return nil, err
	}
	if _, err := a.st.CheckFactor(ctx, recovery); err != nil {
		recovery.Destroy()
		if errors.Is(err, store.ErrFactorNotEnrolled) {
			return nil, errors.New("the phrase is typed correctly but does not open this vault; it may have been " +
				"replaced, or belong to another one")
		}
		return nil, err
	}
	return recovery, nil
}

func (a *app) newRecoveryPhrase(ctx context.Context) error {
	key, err := openCurrentKey(ctx)
	if err != nil {
		return err
	}
	defer key.Destroy()
	if _, err := a.st.CheckFactor(ctx, key); err != nil {
		return err
	}
	recovery, err := a.showNewPhrase(checkPhrases)
	if err != nil {
		return err
	}
	defer recovery.Destroy()
	if err := a.save(ctx, recovery, func(ctx context.Context) error {
		return a.st.ReplaceRecoveryPhrase(ctx, key, recovery)
	}); err != nil {
		return err
	}
	fmt.Fprintln(a.out, phraseSaved)
	fmt.Fprintln(a.out, "Any earlier phrase is retired: chuvar no longer accepts it. "+cleanUp)
	fmt.Fprintln(a.out, "Keep the earlier phrase until every older backup is gone.")
	return nil
}

func (a *app) recover(ctx context.Context) error {
	// Before a custody key is created, so a wrong phrase leaves nothing behind.
	recovery, err := a.askPhrase(ctx)
	if err != nil {
		return err
	}
	defer recovery.Destroy()

	key, label, err := openCustodyKey(ctx, custody.MasterKeyPrefix, true)
	if err != nil {
		return err
	}
	defer key.Destroy()
	w, err := a.st.AddCustodyKey(ctx, recovery, key, label)
	var already *store.AlreadyEnrolledError
	if errors.As(err, &already) {
		fmt.Fprintln(a.out, "The recovery phrase works. The custody key already opens the vault too, so there is nothing to recover.")
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out, `The custody key now opens the vault (%s).

If anyone else may have the lost key or the phrase, do not start apiserver. Go on with
"If a key was stolen" in docs/operations.md. Otherwise:

  1. Unset %s_CREATE and start apiserver.
  2. Run: vault status, then vault retire <id> for the key that was lost.
  3. The phrase still works.
`, w.ID, custody.MasterKeyPrefix)
	return nil
}

// openCustodyKey opens the custody key described by the settings under prefix,
// and returns a label for it. Only the commands that enrol the key they are given
// may create one: anywhere else a new key would open nothing, and be left where
// the right one belongs.
func openCustodyKey(ctx context.Context, prefix string, mayCreate bool) (*custody.Key, string, error) {
	key, label, _, err := openOrCreateKey(ctx, prefix, mayCreate)
	return key, label, err
}

// openOrCreateKey is openCustodyKey, and says whether the key was made just now.
func openOrCreateKey(ctx context.Context, prefix string, mayCreate bool) (key *custody.Key, label string, created bool, err error) {
	if !mayCreate && os.Getenv(prefix+"_CREATE") != "" {
		return nil, "", false, fmt.Errorf("unset %s_CREATE; this needs the key that already opens the vault, not a new one", prefix)
	}
	key, backend, created, err := custody.OpenOrCreateMasterKey(ctx, prefix)
	if errors.Is(err, custody.ErrNoKeyFile) {
		if mayCreate {
			return nil, "", false, fmt.Errorf("%w; to create one there, set %s_CREATE=1", err, prefix)
		}
		return nil, "", false, fmt.Errorf("%w; restore it from your copy", err)
	}
	if err != nil {
		return nil, "", false, err
	}
	return key, backend.Name(), created, nil
}

// openCurrentKey opens the custody key that already opens the vault.
func openCurrentKey(ctx context.Context) (*custody.Key, error) {
	key, _, err := openCustodyKey(ctx, custody.MasterKeyPrefix, false)
	if errors.Is(err, custody.ErrNoKeyFile) {
		return nil, fmt.Errorf("%w, or run `vault recover` with the recovery phrase", err)
	}
	return key, err
}

// checkPhrases is not for replace-keys: `vault recover` enrols the custody key in use,
// and there that is the stolen one.
const checkPhrases = "check them with `vault recover`"

// showNewPhrase generates a recovery phrase, shows it, and does not return until
// it has been typed back. A phrase copied down wrongly is worse than none: it is
// discovered on the day it is needed. ifCutOff says how to find out later whether it
// was saved.
func (a *app) showNewPhrase(ifCutOff string) (*custody.Key, error) {
	if !a.terminal {
		return nil, errors.New("a recovery phrase is only shown on a terminal, never written to a file or a pipe")
	}
	phrase, err := custody.NewRecoveryPhrase()
	if err != nil {
		return nil, err
	}
	key, err := custody.RecoveryKey(phrase)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(a.out, `
Recovery phrase:

    %s

Write it on paper, or save it somewhere that does not depend on this machine or
on the place your custody key is kept. Anyone who has it and a copy of the
database can read everything. It is shown only once.

If this command stops without saying whether the phrase was saved, keep it and any
earlier one, and %s.

`, phrase, ifCutOff)
	unused := func(err error) error {
		key.Destroy()
		return fmt.Errorf("%w\nthe recovery phrase shown above was not saved and opens nothing; throw it away", err)
	}
	for range 3 {
		typed, err := a.ask("type the phrase back (not shown): ")
		if err != nil && !errors.Is(err, custody.ErrNothingTyped) {
			return nil, unused(err)
		}
		if err == nil && samePhrase(key, typed) {
			fmt.Fprintln(a.out, "It matches. Saving... If the database does not answer, this can take a minute.")
			return key, nil
		}
		fmt.Fprintln(a.out, "That does not match the phrase above.")
	}
	return nil, unused(errors.New("the phrase was not typed back correctly, so nothing was changed"))
}

// samePhrase reports whether typed derives the same key, so that spacing and
// case do not matter.
func samePhrase(key *custody.Key, typed string) bool {
	other, err := custody.RecoveryKey(typed)
	if err != nil {
		return false
	}
	defer other.Destroy()
	sealed, err := key.Seal([]byte("check"))
	if err != nil {
		return false
	}
	_, err = other.Open(sealed)
	return err == nil
}

// saveTimeout bounds saving a phrase that has been shown, and then finding out
// what became of it. A stalled connection reports no error by itself, and the
// operator would be left guessing.
var saveTimeout = 30 * time.Second

// save makes a change that enrols recovery, which may be nil. After an error it
// says what became of the phrase.
func (a *app) save(ctx context.Context, recovery *custody.Key, change func(context.Context) error) error {
	saving, cancel := context.WithTimeout(ctx, saveTimeout)
	defer cancel()
	if err := change(saving); err != nil {
		return a.phraseFate(ctx, err, recovery)
	}
	return nil
}

// phraseFate explains what an error means for a phrase that has already been
// shown. An error is not proof that nothing was saved: the database can commit
// and the answer still get lost. So it asks, and says "throw it away" only when
// the vault has answered that the phrase does not open it.
func (a *app) phraseFate(ctx context.Context, cause error, recovery *custody.Key) error {
	if recovery == nil {
		return cause
	}
	ctx, cancel := context.WithTimeout(ctx, saveTimeout)
	defer cancel()
	_, err := a.st.CheckFactor(ctx, recovery)
	switch {
	case err == nil:
		return fmt.Errorf("%w\nthe recovery phrase shown above WAS saved, in spite of the error. Keep it; any earlier "+
			"phrase no longer works. `vault status` shows the keys", cause)
	case errors.Is(err, store.ErrFactorNotEnrolled), errors.Is(err, store.ErrVaultNotInitialised):
		return fmt.Errorf("%w\nthe recovery phrase shown above was NOT saved and opens nothing; throw it away. "+
			"This command did not replace any earlier phrase; check that one with `vault recover`", cause)
	default:
		return fmt.Errorf("%w\nit is not known whether the recovery phrase shown above was saved (%w). Keep it AND any "+
			"earlier one. When the database answers again, check each with `vault recover`", cause, err)
	}
}

// showActiveKeys lists what still opens the vault. Someone who once held a key
// could have enrolled another, and only the operator can tell which are theirs.
func (a *app) showActiveKeys(ctx context.Context) error {
	wrappings, err := a.st.ListKeyWrappings(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.out, "\nThese keys open the vault now. Retire any you do not recognise:")
	a.printWrappings(wrappings, true)
	return nil
}

// printWrappings lists keys, and warns if none of them is a recovery phrase.
func (a *app) printWrappings(wrappings []store.KeyWrapping, activeOnly bool) {
	recovery := false
	for _, w := range wrappings {
		state := "active"
		if w.RetiredAt != nil {
			if activeOnly {
				continue
			}
			state = "retired " + w.RetiredAt.Format("2006-01-02")
		} else if w.Kind == store.FactorRecovery {
			recovery = true
		}
		fmt.Fprintf(a.out, "%s  %-8s  added %s  %-18s  %s\n", w.ID, w.Kind, w.CreatedAt.Format("2006-01-02"), state, w.Label)
	}
	if !recovery {
		fmt.Fprintln(a.out, "\nThere is no recovery phrase. If the custody key is lost, so is everything sealed.\nRun `vault new-recovery-phrase`.")
	}
}
