// Command grants lists an agent's grants, renews one, and takes one or all of them
// away, from a terminal. Like cmd/approver it is a client of apiserver's reviewer
// API and has no database access.
//
// It decides nothing itself: apiserver asks for a second factor before it renews a
// grant, and for none before it revokes one, since that only takes authority away.
// The questions here are for the person who types. They stop nobody who holds the
// reviewer token.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/abradner/chuvar/backend/internal/config"
)

const usage = `usage: grants <command>

  list <subject>                   show every grant that the subject has or had
  renew <subject> <grant> -for 8h  let an active grant run until that long from
                                   now (90m, 8h, 168h; at most 8760h); asks for
                                   a one-time code
  revoke <subject> <grant>         take one grant away, at once
  revoke <subject> -all            take every active grant away, and those that
                                   ended in the last 5 minutes, after a question
                                   (-yes: without the question)

CHUVAR_API_TOKEN_FILE names the file with the reviewer token, or CHUVAR_API_TOKEN
holds it. CHUVAR_API_BASE_URL is apiserver's address (http://localhost:8080 if it
is not set). It has to be https, unless apiserver runs on this machine. It is
always reached directly, never through a proxy.

It ends with
  0  what you asked for is done
  1  it is not done
  2  the command or a setting is wrong, or there is no terminal to ask at
  3  apiserver refused the token or the one-time code
  4  it is not finished, or nobody can tell: what is known is in the output
After revoke, anything but 0 means that the subject may still have access. A grant
that somebody makes after the last look began may not be in the answer.
`

const (
	exitNotDone = 1
	exitUsage   = 2
	exitRefused = 3
	exitUnclear = 4
)

// maxRenewal is apiserver's limit, so that nobody is asked for a code that can't help.
const maxRenewal = 365 * 24 * time.Hour

// failure is an error with the exit code that a script sees.
type failure struct {
	code int
	error
}

func fail(code int, format string, args ...any) error {
	return failure{code, fmt.Errorf(format, args...)}
}

func exitCode(err error) int {
	var f failure
	switch {
	case err == nil:
		return 0
	case errors.As(err, &f):
		return f.code
	case credentialRefused(err):
		return exitRefused
	default:
		return exitNotDone
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGQUIT)
	// The first Ctrl-C still looks up what is true now. The second ends the program.
	context.AfterFunc(ctx, stop)
	os.Exit(run(ctx, os.Args[1:], terminal{}, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, who person, out, errOut io.Writer) int {
	cmd, err := parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(out, usage)
		return 0
	}
	if err != nil {
		fmt.Fprintf(errOut, "grants: %v\n\n%s", err, usage)
		return exitUsage
	}
	err = cmd.run(ctx, who, out, errOut)
	if err != nil {
		fmt.Fprintf(errOut, "grants: %v\n", err)
	}
	return exitCode(err)
}

type command struct {
	name    string
	subject string
	grant   string
	ttl     time.Duration
	all     bool
	yes     bool
}

// parse takes options before and after the other arguments: nobody should have to think about their order when it is urgent.
func parse(args []string) (command, error) {
	if len(args) == 0 {
		return command{}, errors.New("no command given")
	}
	cmd := command{name: args[0]}
	flags := flag.NewFlagSet(cmd.name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	switch cmd.name {
	case "list":
	case "renew":
		flags.DurationVar(&cmd.ttl, "for", 0, "")
	case "revoke":
		flags.BoolVar(&cmd.all, "all", false, "")
		flags.BoolVar(&cmd.yes, "yes", false, "")
	case "help", "-h", "-help", "--help":
		return command{}, flag.ErrHelp
	default:
		return command{}, fmt.Errorf("unknown command %q", cmd.name)
	}
	var names []string
	for rest := args[1:]; ; {
		if err := flags.Parse(rest); err != nil {
			return command{}, err
		}
		if flags.NArg() == 0 {
			break
		}
		names, rest = append(names, flags.Arg(0)), flags.Args()[1:]
	}

	want := 2
	if cmd.name == "list" || cmd.all {
		want = 1
	}
	switch {
	case len(names) > want && cmd.all:
		return command{}, errors.New("-all takes every grant away: leave out the grant's id, or -all")
	case len(names) > want:
		// Not quoted: it may be a code.
		return command{}, errors.New("too many arguments; a one-time code is asked for later, and is never an argument")
	case len(names) == 0 || names[0] == "":
		return command{}, errors.New("whose grants? Name the subject")
	case len(names) < want || names[want-1] == "":
		return command{}, errors.New("which grant? Give its id, as list shows it")
	case cmd.name == "renew" && (cmd.ttl < time.Second || cmd.ttl%time.Second != 0):
		return command{}, errors.New("for how long from now? Say it with -for, in whole seconds or more, such as -for 8h")
	case cmd.ttl > maxRenewal:
		return command{}, errors.New("apiserver renews a grant for 365 days (8760h) at most")
	}
	cmd.subject = names[0]
	if want == 2 {
		cmd.grant = names[1]
	}
	return cmd, nil
}

func (cmd command) run(ctx context.Context, who person, out, errOut io.Writer) error {
	asks := cmd.name == "renew" || cmd.all && !cmd.yes
	if asks && !who.here() {
		if cmd.all {
			return fail(exitUsage, "nothing was revoked: there is no terminal to ask at. Use -yes to revoke without the question")
		}
		return fail(exitUsage, "nothing was renewed: a person has to do this, at a terminal, with a one-time code")
	}
	token, err := config.Secret("CHUVAR_API_TOKEN")
	if err != nil {
		return failure{exitUsage, err}
	}
	address := os.Getenv("CHUVAR_API_BASE_URL")
	if address == "" {
		address = "http://localhost:8080"
	}
	api, err := newClient(address, token)
	if err != nil {
		return failure{exitUsage, err}
	}

	a := &app{api: api, who: who, out: out, errOut: errOut, subject: cmd.subject, name: safe(cmd.subject)}
	switch {
	case cmd.name == "list":
		return a.list(ctx)
	case cmd.name == "renew":
		return a.renew(ctx, cmd.grant, cmd.ttl)
	case cmd.all:
		return a.revokeAll(ctx, cmd.yes)
	default:
		return a.revokeOne(ctx, cmd.grant)
	}
}

type app struct {
	api *client
	who person
	out io.Writer
	// errOut is where questions go, with what they are about.
	errOut  io.Writer
	subject string
	name    string // subject, safe to show
}

func (a *app) list(ctx context.Context) error {
	grants, when, err := a.api.grants(ctx, a.subject)
	if len(grants) > 0 {
		a.table(a.out, grants, when.now)
	}
	if err != nil {
		if len(grants) > 0 {
			return fmt.Errorf("THIS LIST IS NOT COMPLETE: %w", err)
		}
		return err
	}
	if len(grants) == 0 {
		fmt.Fprintf(a.out, "%q has no grants and never had one. Is the name right?\n", a.name)
		return nil
	}
	n := map[string]int{}
	for _, g := range grants {
		n[g.state]++
	}
	fmt.Fprintf(a.out, "\n%s: %d active, %d expired, %d revoked. That covers every grant made until %s.\n", a.name, n[active], n[expired], n[revoked], moment(when.covered))
	if n[unclear] > 0 {
		return fail(exitUnclear, "apiserver does not say clearly whether %s can be used. revoke -all would take it away as well", many(n[unclear], "grant"))
	}
	return nil
}

func (a *app) renew(ctx context.Context, id string, ttl time.Duration) error {
	grants, when, err := a.api.grants(ctx, a.subject)
	if credentialRefused(err) {
		return fmt.Errorf("nothing was renewed: %w", err)
	}
	if err != nil {
		return fail(exitNotDone, "nothing was renewed: %w", err)
	}
	g, err := a.find(grants, id)
	if err != nil {
		return err
	}
	switch {
	case g.state == unclear:
		return fail(exitNotDone, "nothing was renewed: apiserver does not say clearly whether this grant is active")
	case g.state != active:
		return fail(exitNotDone, "nothing was renewed: this grant is %s, and only an active one can be renewed", g.state)
	case g.Depth == "":
		return fail(exitNotDone, "nothing was renewed: this grant has no depth, so it is not for memories, and apiserver renews only those")
	}

	fmt.Fprintf(a.errOut, "Renew this grant?\n\n  subject  %s\n  grant    %s\n  depth    %s\n  now      %s\n  scopes   %d: %s\n\n",
		a.name, safe(g.ID), depth(g), lasts(g, when.now), len(g.Scopes), scopes(g))
	end := when.now.Add(ttl)
	switch {
	case g.ExpiresAt == nil:
		fmt.Fprint(a.errOut, "It has no end now. This gives it one.\n")
	case end.Add(time.Second).Before(*g.ExpiresAt): // a second proves nothing: see times.now
		fmt.Fprint(a.errOut, "That is EARLIER than it ends now.\n")
	}
	// This comes last, because many scopes can push what is above them off the screen.
	code, err := a.who.ask(ctx, fmt.Sprintf("%s gets the %s above for %s from when you type the code, until about %s.\nOne-time code to renew it, or only Enter to leave it as it is: ",
		a.name, many(len(g.Scopes), "scope"), length(ttl), clock(end)), true)
	code = strings.ReplaceAll(code, " ", "") // apps show it as 123 456
	if err != nil || code == "" {
		return notAnswered("renewed", err)
	}
	if len(code) != 6 || strings.Trim(code, "0123456789") != "" {
		return fail(exitNotDone, "nothing was renewed: a one-time code has six digits. This one was not sent")
	}

	renewed, err := a.api.renew(ctx, id, ttl, code)
	if err == nil {
		fmt.Fprintf(a.out, "Renewed: %s of %s, until %s\n", safe(renewed.ID), a.name, clock(*renewed.ExpiresAt))
		return nil
	}
	var r *refusal
	if !mayBeDone(err) && !(errors.As(err, &r) && r.status == 409) {
		return fmt.Errorf("nothing was renewed: %w", err)
	}
	// What is true now says more than the error does.
	current, when, listErr := a.api.grants(context.WithoutCancel(ctx), a.subject)
	if g, findErr := a.find(current, id); findErr == nil {
		fmt.Fprintf(a.out, "Looked up again, this grant was %s: %s\n", g.state, lasts(g, when.now))
	} else if listErr != nil {
		fmt.Fprintf(a.errOut, "What is true now could not be looked up: %v\n", listErr)
	}
	if mayBeDone(err) {
		return fail(exitUnclear, "it is not clear whether the grant was renewed: %w", err)
	}
	return fmt.Errorf("nothing was renewed: %w", err)
}

func (a *app) revokeOne(ctx context.Context, id string) error {
	grants, when, err := a.api.grants(ctx, a.subject)
	// The grant may be among those that could be read.
	g, findErr := a.find(grants, id)
	if findErr != nil && err != nil {
		return fmt.Errorf("nothing was revoked: %w", err)
	}
	if findErr != nil {
		return findErr
	}
	if g.state == revoked {
		fmt.Fprintf(a.out, "Already revoked: %s of %s, %s\n", safe(g.ID), a.name, lasts(g, when.now))
		return nil
	}
	return a.revoke(ctx, []grant{g}, false)
}

func (a *app) revokeAll(ctx context.Context, yes bool) error {
	grants, when, listErr := a.api.grants(ctx, a.subject)
	targets := thatMayWork(grants)
	switch {
	case listErr != nil && len(targets) == 0:
		return fmt.Errorf("nothing was revoked: %w", listErr)
	case listErr != nil:
		// Some access less is better than none. What is left is looked up at the end.
		fmt.Fprintf(a.errOut, "NOT ALL of %s's grants could be read: %v\nThis goes on with %s.\n", a.name, listErr, count(targets))
	case len(grants) == 0:
		return fail(exitNotDone, "nothing was revoked: %q has no grants and never had one. Is the name right?", a.name)
	case len(targets) == 0:
		a.sayNoneActive(when.covered)
		return nil
	}
	if !yes {
		a.table(a.errOut, targets, when.now)
		answer, err := a.who.ask(ctx, fmt.Sprintf("\nRevoke %s of %s? Type yes: ", count(targets), a.name), false)
		if answer = strings.ToLower(answer); err != nil || (answer != "yes" && answer != "y") {
			return notAnswered("revoked", err)
		}
	}
	return a.revoke(ctx, targets, true)
}

// revoke takes the grants in targets away. Then it reads the subject's grants again and reports what is true then, because others
// may have changed them in the meantime, and a request without an answer may have been carried out.
func (a *app) revoke(ctx context.Context, targets []grant, all bool) error {
	problems := map[string]error{}
	for _, g := range targets {
		problems[g.ID] = errors.New("not tried any more")
	}
	silent := 0 // requests in a row without an answer
	for _, g := range targets {
		err := a.api.revoke(ctx, g.ID)
		problems[g.ID] = err
		var r *refusal
		if err == nil || errors.As(err, &r) {
			silent = 0
		} else {
			silent++
		}
		// The others would fail as well, and each could take as long.
		if credentialRefused(err) || silent == 2 || ctx.Err() != nil {
			break
		}
	}

	// Also after Ctrl-C: that is when it matters what was done.
	grants, when, listErr := a.api.grants(context.WithoutCancel(ctx), a.subject)
	current := map[string]grant{}
	for _, g := range grants {
		current[g.ID] = g
	}
	done := true // for each target, as far as anybody knows
	for _, g := range targets {
		after, listed := current[g.ID]
		problem := problems[g.ID]
		switch {
		case listed && !after.mayWork:
			a.report(after.state, g, nil)
		case listed:
			done = false
			if problem == nil {
				problem = errors.New("apiserver said that it was revoked")
			}
			a.report(map[string]string{active: "STILL ACTIVE", unclear: "UNCLEAR", expired: "MAY STILL WORK"}[after.state], g, problem)
		case problem == nil && listErr != nil:
			a.report(revoked, g, nil)
		default:
			done = false
			if problem == nil {
				problem = errors.New("it is not in the list any more")
			}
			a.report("NOT KNOWN", g, problem)
		}
	}

	left := thatMayWork(grants)
	if len(left) > 0 {
		fmt.Fprintf(a.out, "\n%s still has %s:\n", a.name, count(left))
		a.table(a.out, left, when.now)
	} else if listErr == nil && done {
		a.sayNoneActive(when.covered)
	}
	switch {
	case listErr != nil && (all || !done):
		return fail(exitUnclear, "%s may still have access: its grants could not all be read again (%w). Do this again", a.name, listErr)
	case all && len(left) > 0, !done:
		return fail(exitUnclear, "%s may still have access. Do this again", a.name)
	case listErr != nil:
		fmt.Fprintf(a.errOut, "What else %s has could not be looked up: %v\n", a.name, listErr)
	}
	return nil
}

func (a *app) report(state string, g grant, problem error) {
	fmt.Fprintf(a.out, "%s  %s  %s", state, safe(g.ID), scopes(g))
	if problem != nil {
		fmt.Fprintf(a.out, ": %v", problem)
	}
	fmt.Fprintln(a.out)
}

// sayNoneActive does not say that there was none at the moment that it names: that is right before the last look, and the last one
// may have been revoked only after it.
func (a *app) sayNoneActive(covered time.Time) {
	fmt.Fprintf(a.out, "%s had no active grant when this last looked. That covers every grant made until %s.\n", a.name, moment(covered))
}

func (a *app) find(grants []grant, id string) (grant, error) {
	for _, g := range grants {
		if g.ID == id {
			return g, nil
		}
	}
	return grant{}, fail(exitNotDone, "%s has no grant with this id. \"grants list\" shows the ids", a.name)
}

// table shows the active grants first, and then the others that may work: they are what matters, and there can be many old ones.
func (a *app) table(w io.Writer, grants []grant, now time.Time) {
	rank := func(g grant) int {
		switch {
		case g.state == active:
			return 0
		case g.mayWork:
			return 1
		default:
			return 2
		}
	}
	sorted := slices.Clone(grants)
	slices.SortStableFunc(sorted, func(x, y grant) int { return rank(x) - rank(y) })
	columns := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(columns, "STATE\tTIME\tGRANT\tDEPTH\tSCOPES")
	for _, g := range sorted {
		fmt.Fprintf(columns, "%s\t%s\t%s\t%s\t%s\n", g.state, lasts(g, now), safe(g.ID), depth(g), scopes(g))
	}
	_ = columns.Flush()
}

func thatMayWork(grants []grant) []grant {
	return slices.DeleteFunc(slices.Clone(grants), func(g grant) bool { return !g.mayWork })
}

func notAnswered(done string, err error) error {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, errStopped) {
		return fail(exitNotDone, "nothing was %s", done)
	}
	return fail(exitNotDone, "nothing was %s: %w", done, err)
}

func count(grants []grant) string {
	if slices.ContainsFunc(grants, func(g grant) bool { return g.state != active }) {
		return many(len(grants), "grant") + " that may work"
	}
	return many(len(grants), "active grant")
}

func many(n int, what string) string {
	if n != 1 {
		what += "s"
	}
	return fmt.Sprintf("%d %s", n, what)
}

func scopes(g grant) string { return safe(strings.Join(g.Scopes, ", ")) }

// depth is empty for a grant that is not for memories.
func depth(g grant) string {
	if g.Depth == "" {
		return "-"
	}
	return safe(g.Depth)
}

// lasts says how long a grant still runs, or since when it doesn't.
func lasts(g grant, now time.Time) string {
	switch {
	case g.RevokedAt != nil:
		return "since " + clock(*g.RevokedAt)
	case g.ExpiresAt == nil:
		return "no end"
	case g.state == active:
		return length(g.ExpiresAt.Sub(now)) + " left, until " + clock(*g.ExpiresAt)
	case g.state == unclear:
		return "until " + clock(*g.ExpiresAt)
	default:
		return "since " + clock(*g.ExpiresAt)
	}
}

func length(d time.Duration) string {
	days, hours, minutes := d/(24*time.Hour), d%(24*time.Hour)/time.Hour, d%time.Hour/time.Minute
	switch {
	case d < time.Minute:
		return "under 1m"
	case days >= 2:
		return fmt.Sprintf("%dd %dh", days, hours)
	case d >= time.Hour:
		return fmt.Sprintf("%dh %dm", d/time.Hour, minutes)
	default:
		return fmt.Sprintf("%dm", minutes)
	}
}

func clock(t time.Time) string { return t.Local().Format("2006-01-02 15:04 MST") }

// moment is clock for when something was looked up, where a second can matter.
func moment(t time.Time) string { return t.Local().Format("2006-01-02 15:04:05 MST") }
