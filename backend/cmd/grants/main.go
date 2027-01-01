// Command grants lists an agent's grants in a terminal. Like cmd/approver it is a
// client of apiserver's reviewer API and has no database access.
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

  list <subject>    show every grant that the subject has or had

CHUVAR_API_TOKEN_FILE names the file with the reviewer token, or CHUVAR_API_TOKEN
holds it. CHUVAR_API_BASE_URL is apiserver's address (http://localhost:8080 if it
is not set). It is always reached directly, never through a proxy.

It ends with
  0  what you asked for is done
  1  it is not done
  2  the command or a setting is wrong
  3  apiserver refused the token
  4  nobody can tell: what is known is in the output
A grant that somebody makes after the last look can't be in the answer.
`

const (
	exitNotDone = 1
	exitUsage   = 2
	exitRefused = 3
	exitUnclear = 4
)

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
	context.AfterFunc(ctx, stop) // a second Ctrl-C ends the program at once
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, out, errOut io.Writer) int {
	cmd, err := parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(out, usage)
		return 0
	}
	if err != nil {
		fmt.Fprintf(errOut, "grants: %v\n\n%s", err, usage)
		return exitUsage
	}
	err = cmd.run(ctx, out)
	if err != nil {
		fmt.Fprintf(errOut, "grants: %v\n", err)
	}
	return exitCode(err)
}

type command struct {
	name    string
	subject string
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

	switch {
	case len(names) > 1:
		return command{}, errors.New("too many arguments")
	case len(names) == 0 || names[0] == "":
		return command{}, errors.New("whose grants? Name the subject")
	}
	cmd.subject = names[0]
	return cmd, nil
}

func (cmd command) run(ctx context.Context, out io.Writer) error {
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

	a := &app{api: api, out: out, subject: cmd.subject, name: safe(cmd.subject)}
	return a.list(ctx)
}

type app struct {
	api     *client
	out     io.Writer
	subject string
	name    string // subject, safe to show
}

func (a *app) list(ctx context.Context) error {
	grants, now, err := a.api.grants(ctx, a.subject)
	if len(grants) > 0 {
		a.table(a.out, grants, now)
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
	fmt.Fprintf(a.out, "\n%s at %s: %d active, %d expired, %d revoked\n", a.name, moment(now), n[active], n[expired], n[revoked])
	if n[unclear] > 0 {
		return fail(exitUnclear, "apiserver does not say clearly whether %s can be used", many(n[unclear], "grant"))
	}
	return nil
}

// table shows the grants that may work first: they are what matters, and there can be many old ones.
func (a *app) table(w io.Writer, grants []grant, now time.Time) {
	sorted := thatMayWork(grants)
	for _, g := range grants {
		if !g.mayWork {
			sorted = append(sorted, g)
		}
	}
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
