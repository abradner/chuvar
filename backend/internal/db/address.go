package db

import (
	"errors"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5"
)

var (
	// ErrAddress means the database address cannot be used. It says no more, because
	// the address holds a password and whatever a parser says about it may quote it.
	ErrAddress = errors.New("db: cannot use the address in DATABASE_URL (or in the file DATABASE_URL_FILE names). " +
		"It has to look like postgres://user:password@host:port/database, and special characters in the password must be " +
		"percent-encoded. If it does, check its options, such as sslmode, the files they name, and any PG* variables. " +
		"The address is not shown, because it may contain the password")

	errPasswordInOptions = errors.New("db: cannot connect. The reason is not shown, because DATABASE_URL has a password " +
		"among its options, and an error may quote part of it. Put the password before the @ to see the reason")

	errOtherVersionTable = errors.New("db: DATABASE_URL has the option x-migrations-table or x-migrations-table-quoted. " +
		"chuvar keeps its version in public.schema_migrations, and checks no other table. Take the option out")
)

// checkAddress refuses an address that pgx cannot read, or whose password may end
// somewhere else than its author thinks. The rest of the password would then pass for
// a host, a port, a database or an option, which errors name and a name server is
// asked about.
//
// pgx takes the first @ for the end of the password, unless a / comes before it. What
// does not start like an address it reads as options (host=x user=y), so a mistyped
// address could become the name of one.
func checkAddress(databaseURL string) error {
	scheme, rest, _ := strings.Cut(databaseURL, "://")
	_, afterUser, _ := strings.Cut(rest, "@")
	beforePath, _, _ := strings.Cut(rest, "/")
	if (scheme != "postgres" && scheme != "postgresql") || strings.Contains(afterUser, "@") ||
		(strings.Contains(rest, "@") && !strings.Contains(beforePath, "@")) {
		return ErrAddress
	}
	cfg, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		return ErrAddress
	}
	for _, option := range []string{"x-migrations-table", "x-migrations-table-quoted"} {
		if _, ok := cfg.RuntimeParams[option]; ok {
			return errOtherVersionTable
		}
	}
	return nil
}

// ParseAddress reads a postgres:// address. The error never quotes it, which that of
// url.Parse may do. It is stricter than pgx about special characters: to url.Parse, a
// ? or # ends the host, even inside a password.
func ParseAddress(databaseURL string) (*url.URL, error) {
	if err := checkAddress(databaseURL); err != nil {
		return nil, err
	}
	u, err := url.Parse(databaseURL)
	if err != nil || (u.User == nil && strings.Contains(databaseURL, "@")) {
		return nil, ErrAddress
	}
	return u, nil
}

// redactPassword removes the address's password from an error before it escapes
// toward a log. Any layer below may have put it there, as it is, as it was typed, or
// encoded again.
func redactPassword(err error, databaseURL string) error {
	if err == nil {
		return nil
	}
	if checkAddress(databaseURL) != nil {
		return ErrAddress
	}
	// An & that is not percent-encoded turns the rest of such a password into another
	// option, which Postgres then names.
	if _, options, _ := strings.Cut(databaseURL, "?"); strings.Contains(options, "password=") {
		return errPasswordInOptions
	}
	cfg, parseErr := pgx.ParseConfig(databaseURL)
	if parseErr != nil {
		return ErrAddress
	}
	_, rest, _ := strings.Cut(databaseURL, "://")
	user, _, _ := strings.Cut(rest, "@")
	_, typed, _ := strings.Cut(user, ":")
	secrets := []string{cfg.Password, strings.TrimPrefix(url.UserPassword("", cfg.Password).String(), ":"), typed}
	msg := err.Error()
	for _, s := range secrets {
		if s != "" {
			msg = strings.ReplaceAll(msg, s, "[REDACTED]")
		}
	}
	if msg == err.Error() {
		return err
	}
	return errors.New(msg)
}
