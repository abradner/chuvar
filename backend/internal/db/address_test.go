package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// Everything that takes the address gives the same answer to a broken one, with no
// part of it. A character that is not percent-encoded splits the password, so the
// marker is on both sides of it.
func TestAddress_NoPartOfItIsInAnError(t *testing.T) {
	const marker = "markersecret"
	for name, address := range map[string]string{
		"at sign":                "postgres://u:" + marker + "@" + marker + "@127.0.0.1:1/db",
		"at sign and slash":      "postgres://u:x@127.0.0.1:1/" + marker + "@127.0.0.1:1/db",
		"percent sign":           "postgres://u:" + marker + "%zz" + marker + "@127.0.0.1:1/db",
		"slash":                  "postgres://u:" + marker + "/" + marker + "@127.0.0.1:1/db",
		"slash after a number":   "postgres://u:12/" + marker + "@127.0.0.1:1/db",
		"slash after an at sign": "postgres://u:x@" + marker + "/" + marker + "@127.0.0.1:1/db",
		"no at sign":             "postgres://u:" + marker,
		"options, no address":    "host=127.0.0.1 port=1 user=u password=" + marker,
		"no scheme, an option":   "u:" + marker + "@127.0.0.1:1/db?sslmode=disable",
		"one slash, an option":   "postgres:/u:" + marker + "@127.0.0.1:1/db?sslmode=disable",
		"no colon, an option":    "postgres//u:" + marker + "@127.0.0.1:1/db?sslmode=disable",
		"password with an =":     marker + "=",
		"one slash":              "postgres:/u:" + marker + "@127.0.0.1:1/db",
		"no slash":               "postgres:u:" + marker + "@127.0.0.1:1/db",
		"no scheme":              "u:" + marker + "@127.0.0.1:1/db",
		"another scheme":         "mysql://u:" + marker + "@127.0.0.1:1/db",
		"marker as the scheme":   marker + "://127.0.0.1:1/db",
		"only the password":      marker,
		"bad port":               "postgres://u:" + marker + "@127.0.0.1:99999/db",
		"bad option":             "postgres://u:" + marker + "@127.0.0.1:1/db?sslmode=" + marker,
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second) // it could reach a real host
			defer cancel()
			_, err := Open(ctx, address)
			require.Equal(t, ErrAddress, err)
			require.Equal(t, ErrAddress, RewriteKeyTables(ctx, address))
			for what, err := range map[string]error{
				"Migrate":        Migrate(address),
				"redactPassword": redactPassword(errors.New("cannot parse "+address), address),
			} {
				require.Error(t, err, what)
				require.NotContains(t, strings.ToLower(err.Error()), marker, what)
			}
		})
	}
	require.NotContains(t, ErrAddress.Error(), marker)
}

// Whatever the character, and wherever it is: an address is refused, or no part of the
// password passes for anything else.
func TestAddress_NoCharacterSplitsThePassword(t *testing.T) {
	const marker = "markersecret"
	accepted := 0
	for c := ' '; c <= '~'; c++ {
		for _, password := range []string{"%s" + marker, marker + "%s" + marker, marker + "%s", "9%s" + marker, "%s9" + marker} {
			for _, format := range []string{
				"postgres://localhost:%s@127.0.0.1:1/db?sslmode=disable", "postgresql://u:%s@127.0.0.1:1", "postgres://u:%s@h1:1,h2:2/db",
				"postgres://:%s@127.0.0.1:1/db", "postgres:/u:%s@127.0.0.1:1/db?sslmode=disable", "u:%s@127.0.0.1:1/db?sslmode=disable", "%s",
			} {
				address := strings.Replace(format, "%s", strings.Replace(password, "%s", string(c), 1), 1)
				if checkAddress(address) == nil {
					accepted++
					cfg, err := pgx.ParseConfig(address)
					require.True(t, err == nil, address)
					cfg.Password = ""
					rest := fmt.Sprint(cfg.Host, cfg.User, cfg.Database, cfg.RuntimeParams)
					for _, f := range cfg.Fallbacks {
						rest += f.Host
					}
					require.NotContains(t, rest, marker, address)
					require.EqualValues(t, 1, cfg.Port, address)
				}
				if u, err := ParseAddress(address); err == nil {
					require.True(t, u.User != nil, address)
					u.User = nil
					require.NotContains(t, u.String(), marker, address)
				}
			}
		}
	}
	require.Greater(t, accepted, 1000)
}

// Only the pool knows its options, so Open is the only one to refuse a bad one.
func TestAddress_ABadPoolOptionIsNotShown(t *testing.T) {
	_, err := Open(context.Background(), "postgres://u:p@127.0.0.1:1/db?pool_max_conns=markersecret")
	require.Equal(t, ErrAddress, err)
}

// An address that can be read, to a server that does not answer.
func TestAddress_ThePasswordIsNotInAConnectionError(t *testing.T) {
	for _, address := range []string{
		"postgres://u:marker%21secret@127.0.0.1:1/db",
		"postgres://u:marker%21secret@127.0.0.1:1/marker%21secret", // whatever else quotes it
		"postgres://u:marker%2Dsecret@127.0.0.1:1/marker-secret",
	} {
		ctx := context.Background()
		_, openErr := Open(ctx, address)
		for what, err := range map[string]error{"Open": openErr, "Migrate": Migrate(address), "RewriteKeyTables": RewriteKeyTables(ctx, address),
			"ConnectLike": connectLikePoolOf(t, address)} {
			require.ErrorContains(t, err, "127.0.0.1:1", "%s: an operator needs to know what did not answer", what)
			require.NotContains(t, err.Error(), "marker", what)
		}
	}
}

// connectLikePoolOf returns what ConnectLike says when the server of a pool has gone. The pool itself never connects.
func connectLikePoolOf(t *testing.T, address string) error {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), address)
	require.NoError(t, err)
	defer pool.Close()
	conn, err := ConnectLike(context.Background(), pool)
	require.Nil(t, conn)
	return err
}

// Only some characters stop pgx, and cmd/migrate, which reads the address more
// strictly. What worked before goes on working, with no part of it in the error.
func TestAddress_WhatOnlyMigrateRefuses(t *testing.T) {
	const marker = "markersecret"
	for name, address := range map[string]string{
		"hash":                    "postgres://u:" + marker + "#" + marker + "@127.0.0.1:1/db",
		"question mark":           "postgres://u:" + marker + "?" + marker + "@127.0.0.1:1/db",
		"question after a number": "postgres://localhost:9?" + marker + "@127.0.0.1:1/db",
		"hash after a number":     "postgres://localhost:9#" + marker + "@127.0.0.1:1/db",
		"question first":          "postgres://localhost:?" + marker + "@127.0.0.1:1/db",
		"bracket":                 "postgres://u:" + marker + "[" + marker + "@127.0.0.1:1/db",
		"backslash":               "postgres://u:" + marker + `\` + marker + "@127.0.0.1:1/db",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Open(context.Background(), address)
			require.ErrorContains(t, err, "127.0.0.1:1")
			require.NotContains(t, err.Error(), marker)
			require.EqualError(t, Migrate(address), ErrNothingDone.Error()+": "+ErrAddress.Error())
		})
	}
}

// Whatever follows an & would be an option, and the server names one that it does not
// know. This server does not answer, so it is the rule that is tested.
func TestAddress_NoReasonWithAPasswordAmongTheOptions(t *testing.T) {
	for _, address := range []string{
		"postgres://u@127.0.0.1:1/db?password=x&marker=x",
		"postgres://u:p@127.0.0.1:1/db?sslmode=disable&sslpassword=x&marker=x",
	} {
		_, err := Open(context.Background(), address)
		require.ErrorIs(t, err, errPasswordInOptions)
		require.ErrorIs(t, Migrate(address), errPasswordInOptions)
		require.ErrorIs(t, connectLikePoolOf(t, address), errPasswordInOptions)
	}
}

// chuvar reads its version from public.schema_migrations only, and checks no other table.
func TestAddress_NoOtherTableForTheVersion(t *testing.T) {
	for _, option := range []string{"x-migrations-table=other", "x-migrations-table-quoted=true", "x-migrations-table="} {
		address := "postgres://u:markersecret@127.0.0.1:1/db?" + option
		_, err := Open(context.Background(), address)
		require.ErrorIs(t, err, errOtherVersionTable)
		err = Migrate(address)
		require.ErrorIs(t, err, errOtherVersionTable)
		require.ErrorIs(t, err, ErrNothingDone)
		require.NotContains(t, err.Error(), "markersecret")
	}
}

func TestParseAddress_AcceptsWhatPostgresDoes(t *testing.T) {
	for _, address := range []string{
		"postgres://u:p%40%2F%23%3F%25@h:5432/db?sslmode=disable&application_name=a%40b",
		"postgresql://u@h/db",
		"postgres:///db?host=/var/run/postgresql",
		"postgres://u:p@[::1]:5432/db",
	} {
		_, err := ParseAddress(address)
		require.NoError(t, err, address)
	}
	require.NoError(t, checkAddress("postgres://u:p@%2Fvar%2Frun%2Fpostgresql/db"))
	require.NoError(t, checkAddress("postgres://u:p@h1:1,h2/db"))
}

func TestRedactPassword(t *testing.T) {
	const address = "postgres://u:hunter%2D%21@h/db"
	for _, text := range []string{"hunter-!", "hunter%2D%21", "hunter-%21", address} {
		got := redactPassword(errors.New("bad: "+text), address)
		require.NotContains(t, got.Error(), "hunter")
		require.Contains(t, got.Error(), "[REDACTED]")
	}
	other := errors.New("some failure")
	require.Equal(t, other, redactPassword(other, address))
	require.Equal(t, other, redactPassword(other, "postgres://u@h/db"))
	require.NoError(t, redactPassword(nil, address))
}
