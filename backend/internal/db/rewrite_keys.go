package db

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgerrcode"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var (
	// ErrOldRowsKept means Postgres kept old rows because something may still read them.
	ErrOldRowsKept = errors.New("Postgres kept old rows for something that may still read them. End every other " +
		"transaction on this server, in any database, and look for prepared transactions and replication slots")
	// ErrNotOwner means a table was skipped for lack of rights.
	ErrNotOwner = errors.New("this needs the owner of the database, or a superuser")

	errNoReport = errors.New("Postgres did not say whether it kept old rows, so it may have skipped the table, " +
		"which it does for anyone but the owner of the database or a superuser")
)

// rewriteLockTimeout bounds how long RewriteKeyTables waits for each table. Whoever
// wants that table next queues behind it, so this also bounds how long it can hold
// up a running chuvar.
var rewriteLockTimeout = 2 * time.Second

// ErrOthersConnected means RewriteSealedTables would have held up someone else.
var ErrOthersConnected = errors.New("db: something else is connected to the database")

var (
	// keyTables hold locked keys, or did hold copies of them. They are small.
	keyTables = []string{"public.kek_wrappings", "public.data_keys", "pg_catalog.pg_statistic"}
	// sealedTables hold encrypted content, and can take a while.
	sealedTables = []string{"public.facts", "public.staged_diffs", "public.grant_requests", "public.reviewer_tokens"}
)

// RewriteKeyTables removes what an update or a delete leaves in the files of the
// tables that hold the vault's locked keys, and of the planner's statistics. Until
// then a retired key still opens its old row there. Plain VACUUM only marks the
// space as free.
//
// Each table is locked for a moment only, and one that is in use is given up on. The
// write-ahead log and freed disk space are out of reach (docs/operations.md, "What
// stays on the disk").
//
// It needs the owner's rights, which only cmd/migrate has.
func RewriteKeyTables(ctx context.Context, databaseURL string) error {
	return rewrite(ctx, databaseURL, keyTables, false)
}

// RewriteSealedTables does the same for every table with a sealed column too, for
// after the vault's keys were replaced. That locks them for as long as it takes, so
// it refuses while anything else is connected.
func RewriteSealedTables(ctx context.Context, databaseURL string) error {
	return rewrite(ctx, databaseURL, append(append([]string{}, keyTables...), sealedTables...), true)
}

func rewrite(ctx context.Context, databaseURL string, tables []string, alone bool) error {
	if err := checkAddress(databaseURL); err != nil {
		return err
	}
	cfg, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		return ErrAddress
	}
	cfg.RuntimeParams["search_path"] = searchPath
	var report vacuumReport
	cfg.OnNotice = func(_ *pgconn.PgConn, n *pgconn.Notice) { report.add(n) }
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return fmt.Errorf("db: connecting: %w", redactPassword(err, databaseURL))
	}
	defer conn.Close(ctx) //nolint:errcheck // nothing left to save
	if err := checkPlanted(ctx, conn); err != nil {
		return err
	}

	if _, err := conn.Exec(ctx, fmt.Sprintf(`SET lock_timeout = %d`, rewriteLockTimeout.Milliseconds())); err != nil {
		return fmt.Errorf("db: set lock timeout: %w", err)
	}
	if alone {
		if err := requireAlone(ctx, conn); err != nil {
			return err
		}
	}
	var kept error
	for _, table := range tables {
		report = vacuumReport{}
		_, err := conn.Exec(ctx, `VACUUM (FULL, VERBOSE) `+table)
		if err == nil {
			err = report.result()
		}
		err = explain(err)
		if err != nil {
			err = fmt.Errorf("db: rewrite %s: %w", table, err)
		}
		if errors.Is(err, ErrOldRowsKept) {
			kept = errors.Join(kept, err) // the other tables may still work
			continue
		}
		if err != nil {
			return err
		}
	}
	return kept
}

// vacuumReport is what VACUUM (FULL, VERBOSE) says about one table. Rows that
// something may still read are carried into the new file, and only VACUUM knows them
// all: open transactions in any database, prepared ones, replication slots, standbys.
type vacuumReport struct {
	counted bool
	kept    bool
	warning string
}

var firstNumber = regexp.MustCompile(`[0-9]+`)

// add takes in one notice. The count of old rows that were kept is the only number on
// the first line of the detail of an INFO notice, in every translation of Postgres.
// The server sends INFO whatever the settings are.
func (r *vacuumReport) add(n *pgconn.Notice) {
	switch n.SeverityUnlocalized {
	case "WARNING":
		r.warning = n.Message
	case "INFO":
		line, _, _ := strings.Cut(n.Detail, "\n")
		if count := firstNumber.FindString(line); count != "" {
			r.counted = true
			r.kept = r.kept || strings.Trim(count, "0") != ""
		}
	}
}

// result is nil only if Postgres said that it kept no old row. When it skips a table
// it says so in a warning, or not at all, depending on its settings. A warning beside
// a count is about something else.
func (r *vacuumReport) result() error {
	switch {
	case r.counted && r.kept:
		return ErrOldRowsKept
	case r.counted:
		return nil
	case r.warning != "":
		return fmt.Errorf("%w: %s", ErrNotOwner, r.warning)
	default:
		return errNoReport
	}
}

// explain says what to do about the two errors that an operator is likely to meet.
func explain(err error) error {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return err
	}
	switch pgErr.Code {
	case pgerrcode.LockNotAvailable:
		return fmt.Errorf("the table is in use. Wait a moment or stop chuvar: %w", err)
	case pgerrcode.DataCorrupted:
		// VACUUM meets an old row whose long values are already gone, because another
		// transaction keeps the row but not those.
		return fmt.Errorf("%w. If this stays when there are none, the database may be damaged: %w", ErrOldRowsKept, err)
	}
	return err
}

// requireAlone allows a connection that was just closed, such as the one that
// migrated, a moment to go away.
func requireAlone(ctx context.Context, conn *pgx.Conn) error {
	for deadline := time.Now().Add(rewriteLockTimeout); ; time.Sleep(50 * time.Millisecond) {
		var others int
		if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND pid <> pg_backend_pid() AND usename IS NOT NULL`).Scan(&others); err != nil {
			return fmt.Errorf("db: look for other connections: %w", err)
		}
		if others == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%w (%d connections)", ErrOthersConnected, others)
		}
	}
}
