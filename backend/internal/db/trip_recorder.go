package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgerrcode"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// How long TripRecorder.Record tries. Setting the record aside locks it for as long as
// questionTime, so lockedTime has to be longer than that.
var (
	silentTime = 10 * time.Second
	lockedTime = 3 * time.Minute
	tryTime    = 5 * time.Second
	pauseTime  = 200 * time.Millisecond
)

// ErrTripNotRecorded means that an event may be missing from the record.
var ErrTripNotRecorded = errors.New("db: the event could not be recorded")

// TripRecorder writes down why a tripwire stopped apiserver. Its connection is there from the start and used for
// nothing else, because whoever has apiserver's password can change that password, or use up the connections.
type TripRecorder struct {
	config *pgx.ConnConfig
	conn   *pgx.Conn
}

// NewTripRecorder connects. The caller has to Close it, unless the process ends.
func NewTripRecorder(ctx context.Context, databaseURL string) (*TripRecorder, error) {
	if err := checkAddress(databaseURL); err != nil {
		return nil, err
	}
	// As the pool reads it: the address can hold options that are for the pool, and Postgres would refuse them.
	pool, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, ErrAddress
	}
	cfg := pool.ConnConfig
	setOptions(cfg)
	// Whoever has the role's password can leave settings on the role. What is asked for here comes before those.
	for name, value := range map[string]string{
		"default_transaction_read_only":       "off",
		"default_transaction_isolation":       "read committed",
		"synchronous_commit":                  "on",
		"statement_timeout":                   "0",
		"transaction_timeout":                 "0",
		"idle_session_timeout":                "0",
		"idle_in_transaction_session_timeout": "0",
		"lock_timeout":                        fmt.Sprint(tryTime.Milliseconds()),
	} {
		cfg.RuntimeParams[name] = value
	}
	r := &TripRecorder{config: cfg}
	if err := r.connect(ctx); err != nil {
		return nil, fmt.Errorf("db: connecting to record tripwire events: %w", redactPassword(err, databaseURL))
	}
	return r, nil
}

func (r *TripRecorder) connect(ctx context.Context) (err error) {
	ctx, cancel := context.WithTimeout(ctx, silentTime)
	defer cancel()
	r.conn, err = pgx.ConnectConfig(ctx, r.config)
	return err
}

// Close is safe after Record too.
func (r *TripRecorder) Close() {
	if r.conn != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		r.conn.Close(ctx) //nolint:errcheck // there is nothing left to do with it
	}
}

// Record adds an event and returns its id. It tries again for as long as Postgres answers, up to lockedTime. It gives up once
// Postgres has not answered for silentTime and the attempt that is under way then has failed too. The error is
// ErrTripNotRecorded, with the last thing that Postgres said, if it said anything. If an answer was lost, the event can be there
// all the same, or twice: one too many costs the operator an acknowledgement, one too few hides an attack.
func (r *TripRecorder) Record(ctx context.Context, signal, detail string) (id string, err error) {
	ctx, cancel := context.WithTimeout(ctx, lockedTime)
	defer cancel()
	var said *pgconn.PgError
	for answered := time.Now(); ; {
		if id, err = r.try(ctx, signal, detail); err == nil {
			return id, nil
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			answered, said = time.Now(), pgErr
		}
		if ctx.Err() != nil || time.Since(answered) >= silentTime {
			if said != nil {
				return "", fmt.Errorf("%w: at last, %s; Postgres had said: %s", ErrTripNotRecorded, withoutAddress(err), withoutAddress(said))
			}
			return "", fmt.Errorf("%w: %s", ErrTripNotRecorded, withoutAddress(err))
		}
		select {
		case <-ctx.Done():
		case <-time.After(pauseTime):
		}
	}
}

func (r *TripRecorder) try(ctx context.Context, signal, detail string) (id string, err error) {
	if r.conn == nil || r.conn.IsClosed() {
		if err := r.connect(ctx); err != nil {
			return "", err
		}
	}
	// Longer than the lock_timeout, so that Postgres is the one to end the wait.
	ctx, cancel := context.WithTimeout(ctx, tryTime+tryTime/2)
	defer cancel()
	err = r.conn.QueryRow(ctx, `INSERT INTO public.tripwire_events (signal, detail) VALUES ($1, $2) RETURNING id::text`,
		signal, shorten(detail)).Scan(&id)
	return id, err
}

// shorten fits a text into tripwire_events.detail.
func shorten(detail string) string {
	runes := []rune(strings.ReplaceAll(strings.ToValidUTF8(detail, "?"), "\x00", "?"))
	return string(runes[:min(len(runes), 1000)])
}

// withoutAddress is for the log. pgx puts the address into its error when it cannot connect, and Postgres can put it into a refused login.
func withoutAddress(err error) string {
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &pgErr) && pgerrcode.IsInvalidAuthorizationSpecification(pgErr.Code):
		return "Postgres refused the login (SQLSTATE " + pgErr.Code + ")"
	case errors.As(err, &pgErr):
		return pgErr.Error()
	case errors.Is(err, context.DeadlineExceeded):
		return "no answer in time"
	default:
		return "no connection to Postgres"
	}
}

// OpenWatched is Open for a program that must never be refused a query: refused is called with what Postgres says each time that it
// lacks a right. That happens while the connection is in use, so refused must neither wait nor use the pool.
func OpenWatched(ctx context.Context, databaseURL string, refused func(message string)) (*pgxpool.Pool, error) {
	return openChecked(ctx, databaseURL, func(cfg *pgx.ConnConfig) {
		before := cfg.OnPgError
		cfg.OnPgError = func(conn *pgconn.PgConn, err *pgconn.PgError) bool {
			if err.Code == pgerrcode.InsufficientPrivilege {
				refused(err.Message)
			}
			return before(conn, err)
		}
	})
}
