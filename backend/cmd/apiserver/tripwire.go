package main

import (
	"context"
	"errors"
	"log/slog"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/abradner/chuvar/backend/internal/db"
)

// What apiserver exits with. docs/operations.md, "When a tripwire stopped chuvar", tells the operator.
const (
	exitError       = 1
	exitTripped     = 3 // an event is on record, and a person has to acknowledge it
	exitNotRecorded = 4 // an attack is suspected, and an event may be missing from the record
)

// stopLimit ends the process if anything hangs while it stops. Recording gets four fifths of it.
var stopLimit = 5 * time.Minute

// logLimit is how long a line of the log may hold up the stopping: whatever reads the log can hang.
const logLimit = time.Second

// reason is why apiserver stops. One with a signal is a tripwire's, and is recorded.
type reason struct {
	signal, detail string
	err            error // of a reason without a signal
}

// tripwire stops apiserver: it destroys the keys, closes the listeners, records why, and exits. Nothing else ends the process
// meanwhile, short of SIGKILL and a crash: no error on the way, such as that of a listener that was closed, and no signal, such as the one for a log that nobody
// reads any more. Otherwise it could end before the event is recorded.
type tripwire struct {
	exit     func(code int)
	hold     func() // keeps signals from ending the process
	settling func() // for tests: runs before a reason is dealt with
	record   func(ctx context.Context, signal, detail string) (id string, err error)

	mu      sync.Mutex
	armed   bool
	why     *reason
	over    bool     // the exit code is settled
	cleanup []func() // in this order
}

func newTripwire(exit func(code int)) *tripwire {
	return &tripwire{exit: exit, settling: func() {}, hold: func() {
		signal.Ignore(syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGPIPE)
	}}
}

// arm makes trip count. Before that a refused query is an error like any other, and nothing is open yet.
func (t *tripwire) arm(record func(ctx context.Context, signal, detail string) (id string, err error)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.record, t.armed = record, true
}

// onStop adds something to do when apiserver stops, after what is there already. If it is stopping, it does that at once.
// It has to be safe to do it twice, and must not wait for the database.
func (t *tripwire) onStop(do func()) {
	t.mu.Lock()
	stopping := t.why != nil
	if !stopping {
		t.cleanup = append(t.cleanup, do)
	}
	t.mu.Unlock()
	if stopping {
		do()
	}
}

// trip stops apiserver because something looks like an attack. It doesn't wait. Only the first one is recorded.
// The detail is stored and logged: no address, password or content belongs in it.
func (t *tripwire) trip(signal, detail string) {
	t.stop(reason{signal: signal, detail: detail})
}

// end stops apiserver for the reason that run ended, or lets a trip finish. It never returns.
func (t *tripwire) end(err error) {
	t.stop(reason{err: err})
	select {}
}

func (t *tripwire) stop(why reason) {
	if !t.take(why) {
		slog.Warn("apiserver: stopping already", "signal", why.signal, "detail", why.detail, "error", why.err)
	}
}

// take reports false for a reason that comes too late to count. It must not log: whoever waits for t.mu could then not stop.
func (t *tripwire) take(why reason) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case why.signal != "" && !t.armed:
		return true
	case t.over, t.why != nil && (t.why.signal != "" || why.signal == ""):
		return false
	}
	if why.signal != "" {
		t.hold()
	}
	// Whatever came first must not hide an attack.
	started := t.why != nil
	t.why = &why
	if !started {
		go t.finish()
	}
	return true
}

// say logs, but does not wait for long.
func say(message string, args ...any) {
	done := make(chan struct{})
	go func() {
		slog.Error(message, args...)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(logLimit):
	}
}

func (t *tripwire) finish() {
	hung := time.AfterFunc(stopLimit, func() {
		say("apiserver: stopping took too long; look at what is above this line")
		t.mu.Lock()
		code := exitNotRecorded
		if t.why.signal == "" {
			code = exitError
		}
		t.mu.Unlock()
		t.exit(code)
	})
	defer hung.Stop()

	t.mu.Lock()
	cleanup := t.cleanup
	t.mu.Unlock()
	for _, do := range cleanup {
		do()
	}
	for {
		t.mu.Lock()
		why := t.why
		t.mu.Unlock()
		t.settling()
		code := t.settle(*why)
		t.mu.Lock()
		t.over = t.why == why
		done := t.over
		t.mu.Unlock()
		if done {
			t.exit(code)
			return
		}
	}
}

// settle records why, if that is a tripwire's reason, and returns the exit code.
func (t *tripwire) settle(why reason) int {
	if why.signal == "" {
		var open *db.TrippedError
		switch {
		case why.err == nil:
			return 0
		case errors.As(why.err, &open):
			say("apiserver: fatal", "error", why.err)
			return exitTripped
		default:
			say("apiserver: fatal", "error", why.err)
			return exitError
		}
	}
	say("apiserver: SECURITY — a tripwire stopped chuvar. Its keys are destroyed and it serves nothing any more. Let it end by itself: it "+
		`still has to record this, which can take minutes (docs/operations.md, "When a tripwire stopped chuvar")`, "signal", why.signal, "detail", why.detail)
	ctx, cancel := context.WithTimeout(context.Background(), stopLimit*4/5)
	defer cancel()
	id, err := t.record(ctx, why.signal, why.detail)
	if err != nil {
		say("apiserver: SECURITY — the event may be missing from the record, so chuvar might start again without a question. "+
			"Don't start it before you know what happened", "signal", why.signal, "detail", why.detail, "error", err)
		return exitNotRecorded
	}
	say("apiserver: the event is recorded, and chuvar stays down until a person has acknowledged it", "event", id)
	return exitTripped
}
