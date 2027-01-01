package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

// listen does what brokerd does to get its socket. The claim lasts until the
// test ends.
func listen(t *testing.T, socketPath string) (*net.UnixListener, error) {
	t.Helper()
	claim, err := ClaimSocket(socketPath)
	if err != nil {
		return nil, err
	}
	t.Cleanup(claim.Release)
	return claim.Listen()
}

// listenUnclaimed stands for a program that knows nothing of the lock.
func listenUnclaimed(t *testing.T, socketPath string) *net.UnixListener {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func TestListen_DirectoryAndSocketPermissions(t *testing.T) {
	dir := t.TempDir()
	socketPath := filepath.Join(dir, "nested", "brokerd.sock")

	ln, err := listen(t, socketPath)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	sockInfo, err := os.Stat(socketPath)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if perm := sockInfo.Mode().Perm(); perm != 0o600 {
		t.Errorf("socket mode = %04o, want 0600", perm)
	}

	dirInfo, err := os.Stat(filepath.Dir(socketPath))
	if err != nil {
		t.Fatalf("stat socket directory: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Errorf("socket directory mode = %04o, want 0700", perm)
	}
}

func TestListen_StaleSocketIsReplaced(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "brokerd.sock")
	leaveStaleSocket(t, socketPath)

	ln, err := listen(t, socketPath)
	if err != nil {
		t.Fatalf("Listen (should replace the stale socket file): %v", err)
	}
	defer ln.Close()
	requireReachable(t, socketPath, ln)
}

// leaveStaleSocket leaves what a brokerd that was killed leaves: a socket file
// that nothing listens on. An ordinary Close would remove the file.
func leaveStaleSocket(t *testing.T, socketPath string) {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		t.Fatalf("making a stale socket: %v", err)
	}
	ln.SetUnlinkOnClose(false)
	ln.Close()
	if _, err := os.Lstat(socketPath); err != nil {
		t.Fatalf("the stale socket is not there: %v", err)
	}
}

// requireReachable checks that a client of socketPath gets to ln and not to
// some other listener, or to none. Nothing else may be accepting from ln.
func requireReachable(t *testing.T, socketPath string, ln *net.UnixListener) {
	t.Helper()
	client, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("dialling the listener that should be there: %v", err)
	}
	defer client.Close()
	if _, err := client.Write([]byte("hello")); err != nil {
		t.Fatalf("writing to the listener: %v", err)
	}
	ln.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
	// An earlier Listen may have left its probe in the queue: a connection that
	// ends without a byte.
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			t.Fatalf("the client did not reach this listener: %v", err)
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
		got := make([]byte, 5)
		n, _ := conn.Read(got)
		conn.Close()
		if n > 0 {
			return
		}
	}
}

// A second brokerd must leave the first one's socket alone. Taking the path
// over would leave the first running, with its key, where no client can reach it.
// The first keeps its claim when its socket file is gone, and while it finishes
// what it has accepted.
func TestClaimSocket_LastsUntilItIsReleased(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "brokerd.sock")
	first, err := ClaimSocket(socketPath)
	if err != nil {
		t.Fatalf("first ClaimSocket: %v", err)
	}
	defer first.Release()
	requireRefused := func(when string) {
		t.Helper()
		second, err := ClaimSocket(socketPath)
		if err == nil {
			second.Release()
			t.Fatalf("a second claim succeeded while the first %s", when)
		}
		if !strings.Contains(err.Error(), "another brokerd") {
			t.Errorf("error = %q, want it to name another brokerd", err)
		}
	}

	requireRefused("was starting")
	ln, err := first.Listen()
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	requireRefused("was listening")
	requireReachable(t, socketPath, ln)
	if err := os.Remove(socketPath); err != nil {
		t.Fatalf("deleting the socket file: %v", err)
	}
	requireRefused("was listening on a deleted file")
	ln.Close()
	requireRefused("was stopping")

	first.Release()
	third, err := listen(t, socketPath)
	if err != nil {
		t.Fatalf("after the first let go: %v", err)
	}
	defer third.Close()
	requireReachable(t, socketPath, third)
}

// What took the path in the meantime is not this brokerd's to remove.
func TestListen_ClosingLeavesAnotherSocketAlone(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "brokerd.sock")
	ln, err := listen(t, socketPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	if err := os.Remove(socketPath); err != nil {
		t.Fatalf("deleting the socket file: %v", err)
	}
	other := listenUnclaimed(t, socketPath)

	ln.Close()
	requireReachable(t, socketPath, other)
}

// Between the claim and Listen a person may be unlocking the key. Clients are
// turned away until brokerd can answer them.
func TestClaimSocket_DoesNotListenYet(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "brokerd.sock")
	leaveStaleSocket(t, socketPath)
	claim, err := ClaimSocket(socketPath)
	if err != nil {
		t.Fatalf("ClaimSocket: %v", err)
	}
	defer claim.Release()

	if c, err := net.Dial("unix", socketPath); err == nil {
		c.Close()
		t.Fatal("a client got a connection that nobody is ready to answer")
	}
}

// A program that does not know the lock is found by asking the socket, both
// before the key is unlocked and right before listening.
func TestSocket_RefusesWhileSomethingElseListens(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "brokerd.sock")
	claim, err := ClaimSocket(socketPath)
	if err != nil {
		t.Fatalf("ClaimSocket: %v", err)
	}
	other := listenUnclaimed(t, socketPath)

	ln, lateErr := claim.Listen()
	if lateErr == nil {
		ln.Close()
	}
	claim.Release()
	claim, earlyErr := ClaimSocket(socketPath)
	if earlyErr == nil {
		claim.Release()
	}
	for when, err := range map[string]error{"Listen": lateErr, "ClaimSocket": earlyErr} {
		if err == nil || !strings.Contains(err.Error(), "already listening") {
			t.Errorf("%s: error = %v, want it to say that something is already listening", when, err)
		}
	}
	requireReachable(t, socketPath, other)
}

// Only a refused connection shows that a socket is stale. After any other
// answer, somebody may still be using it.
func TestListen_RefusesWhenItCannotTell(t *testing.T) {
	tests := map[string]func(t *testing.T, socketPath string){
		// What a brokerd that hangs looks like.
		"its queue is full": func(t *testing.T, socketPath string) {
			fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatalf("socket: %v", err)
			}
			t.Cleanup(func() { unix.Close(fd) }) //nolint:errcheck
			if err := unix.Bind(fd, &unix.SockaddrUnix{Name: socketPath}); err != nil {
				t.Fatalf("bind: %v", err)
			}
			if err := unix.Listen(fd, 0); err != nil {
				t.Fatalf("listen: %v", err)
			}
			for range 100 {
				c, err := net.DialTimeout("unix", socketPath, 100*time.Millisecond)
				if err != nil {
					return
				}
				t.Cleanup(func() { c.Close() })
			}
			t.Fatal("the queue did not fill up")
		},
		"it is another kind of socket": func(t *testing.T, socketPath string) {
			c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: socketPath, Net: "unixgram"})
			if err != nil {
				t.Fatalf("ListenUnixgram: %v", err)
			}
			t.Cleanup(func() { c.Close() })
		},
	}
	for name, occupy := range tests {
		t.Run(name, func(t *testing.T) {
			socketPath := filepath.Join(t.TempDir(), "brokerd.sock")
			occupy(t, socketPath)
			before, err := os.Lstat(socketPath)
			if err != nil {
				t.Fatalf("lstat: %v", err)
			}

			ln, err := listen(t, socketPath)
			if err == nil {
				ln.Close()
				t.Fatal("Listen replaced a socket that somebody may be using")
			}
			if !strings.Contains(err.Error(), "cannot tell") {
				t.Errorf("error = %q, want it to say that it cannot tell", err)
			}
			if after, err := os.Lstat(socketPath); err != nil || !os.SameFile(before, after) {
				t.Errorf("the socket was removed or replaced (%v)", err)
			}
		})
	}
}

// However many start at once over a stale socket, one gets it, and clients reach
// that one.
func TestListen_ManyAtOnceLeaveOneReachable(t *testing.T) {
	for range 50 {
		socketPath := filepath.Join(t.TempDir(), "brokerd.sock")
		leaveStaleSocket(t, socketPath)

		start := make(chan struct{})
		listeners := make(chan *net.UnixListener, 8)
		var wg sync.WaitGroup
		for range cap(listeners) {
			wg.Go(func() {
				<-start
				if ln, err := listen(t, socketPath); err == nil {
					listeners <- ln
				}
			})
		}
		close(start)
		wg.Wait()
		close(listeners)

		var got []*net.UnixListener
		for ln := range listeners {
			defer ln.Close()
			got = append(got, ln)
		}
		if len(got) != 1 {
			t.Fatalf("%d of 8 got the socket, want exactly 1", len(got))
		}
		requireReachable(t, socketPath, got[0])
	}
}

func TestListen_RefusesNonSocketAtPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "not-a-socket")
	if err := os.WriteFile(path, []byte("regular file"), 0o600); err != nil {
		t.Fatalf("writing fixture file: %v", err)
	}

	if _, err := listen(t, path); err == nil {
		t.Fatal("Listen() over an existing regular file: want error, got nil")
	}
	// The file must survive — Listen must never delete something it didn't
	// create and doesn't understand.
	if _, err := os.Stat(path); err != nil {
		t.Errorf("regular file was removed by a failed Listen(): %v", err)
	}
}

// TestServe_MalformedJSONRejected exercises handleConn's json.Unmarshal
// error branch directly over a real socket, independent of any Broker —
// confirming the socket layer itself refuses garbage input with a typed
// response rather than hanging or crashing the connection goroutine.
func TestServe_MalformedJSONRejected(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "brokerd.sock")
	ln, err := listen(t, socketPath)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	handlerCalled := false
	go Serve(ctx, ln, func(ctx context.Context, req Request) Result {
		handlerCalled = true
		return Result{Code: OK}
	})

	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("{not valid json\n")); err != nil {
		t.Fatalf("write: %v", err)
	}

	var res Result
	if err := json.NewDecoder(conn).Decode(&res); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	if res.Code != ScopeDenied {
		t.Fatalf("response to malformed JSON = %+v, want SCOPE_DENIED", res)
	}
	if handlerCalled {
		t.Error("Handler was invoked for a request that never parsed")
	}
}

// TestServe_OversizedRequestRejected exercises maxRequestLine's boundary —
// a same-uid caller (confused or otherwise) handing the connection an
// unbounded stream must not be able to grow this process's memory without
// limit.
func TestServe_OversizedRequestRejected(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "brokerd.sock")
	ln, err := listen(t, socketPath)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Serve(ctx, ln, func(ctx context.Context, req Request) Result {
		return Result{Code: OK}
	})

	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	// One line, no newline, larger than maxRequestLine — bufio.Reader's
	// ReadString keeps buffering until it sees '\n' or the peer closes, so
	// this writes past the limit and then closes to force ReadString to
	// return what it has.
	oversized := make([]byte, maxRequestLine+1024)
	for i := range oversized {
		oversized[i] = 'a'
	}
	if _, err := conn.Write(oversized); err != nil {
		t.Fatalf("write: %v", err)
	}
	conn.(*net.UnixConn).CloseWrite() //nolint:errcheck

	var res Result
	if err := json.NewDecoder(conn).Decode(&res); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	if res.Code != ScopeDenied || res.Message != "request too large" {
		t.Fatalf("response to an oversized request = %+v, want SCOPE_DENIED \"request too large\"", res)
	}
}

// TestServe_WaitsForInFlightHandlersBeforeReturning is the regression test
// for Serve's doc comment: cmd/brokerd destroys the signing key immediately
// after Serve returns, so Serve returning early — while a handler goroutine
// might still be mid-Sign — would be a real, if narrow, use-after-destroy
// race against guarded memory (see keyring's package doc on why that's an
// unrecoverable SIGSEGV, not a catchable error). This confirms the drain
// actually happens rather than merely being documented.
func TestServe_WaitsForInFlightHandlersBeforeReturning(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "brokerd.sock")
	ln, err := listen(t, socketPath)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}

	release := make(chan struct{})
	handlerEntered := make(chan struct{})
	handler := func(ctx context.Context, req Request) Result {
		close(handlerEntered)
		<-release // held open until the test says otherwise
		return Result{Code: OK}
	}

	ctx, cancel := context.WithCancel(context.Background())
	serveReturned := make(chan struct{})
	go func() {
		Serve(ctx, ln, handler)
		close(serveReturned)
	}()

	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	req, _ := json.Marshal(Request{Op: "preflight", Token: "x", Scope: "git.sign"})
	if _, err := conn.Write(append(req, '\n')); err != nil {
		t.Fatalf("write: %v", err)
	}

	select {
	case <-handlerEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("handler was never invoked")
	}

	cancel() // request shutdown while the handler is still blocked

	select {
	case <-serveReturned:
		t.Fatal("Serve returned while a handler was still in flight — the drain did not happen")
	case <-time.After(200 * time.Millisecond):
		// Expected: still waiting on the in-flight handler.
	}

	close(release) // let the handler finish

	select {
	case <-serveReturned:
		// Expected: Serve returns promptly once the handler completes.
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return after the in-flight handler completed")
	}
}

// scriptedListener answers each AcceptUnix from a script, and then blocks until
// it is closed, like a listener without clients. For use in a synctest bubble,
// where the times it notes are exact.
type scriptedListener struct {
	script func(n int) (conn *net.UnixConn, err error, more bool)
	asked  []time.Time
	closed chan struct{}
}

func (l *scriptedListener) AcceptUnix() (*net.UnixConn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	default:
	}
	l.asked = append(l.asked, time.Now())
	// Without a pause the bubble's clock would stand still, and this go on forever.
	if len(l.asked) < 10_000 {
		if conn, err, more := l.script(len(l.asked)); more {
			return conn, err
		}
	}
	<-l.closed
	return nil, net.ErrClosed
}

func (l *scriptedListener) Close() error {
	close(l.closed)
	return nil
}

// hungUp is a connection whose client has gone without sending anything.
func hungUp(t *testing.T) *net.UnixConn {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	unix.Close(fds[1]) //nolint:errcheck
	f := os.NewFile(uintptr(fds[0]), "hung up")
	defer f.Close()
	conn, err := net.FileConn(f)
	if err != nil {
		t.Fatalf("FileConn: %v", err)
	}
	return conn.(*net.UnixConn)
}

// captureLog collects what is logged until the test ends. Read it only once
// nothing logs any more.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var log bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(before) })
	return &log
}

func refuseAll(context.Context, Request) Result { return Result{Code: ScopeDenied} }

func TestServe_WaitsLongerAfterEachFailedAccept(t *testing.T) {
	captureLog(t)
	synctest.Test(t, func(t *testing.T) {
		ln := &scriptedListener{closed: make(chan struct{})}
		ln.script = func(n int) (*net.UnixConn, error, bool) {
			if n == 12 {
				return hungUp(t), nil, true
			}
			return nil, unix.EMFILE, n < 15
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			Serve(ctx, ln, refuseAll)
			close(done)
		}()
		time.Sleep(time.Minute)
		cancel()
		<-done

		ms := time.Millisecond
		want := []time.Duration{
			5 * ms, 10 * ms, 20 * ms, 40 * ms, 80 * ms, 160 * ms, 320 * ms, 640 * ms,
			time.Second, time.Second, time.Second, // no longer than this
			0,               // the 12th worked
			5 * ms, 10 * ms, // and so it starts again
		}
		var got []time.Duration
		for i := range ln.asked[1:] {
			got = append(got, ln.asked[i+1].Sub(ln.asked[i]))
		}
		if !slices.Equal(got, want) {
			t.Errorf("pauses between accepts:\n got %v\nwant %v", got, want)
		}
	})
}

func TestServe_ShutdownEndsThePauseAtOnce(t *testing.T) {
	captureLog(t)
	synctest.Test(t, func(t *testing.T) {
		ln := &scriptedListener{closed: make(chan struct{})}
		ln.script = func(int) (*net.UnixConn, error, bool) { return nil, unix.EMFILE, true }
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			Serve(ctx, ln, refuseAll)
			close(done)
		}()
		// By now each pause takes a second. Stop in the middle of one.
		time.Sleep(10 * time.Second)
		synctest.Wait()
		for last := 0; last != len(ln.asked); {
			last = len(ln.asked)
			time.Sleep(time.Millisecond)
			synctest.Wait()
		}

		stopped := time.Now()
		cancel()
		<-done
		if took := time.Since(stopped); took != 0 {
			t.Errorf("Serve went on for %v after the shutdown", took)
		}
	})
}

func TestServe_LogsFailedAcceptsOnceAMinute(t *testing.T) {
	for name, script := range map[string]func(t *testing.T, n int) (*net.UnixConn, error, bool){
		"when all fail": func(*testing.T, int) (*net.UnixConn, error, bool) {
			return nil, unix.EMFILE, true
		},
		// As when each connection that ends frees the one file descriptor that
		// the next one takes.
		"when every other one works": func(t *testing.T, n int) (*net.UnixConn, error, bool) {
			if n%2 == 0 {
				time.Sleep(time.Second)
				return hungUp(t), nil, true
			}
			return nil, unix.EMFILE, true
		},
	} {
		t.Run(name, func(t *testing.T) {
			log := captureLog(t)
			synctest.Test(t, func(t *testing.T) {
				ln := &scriptedListener{closed: make(chan struct{})}
				ln.script = func(n int) (*net.UnixConn, error, bool) { return script(t, n) }
				ctx, cancel := context.WithCancel(t.Context())
				done := make(chan struct{})
				go func() {
					Serve(ctx, ln, refuseAll)
					close(done)
				}()
				time.Sleep(time.Second)
				synctest.Wait()
				if got := strings.Count(log.String(), "accept failed"); got != 1 {
					t.Errorf("%d lines in the first second, want 1:\n%s", got, log)
				}
				time.Sleep(10*time.Minute - 2*time.Second)
				cancel()
				<-done
			})
			if got := strings.Count(log.String(), "accept failed"); got < 9 || got > 10 {
				t.Errorf("%d lines in ten minutes, want one a minute:\n%s", got, log)
			}
			if !strings.Contains(log.String(), unix.EMFILE.Error()) {
				t.Errorf("the log does not say why:\n%s", log)
			}
		})
	}
}

// While accept fails, what was accepted before is still answered, and a shutdown
// still waits for it: cmd/brokerd destroys the signing key once Serve returns.
func TestServe_FailedAcceptsLeaveConnectionsAlone(t *testing.T) {
	captureLog(t)
	socketPath := filepath.Join(t.TempDir(), "brokerd.sock")
	ln, err := listen(t, socketPath)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	// A deadline that has passed makes every accept fail, until it is taken back.
	fail := func() { ln.SetDeadline(time.Unix(1, 0)) } //nolint:errcheck
	restore := func() { ln.SetDeadline(time.Time{}) }  //nolint:errcheck

	entered := make(chan struct{})
	release := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan struct{})
	go func() {
		Serve(ctx, ln, func(context.Context, Request) Result {
			entered <- struct{}{}
			<-release
			return Result{Code: OK}
		})
		close(served)
	}()

	ask := func() net.Conn {
		t.Helper()
		conn, err := net.Dial("unix", socketPath)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		t.Cleanup(func() { conn.Close() })
		conn.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
		if _, err := conn.Write([]byte("{}\n")); err != nil {
			t.Fatalf("write: %v", err)
		}
		return conn
	}
	inHandler := func(when string) {
		t.Helper()
		select {
		case <-entered:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the request did not reach the handler", when)
		}
	}
	answered := func(conn net.Conn, when string) {
		t.Helper()
		var res Result
		if err := json.NewDecoder(conn).Decode(&res); err != nil || res.Code != OK {
			t.Fatalf("%s: answer = %+v, %v", when, res, err)
		}
	}

	first := ask()
	inHandler("before")
	fail()
	release <- struct{}{}
	answered(first, "while accept fails")

	second := ask()
	restore()
	inHandler("once accept works again")

	fail()
	cancel()
	select {
	case <-served:
		t.Fatal("Serve returned while a request was still in its handler")
	case <-time.After(200 * time.Millisecond):
	}
	release <- struct{}{}
	answered(second, "during the shutdown")
	select {
	case <-served:
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return after the last request was done")
	}
}

// TestHandleConn_HandlerContextHasConnectionDeadline is the regression test
// for round-2 review's finding: conn.SetDeadline only bounds the socket
// I/O, not the ctx handed to the Handler (and, in the real broker, threaded
// into pool.Exec for the audit-log write). A stalled DB could previously
// hold a handler goroutine open indefinitely, well past the advertised 10s
// connDeadline. This asserts the derived-context wiring directly — that the
// context handleConn passes to Handler carries a deadline, and that the
// deadline is connDeadline out from this connection's own accept time —
// rather than sleeping past the full window, which would make the test
// slow and only prove the same thing indirectly.
func TestHandleConn_HandlerContextHasConnectionDeadline(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "brokerd.sock")
	ln, err := listen(t, socketPath)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}

	var gotDeadline time.Time
	var hasDeadline bool
	handlerCalled := make(chan struct{})
	handler := func(ctx context.Context, req Request) Result {
		gotDeadline, hasDeadline = ctx.Deadline()
		close(handlerCalled)
		return Result{Code: OK}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Serve(ctx, ln, handler)

	before := time.Now()
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	req, _ := json.Marshal(Request{Op: "preflight", Token: "x", Scope: "git.sign"})
	if _, err := conn.Write(append(req, '\n')); err != nil {
		t.Fatalf("write: %v", err)
	}

	select {
	case <-handlerCalled:
	case <-time.After(2 * time.Second):
		t.Fatal("handler was never invoked")
	}
	after := time.Now()

	if !hasDeadline {
		t.Fatal("handler's context has no deadline — the daemon-lifetime ctx was passed through " +
			"unmodified, so a stalled audit write (e.g. an unreachable DB) can hold this goroutine " +
			"open indefinitely")
	}
	// The deadline must fall within [before+connDeadline, after+connDeadline]:
	// derived from *this connection's* own accept time via connDeadline —
	// the same window conn.SetDeadline itself uses — not some unrelated or
	// daemon-lifetime window.
	if gotDeadline.Before(before.Add(connDeadline)) || gotDeadline.After(after.Add(connDeadline)) {
		t.Errorf("handler context deadline = %v, want within [%v, %v]",
			gotDeadline, before.Add(connDeadline), after.Add(connDeadline))
	}
}

// TestPeerUIDMatches_SameUserAccepted is the positive case for the #77
// spike's uid gate: a same-uid connection (every test in this package, and
// every real chuvar deployment per the spike's host facts) is accepted.
func TestPeerUIDMatches_SameUserAccepted(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "brokerd.sock")
	ln, err := listen(t, socketPath)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	var got *net.UnixConn
	accepted := make(chan struct{})
	go func() {
		c, err := ln.AcceptUnix()
		if err == nil {
			got = c
		}
		close(accepted)
	}()

	client, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()
	<-accepted
	if got == nil {
		t.Fatal("accept failed")
	}
	defer got.Close()

	if !peerUIDMatches(got) {
		t.Error("peerUIDMatches() = false for a same-process (same-uid) connection, want true")
	}
}

// TestHandleConn_CrossUserConnectionNeverReachesSocketPath is the #77
// spike's finding 4, reproduced live: with the socket at its real default
// permissions (0600 inside a 0700 directory), a connection attempt from a
// genuinely different OS user fails at connect() itself — it never reaches
// accept()/SO_PEERCRED at all. Uses `sudo -n -u nobody` the same way the
// spike did. Skipped if this environment can't support that (no
// passwordless sudo, no `nobody` user, no `nc`).
func TestHandleConn_CrossUserConnectionNeverReachesSocketPath(t *testing.T) {
	requireCrossUserTestSupport(t)

	socketPath := filepath.Join(t.TempDir(), "brokerd.sock")
	ln, err := listen(t, socketPath)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	accepted := make(chan bool, 1)
	go func() {
		ln.SetDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck
		_, err := ln.AcceptUnix()
		accepted <- (err == nil)
	}()

	// -w1: give nc a bounded timeout so a hang here can't wedge the test
	// suite if the permission model somehow doesn't block this.
	cmd := exec.Command("sudo", "-n", "-u", "nobody", "nc", "-U", "-w", "1", socketPath)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("connecting as a different OS user succeeded (should have failed at connect()); output: %s", out)
	}

	select {
	case wasAccepted := <-accepted:
		if wasAccepted {
			t.Fatal("AcceptUnix() returned a connection from a different OS user — directory/socket permissions did not block it")
		}
	case <-time.After(4 * time.Second):
		// Accept never fired at all — exactly the expected outcome
		// (nothing to accept, because connect() itself was refused).
	}
}

// TestHandleConn_SOPeercredRejectsDifferentUID isolates the *second*,
// kernel-enforced control from the first: with socket-path permission
// hygiene deliberately disabled (mode 0777, standing in for a
// misconfigured deployment or a future socket location this test doesn't
// control), a cross-user connection reaches accept() — and
// peerUIDMatches/handleConn must still refuse it via SO_PEERCRED, getting
// no response at all rather than a typed protocol error. This is what
// proves the uid gate is a real, independent control and not merely
// redundant with the directory permissions the other test already covers.
func TestHandleConn_SOPeercredRejectsDifferentUID(t *testing.T) {
	requireCrossUserTestSupport(t)

	// Deliberately not t.TempDir(): that nests a per-test directory inside a
	// per-package temp root, and chmod-ing only the socket's immediate
	// parent (below) would leave that outer root's default (restrictive)
	// permissions still blocking `nobody` from traversing to it — which
	// would make this test fail for the wrong reason (still blocked by
	// path permissions, the *other* control) rather than actually reaching
	// SO_PEERCRED. A single directory created directly under /tmp (already
	// world-traversable) means chmod-ing this one directory is enough.
	dir, err := os.MkdirTemp("", "chuvar-broker-socket-test-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socketPath := filepath.Join(dir, "brokerd.sock")
	ln, err := listen(t, socketPath)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	// Deliberately loosen permissions for this one test — see doc comment.
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatalf("chmod dir: %v", err)
	}
	if err := os.Chmod(socketPath, 0o777); err != nil {
		t.Fatalf("chmod socket: %v", err)
	}

	handlerCalled := make(chan struct{}, 1)
	handler := func(ctx context.Context, req Request) Result {
		handlerCalled <- struct{}{}
		return Result{Code: OK}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Serve(ctx, ln, handler)

	req, _ := json.Marshal(Request{Op: "preflight", Token: "x", Scope: "git.sign"})
	cmd := exec.Command("sudo", "-n", "-u", "nobody", "nc", "-U", "-w", "2", socketPath)
	cmd.Stdin = bytes.NewReader(append(req, '\n'))
	out, _ := cmd.CombinedOutput() // connect succeeds now (permissions loosened); response is what we're checking

	if len(out) != 0 {
		t.Fatalf("received a response over a cross-uid connection that SO_PEERCRED should have silently rejected: %q", out)
	}
	select {
	case <-handlerCalled:
		t.Fatal("Handle was invoked for a connection SO_PEERCRED should have rejected before ever reading a request")
	case <-time.After(500 * time.Millisecond):
		// Expected: rejected before the handler ever ran.
	}
}

// requireCrossUserTestSupport skips a test when this environment can't
// actually exercise a different-OS-user connection: no passwordless sudo,
// no `nobody` user, or no `nc` binary. These tests are deliberately real
// (spawn a real different-uid process), not simulated, matching how the
// #77 spike itself verified these properties — see that spike's own "Setup
// / read-only compliance" section.
func requireCrossUserTestSupport(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("nc"); err != nil {
		t.Skip("nc not found on PATH")
	}
	if _, err := exec.LookPath("sudo"); err != nil {
		t.Skip("sudo not found on PATH")
	}
	if _, err := user.Lookup("nobody"); err != nil {
		t.Skip("no \"nobody\" user on this host")
	}
	if err := exec.Command("sudo", "-n", "true").Run(); err != nil {
		t.Skip("passwordless sudo is not available in this environment")
	}
}
