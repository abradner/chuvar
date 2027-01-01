//go:build linux || darwin

package embed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// fact is what must not be in any error, in whole or in part. The fake models
// repeat it in their wrong answers.
const fact = "Zebedee's haemochromatosis"

// TestMain fails if anything was written to the log: with these fakes, it would
// be something that a model sent.
func TestMain(m *testing.M) {
	var logged lockedBuffer
	log.SetOutput(&logged)
	code := m.Run()
	if text := logged.String(); text != "" {
		fmt.Fprintf(os.Stderr, "FAIL: written to the log:\n%s", text)
		code = max(code, 1)
	}
	os.Exit(code)
}

type lockedBuffer struct {
	mu sync.Mutex
	bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.Buffer.Write(p)
}

// socketFolder is not t.TempDir(), whose path is too long for a socket on macOS.
func socketFolder(t *testing.T) string {
	t.Helper()
	folder, err := os.MkdirTemp("", "embed")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(folder) })
	return folder
}

// listen gives a LocalModel and the other end of its socket.
func listen(t *testing.T) (*LocalModel, *net.UnixListener) {
	t.Helper()
	socket := filepath.Join(socketFolder(t), "model.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	m, err := NewLocalModel(socket)
	if err != nil {
		t.Fatal(err)
	}
	return m, ln
}

// requests counts what a fake model was asked.
type requests struct{ tokenize, embed atomic.Int32 }

// fakeModel answers in llama-server's place.
func fakeModel(t *testing.T, tokenize, embed http.HandlerFunc) (*LocalModel, *requests) {
	t.Helper()
	m, ln := listen(t)
	var asked requests
	mux := http.NewServeMux()
	mux.HandleFunc("POST /tokenize", func(w http.ResponseWriter, r *http.Request) {
		asked.tokenize.Add(1)
		tokenize(w, r)
	})
	mux.HandleFunc("POST /v1/embeddings", func(w http.ResponseWriter, r *http.Request) {
		asked.embed.Add(1)
		embed(w, r)
	})
	server := &http.Server{ErrorLog: log.New(io.Discard, "", 0), Handler: mux}
	go server.Serve(ln) //nolint:errcheck // ends with Close
	t.Cleanup(func() { server.Close() })
	return m, &asked
}

// rawModel is a program at the socket that gets the bare connections.
func rawModel(t *testing.T, serve func(net.Conn)) *LocalModel {
	t.Helper()
	m, ln := listen(t)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				serve(conn)
			}()
		}
	}()
	return m
}

type entry map[string]any

// answerWith is an answer as llama-server writes it.
func answerWith(pieces any, entries ...entry) map[string]any {
	return map[string]any{
		"model": "model.gguf", "object": "list",
		"usage": map[string]any{"prompt_tokens": pieces, "total_tokens": pieces},
		"data":  entries,
	}
}

// vectorOf is a different vector for each text.
func vectorOf(text string) []float32 {
	vec, _ := Stub{}.Embed(context.Background(), text)
	return vec
}

// What the real llama-server b10360 gave for the pinned model. Written out here,
// not taken from the code that is tested.
const (
	probeCount = 12 // word pieces in probeText
	cls        = 101
	sep        = 102
	unk        = 100
)

// piecesOf is a list of n word pieces, as llama-server gives it.
func piecesOf(n int) []int {
	return slices.Concat([]int{cls}, slices.Repeat([]int{29999}, n-2), []int{sep})
}

// split answers what the word pieces of a text are.
func split(t *testing.T, pieces []int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("request body: %v", err)
		}
		if _, ok := body["content"].(string); !ok || body["add_special"] != true || len(body) != 2 {
			t.Error("not the request that llama-server takes")
		}
		send(w, map[string]any{"tokens": pieces})
	}
}

func send(w http.ResponseWriter, answer any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(answer) //nolint:errcheck // the client may be gone
}

// inputs reads the request's texts.
func inputs(t *testing.T, r *http.Request) []string {
	t.Helper()
	var body struct {
		Input          []string `json:"input"`
		EncodingFormat string   `json:"encoding_format"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		t.Errorf("request body: %v", err)
	}
	if body.EncodingFormat != "float" {
		t.Errorf("encoding_format = %q", body.EncodingFormat)
	}
	return body.Input
}

// good answers as the right model would, for a text of this many word pieces.
func good(t *testing.T, pieces int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		texts := inputs(t, r)
		if len(texts) != 2 || texts[0] != probeText {
			t.Errorf("texts sent = %q", texts)
			return
		}
		send(w, answerWith(probeCount+pieces,
			entry{"index": 0, "embedding": probeVector, "object": "embedding"},
			entry{"index": 1, "embedding": vectorOf(texts[1]), "object": "embedding"}))
	}
}

// goodModel answers as the right model would.
func goodModel(t *testing.T, pieces int) (*LocalModel, *requests) {
	return fakeModel(t, split(t, piecesOf(pieces)), good(t, pieces))
}

// wrongModel takes texts apart as it should, and then gives this answer.
func wrongModel(t *testing.T, embed http.HandlerFunc) (*LocalModel, *requests) {
	return fakeModel(t, split(t, piecesOf(9)), embed)
}

// wantError checks the kind of an error, that there is no vector with it, and
// that it says nothing about the text.
func wantError(t *testing.T, vec []float32, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
	for _, other := range []error{ErrUnavailable, ErrUnusable, ErrText, context.Canceled} {
		if errors.Is(err, other) && !errors.Is(want, other) {
			t.Errorf("error = %v, is also %v", err, other)
		}
	}
	if vec != nil {
		t.Error("there is a vector with the error")
	}
	for _, word := range []string{"Zeb", "haem", "osis", "'Z'"} {
		if strings.Contains(fmt.Sprintf("%v %+v %#v", err, err, err), word) {
			t.Errorf("error has %q in it: %v", word, err)
		}
	}
}

func TestLocalModel_Embed(t *testing.T) {
	m, asked := goodModel(t, 9)
	vec, err := m.Embed(context.Background(), fact)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(vec, vectorOf(fact)) {
		t.Error("not the vector that the model gave")
	}
	if a, b := asked.tokenize.Load(), asked.embed.Load(); a != 1 || b != 1 {
		t.Errorf("asked %d and %d times for one text", a, b)
	}
	if m.Identity() != miniLM {
		t.Errorf("identity = %v", m.Identity())
	}
}

func TestLocalModel_AnswerInAnotherOrder(t *testing.T) {
	m, _ := wrongModel(t, func(w http.ResponseWriter, r *http.Request) {
		send(w, answerWith(probeCount+9,
			entry{"index": 1, "embedding": vectorOf(fact)},
			entry{"index": 0, "embedding": probeVector}))
	})
	vec, err := m.Embed(context.Background(), fact)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(vec, vectorOf(fact)) {
		t.Error("not the text's vector")
	}
}

func TestLocalModel_ManyAtOnce(t *testing.T) {
	m, _ := goodModel(t, 9)
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			text := fmt.Sprintf("%s, number %d", fact, i)
			vec, err := m.Embed(context.Background(), text)
			if err != nil {
				t.Error(err)
			} else if !slices.Equal(vec, vectorOf(text)) {
				t.Errorf("text %d got another text's vector", i)
			}
		})
	}
	wg.Wait()
}

func TestLocalModel_WrongAnswers(t *testing.T) {
	with := func(change func([]any) []any) any {
		numbers := make([]any, Dim)
		for i, v := range vectorOf(fact) {
			numbers[i] = v
		}
		return answerWith(probeCount+9,
			entry{"index": 0, "embedding": probeVector},
			entry{"index": 1, "embedding": change(numbers), "text": fact})
	}
	indexes := func(first, second any) any {
		return answerWith(probeCount+9,
			entry{"index": first, "embedding": probeVector},
			entry{"index": second, "embedding": vectorOf(fact)})
	}
	both := []entry{{"index": 0, "embedding": probeVector}, {"index": 1, "embedding": vectorOf(fact)}}
	goodJSON, err := json.Marshal(answerWith(probeCount+9, both...))
	if err != nil {
		t.Fatal(err)
	}
	noIndex := answerWith(probeCount+9, both[0], entry{"embedding": vectorOf(fact)})
	noUsage := answerWith(0, both...)
	delete(noUsage, "usage")

	for name, answer := range map[string]any{
		"one number missing":  with(func(n []any) []any { return n[:Dim-1] }),
		"one number too many": with(func(n []any) []any { return append(n, 0) }),
		"no numbers":          with(func([]any) []any { return nil }),
		// The other numbers alone are a vector of length 1.
		"NaN or infinite, as llama-server writes it": with(func([]any) []any {
			n := slices.Repeat([]any{0}, Dim)
			n[0], n[7] = 1, nil
			return n
		}),
		"NaN as text":              with(func(n []any) []any { n[7] = "NaN"; return n }),
		"a fact as a number":       with(func(n []any) []any { n[7] = fact; return n }),
		"too big for a float64":    with(func(n []any) []any { n[7] = json.Number("1e999"); return n }),
		"too big for a float32":    with(func(n []any) []any { n[7] = 1e39; return n }),
		"all zero":                 with(func(n []any) []any { return slices.Repeat([]any{0}, Dim) }),
		"twice as long":            with(func(n []any) []any { return timesTwo(n) }),
		"a little too long":        with(func(n []any) []any { return slices.Repeat([]any{1.002 / math.Sqrt(Dim)}, Dim) }),
		"no vectors":               answerWith(probeCount + 9),
		"one vector for two texts": answerWith(probeCount+9, both[0]),
		"three vectors":            answerWith(probeCount+9, both[0], both[1], entry{"index": 2, "embedding": vectorOf(fact)}),
		"same index twice":         answerWith(probeCount+9, both[0], both[0]),
		"index too high":           indexes(0, 2),
		"index below zero":         indexes(-1, 1),
		"no index":                 noIndex,
		"no usage":                 noUsage,
		"usage is null":            answerWith(nil, both...),
		"usage is not a number":    answerWith(fact, both...),
		"another model": answerWith(probeCount+9,
			entry{"index": 0, "embedding": vectorOf("another model")}, both[1]),
		"fewer word pieces read": answerWith(probeCount+8, both...),
		"more word pieces read":  answerWith(probeCount+10, both...),
		"empty":                  "",
		"not JSON":               fact,
		"JSON of another kind":   []string{fact},
		"cut short":              string(goodJSON[:len(goodJSON)-2]),
		"something after it":     string(goodJSON) + fact,
		"much too long":          string(goodJSON) + strings.Repeat(" ", maxAnswerBytes),
	} {
		t.Run(name, func(t *testing.T) {
			m, _ := wrongModel(t, func(w http.ResponseWriter, r *http.Request) {
				if text, ok := answer.(string); ok {
					io.WriteString(w, text) //nolint:errcheck // the client may be gone
					return
				}
				send(w, answer)
			})
			vec, err := m.Embed(context.Background(), fact)
			wantError(t, vec, err, ErrUnusable)
		})
	}
}

func timesTwo(numbers []any) []any {
	for i, n := range numbers {
		numbers[i] = 2 * n.(float32)
	}
	return numbers
}

func TestLocalModel_AnswerWithoutEnd(t *testing.T) {
	var sent atomic.Int64
	m, _ := wrongModel(t, func(w http.ResponseWriter, r *http.Request) {
		for {
			n, err := io.WriteString(w, strings.Repeat(" ", 1<<10))
			if sent.Add(int64(n)); err != nil || sent.Load() > 64<<20 {
				return
			}
		}
	})
	vec, err := m.Embed(context.Background(), fact)
	wantError(t, vec, err, ErrUnusable)
	if n := sent.Load(); n > 16<<20 {
		t.Errorf("it read on for %d bytes", n)
	}
}

func TestLocalModel_Statuses(t *testing.T) {
	for _, tt := range []struct {
		status int
		want   error
	}{
		{http.StatusServiceUnavailable, ErrUnavailable},
		{http.StatusInternalServerError, ErrUnusable},
		{http.StatusNotFound, ErrUnusable},
		{http.StatusUnauthorized, ErrUnusable},
		{http.StatusNoContent, ErrUnusable},
		{http.StatusTemporaryRedirect, ErrUnusable},
	} {
		t.Run(fmt.Sprint(tt.status), func(t *testing.T) {
			m, asked := wrongModel(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "http://127.0.0.1:9/v1/embeddings")
				w.WriteHeader(tt.status)
				if tt.status != http.StatusNoContent {
					// Everything else about it is right.
					answer := answerWith(probeCount+9,
						entry{"index": 0, "embedding": probeVector},
						entry{"index": 1, "embedding": vectorOf(fact)})
					answer["model"] = fact
					send(w, answer)
				}
			})
			vec, err := m.Embed(context.Background(), fact)
			wantError(t, vec, err, tt.want)
			if n := asked.embed.Load(); n != 1 {
				t.Errorf("asked %d times, it followed or tried again", n)
			}
		})
	}
}

// A text that doesn't fit into the kernel's buffer must not change what is made
// of an answer that came before all of it was sent.
func TestLocalModel_AnswersWithoutReading(t *testing.T) {
	m := rawModel(t, func(conn net.Conn) {
		io.WriteString(conn, "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n") //nolint:errcheck // the client may be gone
	})
	for _, size := range []int{100, 9000, maxTextBytes} {
		vec, err := m.Embed(context.Background(), strings.Repeat(fact, size/len(fact)))
		wantError(t, vec, err, ErrUnusable)
	}
}

func TestLocalModel_NotHTTP(t *testing.T) {
	for name, answer := range map[string]string{
		"something else":  fact + "\r\n\r\n",
		"broken status":   "HTTP/1.1 " + fact + "\r\n\r\n",
		"broken header":   "HTTP/1.1 200 OK\r\n" + fact + "\r\n\r\n",
		"endless headers": "HTTP/1.1 200 OK\r\nX-Fact: " + strings.Repeat(fact, 2000) + "\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			m := rawModel(t, func(conn net.Conn) {
				conn.Read(make([]byte, 64<<10)) //nolint:errcheck // whatever it was
				io.WriteString(conn, answer)    //nolint:errcheck // the client may be gone
			})
			vec, err := m.Embed(context.Background(), fact)
			wantError(t, vec, err, ErrUnusable)
		})
	}
}

func TestLocalModel_NotAvailable(t *testing.T) {
	hangUp := func(answer string) func(*testing.T) *LocalModel {
		return func(t *testing.T) *LocalModel {
			return rawModel(t, func(conn net.Conn) {
				conn.Read(make([]byte, 64<<10)) //nolint:errcheck // whatever it was
				io.WriteString(conn, answer)    //nolint:errcheck // the client may be gone
			})
		}
	}
	slow := func(answer string) func(*testing.T) *LocalModel {
		return func(t *testing.T) *LocalModel {
			m := rawModel(t, func(conn net.Conn) {
				io.WriteString(conn, answer) //nolint:errcheck // the client may be gone
				io.Copy(io.Discard, conn)    //nolint:errcheck // until the client gives up
			})
			m.timeout = 100 * time.Millisecond
			return m
		}
	}
	half := "HTTP/1.1 200 OK\r\nContent-Length: 20000\r\n\r\n{\"" + fact
	for name, start := range map[string]func(*testing.T) *LocalModel{
		"no socket": func(t *testing.T) *LocalModel {
			m, ln := listen(t)
			ln.Close()
			return m
		},
		"no folder": func(t *testing.T) *LocalModel {
			m, ln := listen(t)
			ln.Close()
			if err := os.Remove(filepath.Dir(m.socket)); err != nil {
				t.Fatal(err)
			}
			return m
		},
		"nobody at the socket": func(t *testing.T) *LocalModel {
			m, ln := listen(t)
			ln.SetUnlinkOnClose(false)
			ln.Close()
			return m
		},
		"hangs up":                hangUp(""),
		"hangs up at once":        func(t *testing.T) *LocalModel { return rawModel(t, func(net.Conn) {}) },
		"hangs up in its headers": hangUp("HTTP/1.1 200 OK\r\nX-Fact: " + fact),
		"hangs up in its answer":  hangUp(half),
		"says nothing":            slow(""),
		"stops in its answer":     slow(half),
	} {
		t.Run(name, func(t *testing.T) {
			m := start(t)
			vec, err := m.Embed(context.Background(), fact)
			wantError(t, vec, err, ErrUnavailable)
			// This one doesn't fit into the kernel's buffer on a Mac, so that
			// writing it is what fails.
			vec, err = m.Embed(context.Background(), strings.Repeat(fact, maxTextBytes/len(fact)))
			wantError(t, vec, err, ErrUnavailable)
		})
	}
}

func TestLocalModel_CallerGivesUp(t *testing.T) {
	asked := make(chan struct{}, 1)
	m := rawModel(t, func(conn net.Conn) {
		asked <- struct{}{}
		io.Copy(io.Discard, conn) //nolint:errcheck // until the client gives up
	})

	// Long enough to tell it from giving up because of the caller.
	m.timeout = time.Minute
	start := time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-asked
		cancel()
	}()
	vec, err := m.Embed(ctx, fact)
	wantError(t, vec, err, context.Canceled)

	ctx, cancel = context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	vec, err = m.Embed(ctx, fact)
	wantError(t, vec, err, ErrUnavailable)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v, want it to be context.DeadlineExceeded too", err)
	}
	if took := time.Since(start); took > 30*time.Second {
		t.Errorf("it took %v to give up", took)
	}
}

func TestLocalModel_UnsafeSocket(t *testing.T) {
	folderMode := func(mode os.FileMode) func(*testing.T, *LocalModel) {
		return func(t *testing.T, m *LocalModel) {
			if err := os.Chmod(filepath.Dir(m.socket), mode); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, change := range map[string]func(*testing.T, *LocalModel){
		"folder open to the group": folderMode(0o710),
		"folder open to others":    folderMode(0o701),
		"another user's folder":    func(_ *testing.T, m *LocalModel) { m.uid++; m.peerUID = peerIs(m.uid, nil) },
		"another user's program":   func(_ *testing.T, m *LocalModel) { m.peerUID = peerIs(m.uid+1, nil) },
		"nobody knows whose":       func(_ *testing.T, m *LocalModel) { m.peerUID = peerIs(m.uid, unix.EINVAL) },
		"this user may not use it": func(t *testing.T, m *LocalModel) {
			if os.Geteuid() == 0 {
				t.Skip("root may")
			}
			if err := os.Chmod(m.socket, 0o400); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			var received atomic.Int64
			m := rawModel(t, func(conn net.Conn) {
				n, _ := io.Copy(io.Discard, conn)
				received.Add(n)
			})
			// If it did send something, this is when it would stop waiting.
			m.timeout = time.Second
			change(t, m)
			vec, err := m.Embed(context.Background(), fact)
			wantError(t, vec, err, ErrUnusable)
			if received.Load() != 0 {
				t.Error("something was sent")
			}
		})
	}
}

// Each text needs its own look at who is there.
func TestLocalModel_LooksEachTime(t *testing.T) {
	m, asked := goodModel(t, 9)
	if _, err := m.Embed(context.Background(), fact); err != nil {
		t.Fatal(err)
	}
	m.peerUID = peerIs(m.uid+1, nil)
	vec, err := m.Embed(context.Background(), fact)
	wantError(t, vec, err, ErrUnusable)
	if n := asked.tokenize.Load(); n != 1 {
		t.Errorf("asked %d times, want only the first", n)
	}
}

func peerIs(uid int, err error) func(*net.UnixConn) (int, error) {
	return func(*net.UnixConn) (int, error) { return uid, err }
}

// The tests above replace peerUID. What NewLocalModel uses must be the real one.
func TestNewLocalModel_AsksTheKernel(t *testing.T) {
	m, err := NewLocalModel("/run/model.sock")
	if err != nil {
		t.Fatal(err)
	}
	if reflect.ValueOf(m.peerUID).Pointer() != reflect.ValueOf(peerUID).Pointer() {
		t.Error("it asks somebody else")
	}
	if m.uid != os.Geteuid() {
		t.Errorf("uid = %d", m.uid)
	}
}

func TestPeerUID(t *testing.T) {
	m, _ := listen(t)
	conn, err := net.Dial("unix", m.socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	uid, err := peerUID(conn.(*net.UnixConn))
	if err != nil || uid != os.Geteuid() {
		t.Errorf("peerUID = %d, %v, want %d", uid, err, os.Geteuid())
	}
	conn.Close()
	if _, err := peerUID(conn.(*net.UnixConn)); err == nil {
		t.Error("no error for a closed connection")
	}
}

// Another user's program is needed to see that peerUID doesn't always give this
// user. Every Mac and nearly every Linux has one that anyone may connect to.
// CI has to have one, so that this isn't skipped everywhere.
func TestPeerUID_AnotherUser(t *testing.T) {
	skip := t.Skip
	if os.Getenv("CI") != "" {
		skip = t.Fatal
	}
	if os.Geteuid() == 0 {
		skip("run by root, to whom these sockets belong, this shows nothing; run it as another user")
	}
	for _, socket := range []string{
		"/var/run/mDNSResponder",                           // macOS
		"/run/systemd/journal/stdout",                      // Linux with systemd
		"/run/dbus/system_bus_socket",                      // Linux with D-Bus
		"/run/systemd/userdb/io.systemd.NameServiceSwitch", // newer systemd
	} {
		conn, err := net.Dial("unix", socket)
		if err != nil {
			continue
		}
		defer conn.Close()
		uid, err := peerUID(conn.(*net.UnixConn))
		if err != nil {
			t.Fatal(err)
		}
		if uid == os.Geteuid() {
			t.Errorf("%s belongs to another user, but peerUID = %d", socket, uid)
		}
		return
	}
	skip("there is no other user's socket here to try it on")
}

func TestLocalModel_Texts(t *testing.T) {
	with := func(piece int) []int {
		pieces := piecesOf(9)
		pieces[4] = piece
		return pieces
	}
	for _, tt := range []struct {
		name, text string
		pieces     []int // as the model takes it apart; nil if it must not be sent
		want       error
	}{
		{"empty", "", nil, ErrTextEmpty},
		{"white space", " \n\t\u00a0", nil, ErrTextEmpty},
		{"not UTF-8", fact + "\xff", nil, ErrTextUnreadable},
		{"more bytes than are sent", strings.Repeat("a", maxTextBytes+1), nil, ErrTextTooLong},
		{"only invisible characters", "\u200b", piecesOf(2), ErrTextEmpty},
		{"one word piece", "a", piecesOf(3), nil},
		{"as many bytes as are sent", strings.Repeat("a", maxTextBytes), piecesOf(9), nil},
		{"as long as the model reads", fact, piecesOf(256), nil},
		{"longer than the model reads", fact, piecesOf(257), ErrTextTooLong},
		{"as many word pieces as can be", strings.Repeat("!", maxTextBytes), piecesOf(maxTextBytes + 2), ErrTextTooLong},
		{"a character that the model doesn't know", fact + " \U0001f48a", with(unk), ErrTextUnreadable},
		{"a word with another number", fact, with(unk + 3), nil},
		{"another script", "He lives in Tokyo (\u6771\u4eac)", nil, ErrTextUnreadable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, asked := fakeModel(t, split(t, tt.pieces), good(t, len(tt.pieces)))
			vec, err := m.Embed(context.Background(), tt.text)
			if tt.want != nil {
				wantError(t, vec, err, tt.want)
			} else if err != nil {
				t.Fatal(err)
			}
			if sent := asked.tokenize.Load() > 0; sent != (tt.pieces != nil) {
				t.Errorf("it was sent = %v", sent)
			}
			if embedded := asked.embed.Load() > 0; embedded != (tt.want == nil) {
				t.Errorf("a vector was asked for = %v", embedded)
			}
		})
	}
}

func TestReadable(t *testing.T) {
	// llama-server takes the two of each pair apart into the same word pieces.
	for _, pair := range [][2]string{
		{"\uc0ac\uacfc \uc54c\ub808\ub974\uae30", "\uc218\uac74 \uc54c\ub808\ub974\uae30"}, // Korean: allergic to apples, to towels
		{"\u304b\u304d", "\u304b\u304e"},                                       // Japanese: oyster, key
		{"\u0915\u0941\u0932", "\u0915\u0932"},                                 // Hindi: total, yesterday
		{"\u0438\u0439", "\u0438\u0438"},                                       // Cyrillic
		{"x \u2260 5", "x =\u0338 5"},                                          // not equal, in one character and in two
		{"1\ufe0f\u20e3", "=\u20d2"},                                           // other signs on top of a sign
		{"a\u0941", "e\u0301\u0941"},                                           // Hindi marks on Latin letters
		{"Tag: \uf8ff", "Tag: \ufffd"},                                         // only some fonts show it; broken before it came here
		{"\u03bcg", "10 k\u03a9"},                                              // Greek, also in units
		{"She is called \uae40\ubbfc\uc9c0 at home", "The \u5bff\u53f8 place"}, // one word is enough
	} {
		for _, text := range pair {
			if readable(text) {
				t.Errorf("%q is taken for readable", text)
			}
		}
	}
	for _, text := range []string{
		"It's 20\u00b0C, or 68\u00b0F \u2013 \u201cnice\u201d\u2026 5 \u2264 x, \u20ac5 + 10% #1 @home",
		"5 \u00b5g, x\u00b2, \u00bd, 2\u00aa, \u2122 \u00a9 \u2192",
		"Zo\u00eb, \u0141\u00f3d\u017a, Stra\u00dfe, Ngu\u1ec5n, \u0130stanbul, \u00e6\u00f8\u00e5",
		"Zoe\u0308, Nguye\u0302\u0303n", // the accents as characters of their own
		"\u2764\ufe0f, \u00a9\ufe0f",    // asks for the picture; changes nothing else
		"a\u200bb\u00adc\td\r\ne",
		"\U0001f48a", // the model says itself that it doesn't know this
	} {
		if !readable(text) {
			t.Errorf("%q is taken for unreadable", text)
		}
	}
}

func TestLocalModel_WrongPieces(t *testing.T) {
	for name, answer := range map[string]any{
		"none":                  map[string]any{"tokens": []int{}},
		"only one":              map[string]any{"tokens": []int{cls}},
		"not there":             map[string]any{"pieces": piecesOf(9)},
		"without the first":     map[string]any{"tokens": piecesOf(9)[1:]},
		"without the last":      map[string]any{"tokens": piecesOf(9)[:8]},
		"other numbers":         map[string]any{"tokens": []int{1, 2, 3}},
		"with their text":       map[string]any{"tokens": []any{entry{"id": cls, "piece": fact}}},
		"a fact":                map[string]any{"tokens": []string{fact}},
		"something else":        fact,
		"longer than it can be": map[string]any{"tokens": piecesOf(3 * maxTextBytes)},
	} {
		t.Run(name, func(t *testing.T) {
			m, asked := fakeModel(t, func(w http.ResponseWriter, r *http.Request) { send(w, answer) }, good(t, 9))
			vec, err := m.Embed(context.Background(), fact)
			wantError(t, vec, err, ErrUnusable)
			if asked.embed.Load() != 0 {
				t.Error("a vector was asked for")
			}
		})
	}
}

// The probe's whole vector counts, and about as much as it has to.
func TestIsProbe(t *testing.T) {
	var squares float64
	for _, v := range probeVector {
		squares += float64(v) * float64(v)
	}
	if math.Abs(math.Sqrt(squares)-1) > 1e-4 {
		t.Errorf("the pinned vector's length is %v", math.Sqrt(squares))
	}

	// like gives a vector of length 1 that has this cosine with the pinned one,
	// and differs from it only in the numbers from a certain one on.
	like := func(cosine float64, from int) []float32 {
		vec := slices.Clone(probeVector[:])
		var rest, dot float64
		for i, v := range vectorOf("another direction")[from:] {
			vec[from+i] = v
			rest += float64(v) * float64(v)
			dot += float64(v) * float64(probeVector[from+i])
		}
		// First without what it has in common with the pinned one, then with as
		// much of each as it takes.
		var tail float64
		for _, v := range probeVector[from:] {
			tail += float64(v) * float64(v)
		}
		across := math.Sqrt(rest - dot*dot/tail)
		along := 1 - (1-cosine)/tail
		for i := from; i < Dim; i++ {
			p := float64(probeVector[i])
			vec[i] = float32(along*p + math.Sqrt(tail*(1-along*along))*(float64(vec[i])-dot/tail*p)/across)
		}
		return vec
	}
	negated := func(from, to int) []float32 {
		vec := slices.Clone(probeVector[:])
		for i := from; i < to; i++ {
			vec[i] = -vec[i]
		}
		return vec
	}
	for name, tt := range map[string]struct {
		vec  []float32
		want bool
	}{
		"the pinned one":                    {probeVector[:], true},
		"as far off as another processor":   {like(0.9982, 0), true},
		"a little too far off":              {like(0.9978, 0), false},
		"the same, only in the second half": {like(0.9978, Dim/2), false},
		"all but the first 16 negated":      {negated(16, Dim), false},
		"the first 16 negated":              {negated(0, 16), false},
		"another text's":                    {vectorOf(fact), false},
	} {
		if _, err := vector(pointers(tt.vec)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if got := isProbe(tt.vec); got != tt.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func pointers(vec []float32) []*float64 {
	numbers := make([]*float64, len(vec))
	for i, v := range vec {
		numbers[i] = new(float64(v))
	}
	return numbers
}

func TestNewLocalModel_Path(t *testing.T) {
	most := len(unix.RawSockaddrUnix{}.Path) - 1
	for name, tt := range map[string]struct {
		path string
		ok   bool
	}{
		"empty":    {"", false},
		"relative": {"model.sock", false},
		"longest":  {"/" + strings.Repeat("a", most-1), true},
		"too long": {"/" + strings.Repeat("a", most), false},
	} {
		if _, err := NewLocalModel(tt.path); (err == nil) != tt.ok {
			t.Errorf("%s: error = %v", name, err)
		}
	}
}
