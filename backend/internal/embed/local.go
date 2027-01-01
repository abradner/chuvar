//go:build linux || darwin

package embed

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// answerTimeout is for one text, from connecting to the last byte. It takes
	// milliseconds; this is for a machine that is busy with something else.
	answerTimeout = 10 * time.Second

	// maxTextBytes is what propose_write takes at most. Nearly every text is too
	// long for the model well before that; this is how much is sent to find out.
	maxTextBytes = 16 << 10

	// maxAnswerBytes is for the headers too. The longest right answer is the list
	// of word pieces of a text of maxTextBytes: six bytes for each.
	maxAnswerBytes = 128 << 10

	// maxNormError is how far a vector's length may be from 1.
	maxNormError = 1e-3
)

// LocalModel is an Embedder that asks all-MiniLM-L6-v2, run by llama.cpp's
// llama-server as a program of its own on this machine, over a Unix socket.
// Nothing in chuvar uses it yet.
//
// Who is asked, and how do we know: the socket must be in a folder that belongs
// to this user and is closed to everyone else, and the kernel must say that a
// program of this user opened it. That keeps facts from the machine's other
// users. It does NOT keep out another program of the same user: that one can put
// its own socket there while the model is down, and read what is sent to it.
//
// It never uses Stub instead. If there is no vector, there is an error: see
// ErrUnavailable and those after it.
//
// It can be used by many goroutines at once.
type LocalModel struct {
	socket  string
	timeout time.Duration

	// For tests, which can't become another user.
	uid     int
	peerUID func(*net.UnixConn) (int, error)
}

var _ Identified = (*LocalModel)(nil)

// NewLocalModel takes the path of llama-server's socket. It doesn't look whether
// the model is there; embedding any text does.
func NewLocalModel(socket string) (*LocalModel, error) {
	if !filepath.IsAbs(socket) {
		return nil, errors.New("embed: the path of the model's socket must be absolute")
	}
	// The kernel's limit, with the byte that ends the path.
	if most := len(unix.RawSockaddrUnix{}.Path) - 1; len(socket) > most {
		return nil, fmt.Errorf("embed: the path of the model's socket is longer than %d bytes", most)
	}

	return &LocalModel{socket: socket, timeout: answerTimeout, uid: os.Geteuid(), peerUID: peerUID}, nil
}

// Identity is that of the model that the operator was told to start, and that
// Embed's vectors are from as far as the probe can tell: see probeText. Nobody
// has checked that the running model's file has the identity's sum.
func (m *LocalModel) Identity() Identity { return miniLM }

// Embed gives the vector of text: Dim numbers, of length 1.
//
// This is for English. A text is refused if it is longer than the model reads, or
// if there is a character in it that the model can't read, such as an emoji or
// any letter outside Latin script: see ErrText. In other languages with Latin
// letters nobody has tried it.
//
// Texts that differ only in upper and lower case, in the accents of Latin letters
// or in invisible characters get the same vector. The model doesn't see the
// difference.
func (m *LocalModel) Embed(ctx context.Context, text string) ([]float32, error) {
	switch {
	case strings.TrimSpace(text) == "":
		return nil, ErrTextEmpty
	case len(text) > maxTextBytes:
		return nil, ErrTextTooLong
	case !readable(text):
		return nil, ErrTextUnreadable
	}
	ctx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()

	// llama-server gives a vector for nearly everything, without a word about
	// what it left out. So this asks first what the model is going to read. What
	// doesn't show in that, readable has looked for.
	pieces, err := m.pieces(ctx, text)
	if err != nil {
		return nil, err
	}
	// The probe goes along with every text, so that the answer itself shows
	// which model made it, also if the program was restarted with another one.
	vectors, read, err := m.vectors(ctx, probeText, text)
	if err != nil {
		return nil, err
	}
	if !isProbe(vectors[0]) {
		return nil, fmt.Errorf("%w: another model answers, or this one with other settings", ErrUnusable)
	}
	if read != probePieces+pieces {
		return nil, fmt.Errorf("%w: it read another number of word pieces than the text has", ErrUnusable)
	}
	return vectors[1], nil
}

// pieces gives the number of word pieces of a text that the model can read from
// beginning to end, with the two around it.
func (m *LocalModel) pieces(ctx context.Context, text string) (int, error) {
	var answer struct {
		Tokens []int `json:"tokens"`
	}
	if err := m.exchange(ctx, "/tokenize", map[string]any{"content": text, "add_special": true}, &answer); err != nil {
		return 0, err
	}
	pieces := answer.Tokens
	if len(pieces) < framePieces || pieces[0] != startPiece || pieces[len(pieces)-1] != endPiece {
		return 0, fmt.Errorf("%w: it takes texts apart in another way than this model", ErrUnusable)
	}
	switch {
	case len(pieces) > maxPieces:
		return 0, ErrTextTooLong
	case len(pieces) == framePieces:
		// Only characters that the model drops, such as invisible ones.
		return 0, ErrTextEmpty
	case slices.Contains(pieces, unknownPiece):
		return 0, ErrTextUnreadable
	}
	return len(pieces), nil
}

// vectors gives exactly one good vector for each text, and how many word pieces
// the model read for all of them together.
func (m *LocalModel) vectors(ctx context.Context, texts ...string) (vectors [][]float32, read int, err error) {
	// Pointers, because llama-server writes null for a number that is NaN or
	// infinite, and a plain float64 would make a zero of that.
	var answer struct {
		Usage struct {
			PromptTokens *int `json:"prompt_tokens"`
		} `json:"usage"`
		Data []struct {
			Index     *int       `json:"index"`
			Embedding []*float64 `json:"embedding"`
		} `json:"data"`
	}
	if err := m.exchange(ctx, "/v1/embeddings", map[string]any{"input": texts, "encoding_format": "float"}, &answer); err != nil {
		return nil, 0, err
	}
	if answer.Usage.PromptTokens == nil {
		return nil, 0, fmt.Errorf("%w: it doesn't say how much of the text it read", ErrUnusable)
	}
	if len(answer.Data) != len(texts) {
		return nil, 0, fmt.Errorf("%w: it gave %d vectors for %d texts", ErrUnusable, len(answer.Data), len(texts))
	}
	vectors = make([][]float32, len(texts))
	for _, entry := range answer.Data {
		if entry.Index == nil || *entry.Index < 0 || *entry.Index >= len(texts) || vectors[*entry.Index] != nil {
			return nil, 0, fmt.Errorf("%w: it doesn't say which vector is for which text", ErrUnusable)
		}
		if vectors[*entry.Index], err = vector(entry.Embedding); err != nil {
			return nil, 0, err
		}
	}
	return vectors, *answer.Usage.PromptTokens, nil
}

// exchange sends one request over a connection of its own, and decodes the
// answer. It doesn't use an http.Client: that can follow redirects and use
// proxies, and it writes some of what it receives to the log.
func (m *LocalModel) exchange(ctx context.Context, path string, question, answer any) error {
	body, err := json.Marshal(question)
	if err != nil {
		return fmt.Errorf("%w: the request could not be written", ErrUnusable)
	}
	req, err := http.NewRequest(http.MethodPost, "http://localhost"+path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%w: the request could not be written", ErrUnusable)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Close = true
	// Not straight to the connection: if that hangs up, net/http's error hides
	// what the kernel said.
	var request bytes.Buffer
	if err := req.Write(&request); err != nil {
		return fmt.Errorf("%w: the request could not be written", ErrUnusable)
	}

	conn, err := m.dial(ctx)
	if err != nil {
		return failed(ctx, err)
	}
	defer conn.Close() //nolint:errcheck // the answer is complete, or there is an error already
	// Ends the writing and reading below.
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	// If this fails, the answer may be there all the same, and say why. If it
	// isn't, reading fails too.
	conn.Write(request.Bytes()) //nolint:errcheck // see above

	limit := &io.LimitedReader{R: conn, N: maxAnswerBytes}
	resp, err := http.ReadResponse(bufio.NewReader(limit), req)
	var received []byte
	if err == nil {
		received, err = io.ReadAll(resp.Body)
	}
	switch {
	case limit.N <= 0:
		return fmt.Errorf("%w: its answer is longer than %d bytes", ErrUnusable, maxAnswerBytes)
	case err != nil:
		return failed(ctx, err)
	case resp.StatusCode == http.StatusServiceUnavailable:
		return fmt.Errorf("%w: it is still starting", ErrUnavailable)
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("%w: it answered with HTTP status %d", ErrUnusable, resp.StatusCode)
	case json.Unmarshal(received, answer) != nil:
		// Not the decoder's own message, which can quote the answer.
		return fmt.Errorf("%w: its answer is not the JSON that it should be", ErrUnusable)
	}
	return nil
}

// dial connects to the socket if it is safe to send facts there.
func (m *LocalModel) dial(ctx context.Context) (net.Conn, error) {
	// A closed folder keeps others from the socket whatever its own mode is;
	// llama-server makes it 0755.
	folder, err := os.Stat(filepath.Dir(m.socket))
	if err != nil {
		return nil, err
	}
	if owner(folder) != m.uid || folder.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: its socket's folder must belong to this user and be closed to all others (0700)", ErrUnusable)
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", m.socket)
	if err != nil {
		return nil, err
	}
	// Whatever the path led to, this is about the connection itself, and nothing
	// has been sent over it yet.
	uid, err := m.peerUID(conn.(*net.UnixConn))
	if err != nil || uid != m.uid {
		conn.Close() //nolint:errcheck // nothing was sent
		return nil, fmt.Errorf("%w: another user's program has its socket", ErrUnusable)
	}
	return conn, nil
}

func owner(info fs.FileInfo) int {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return -1
	}
	return int(stat.Uid)
}

// failed sorts the errors of net/http and the kernel. Of their messages only the
// kernel's is kept: net/http's can quote what was received.
func failed(ctx context.Context, err error) error {
	errno, isErrno := errors.AsType[syscall.Errno](err)
	switch {
	case errors.Is(err, ErrUnusable): // from dial
		return err
	case errors.Is(ctx.Err(), context.Canceled):
		return fmt.Errorf("embed: %w", context.Canceled)
	case ctx.Err() != nil:
		return fmt.Errorf("%w: no answer in time: %w", ErrUnavailable, context.DeadlineExceeded)
	case errors.Is(err, fs.ErrPermission):
		return fmt.Errorf("%w: this user may not open its socket", ErrUnusable)
	case isErrno:
		return fmt.Errorf("%w: %w", ErrUnavailable, errno)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return fmt.Errorf("%w: it hung up before its answer was complete", ErrUnavailable)
	}
	return fmt.Errorf("%w: its answer is not HTTP", ErrUnusable)
}

// vector checks the numbers of one vector.
func vector(numbers []*float64) ([]float32, error) {
	if len(numbers) != Dim {
		return nil, fmt.Errorf("%w: it gave a vector of %d numbers instead of %d", ErrUnusable, len(numbers), Dim)
	}
	vec := make([]float32, Dim)
	var squares float64
	for i, n := range numbers {
		if n == nil {
			return nil, fmt.Errorf("%w: it gave a vector with something in it that is not a number", ErrUnusable)
		}
		vec[i] = float32(*n)
		squares += float64(vec[i]) * float64(vec[i])
	}
	// Written so that it also refuses what is infinite as a float32.
	if norm := math.Sqrt(squares); !(math.Abs(norm-1) <= maxNormError) {
		return nil, fmt.Errorf("%w: it gave a vector that is not of length 1", ErrUnusable)
	}
	return vec, nil
}
