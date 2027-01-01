//go:build linux || darwin

package embed

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// TestEngine runs the real llama-server with the real model. It is skipped
// unless these say where they are (bin/fetch-embedding-model fetches them):
//
//	CHUVAR_TEST_LLAMA_SERVER  the program
//	CHUVAR_TEST_MODEL         the model's file
//	CHUVAR_TEST_VECTORS       optional: a JSON object of texts and their vectors,
//	                          made earlier with the same model, to compare with
func TestEngine(t *testing.T) {
	program, model := os.Getenv("CHUVAR_TEST_LLAMA_SERVER"), os.Getenv("CHUVAR_TEST_MODEL")
	if program == "" || model == "" {
		t.Skip("CHUVAR_TEST_LLAMA_SERVER and CHUVAR_TEST_MODEL are not set")
	}
	file, err := os.ReadFile(model)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(file); hex.EncodeToString(sum[:]) != miniLM.SHA256 {
		t.Fatal("CHUVAR_TEST_MODEL is not the pinned file")
	}

	m, err := NewLocalModel(filepath.Join(socketFolder(t), "model.sock"))
	if err != nil {
		t.Fatal(err)
	}
	// This may run on a busy machine, and it isn't about time.
	m.timeout = time.Minute
	ctx := context.Background()
	vec, err := m.Embed(ctx, fact)
	wantError(t, vec, err, ErrUnavailable)

	engine := startEngine(t, m, program, model)
	first, err := waitForEngine(m)
	if err != nil {
		t.Fatal(err)
	}

	for name, tt := range map[string]struct {
		text string
		want error
	}{
		"as long as it reads":        {strings.Repeat("cat ", maxPieces-framePieces), nil},
		"one word piece too long":    {strings.Repeat("cat ", maxPieces-framePieces+1), ErrTextTooLong},
		"more than the engine takes": {strings.Repeat("cat ", 600), ErrTextTooLong},
		"one very long word":         {strings.Repeat("x", maxTextBytes), ErrTextTooLong},
		"only invisible characters":  {"\u200b\u200d", ErrTextEmpty},
		"an emoji":                   {"He is allergic to \U0001f48a", ErrTextUnreadable},
		"an emoji in a word":         {"pizza\U0001f355 night", ErrTextUnreadable},
		"signs that it knows":        {"\u201c20\u00b0C\u201d \u2013 \u20ac5 \u2026", nil},
		"accents":                    {"Zo\u00eb Nguye\u0302\u0303n, \u0141\u00f3d\u017a", nil},
		"one letter":                 {"a", nil},
		"a lot of space":             {strings.Repeat(" ", 9000) + "cat", nil},
	} {
		vec, err := m.Embed(ctx, tt.text)
		if tt.want != nil {
			t.Run(name, func(t *testing.T) { wantError(t, vec, err, tt.want) })
		} else if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	// More at once than it has slots, and as long as can be.
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			text := strings.Repeat([]string{"cat ", "house "}[i%2], maxPieces-framePieces)
			vec, err := m.Embed(ctx, text)
			if err != nil {
				t.Error(err)
				return
			}
			if alone, err := m.Embed(ctx, text); err != nil || cosineSimilarity(vec, alone) < 0.9999 {
				t.Errorf("another vector the second time, or %v", err)
			}
		})
	}
	wg.Wait()

	if path := os.Getenv("CHUVAR_TEST_VECTORS"); path != "" {
		compareWithEarlier(t, m, path)
	}

	// Why readable refuses these: the engine takes them for each other.
	for _, pair := range [][2]string{
		{"\uc0ac\uacfc", "\uc218\uac74"},
		{"\u304b\u304d", "\u304b\u304e"},
		{"\u0915\u0941\u0932", "\u0915\u0932"},
		{"x \u2260 5", "x = 5"},
	} {
		var pieces [2]struct{ Tokens []int }
		for i, text := range pair {
			if err := m.exchange(ctx, "/tokenize", map[string]any{"content": text}, &pieces[i]); err != nil {
				t.Error(err)
			}
		}
		if len(pieces[0].Tokens) == 0 || !slices.Equal(pieces[0].Tokens, pieces[1].Tokens) {
			t.Errorf("the engine tells %q from %q; the comment at readable is wrong", pair[0], pair[1])
		}
	}

	// What the documentation of Embed says that the model doesn't see.
	upper, err1 := m.Embed(ctx, "ZOË")
	lower, err2 := m.Embed(ctx, "zo\u200be")
	if err := errors.Join(err1, err2); err != nil {
		t.Error(err)
	} else if cosineSimilarity(upper, lower) < 0.9999 {
		t.Error("the model tells case, accents or invisible characters apart")
	}

	log := engine.stop()
	if strings.Contains(log, fact) || strings.Contains(log, "cat cat") || strings.Contains(log, "allergic") {
		t.Error("the engine's log has a text in it")
	}
	vec, err = m.Embed(ctx, fact)
	wantError(t, vec, err, ErrUnavailable)

	// Its socket file is still there, and keeps it from starting again until the
	// operator has deleted it. bin/fetch-embedding-model says so.
	select {
	case <-startEngine(t, m, program, model).ended:
	case <-time.After(time.Minute):
		t.Fatal("it starts although its old socket file is there; change what the script says")
	}
	vec, err = m.Embed(ctx, fact)
	wantError(t, vec, err, ErrUnavailable)

	if err := os.Remove(m.socket); err != nil {
		t.Fatal(err)
	}
	engine = startEngine(t, m, program, model)
	if again, err := waitForEngine(m); err != nil {
		t.Fatal(err)
	} else if cosineSimilarity(first, again) < 0.9999 {
		t.Error("another vector after a restart")
	}
	engine.stop()

	// The same file with another setting makes other vectors.
	if err := os.Remove(m.socket); err != nil {
		t.Fatal(err)
	}
	engine = startEngine(t, m, program, model, "--pooling", "cls")
	vec, err = waitForEngine(m)
	wantError(t, vec, err, ErrUnusable)
	engine.stop()
}

type engine struct {
	cmd   *exec.Cmd
	log   bytes.Buffer
	ended chan struct{}
}

// startEngine starts llama-server as the operator should.
func startEngine(t *testing.T, m *LocalModel, program, model string, more ...string) *engine {
	t.Helper()
	e := &engine{ended: make(chan struct{})}
	e.cmd = exec.Command(program, append([]string{
		"--model", model, "--host", m.socket,
		"--embedding", "--pooling", "mean",
		"--offline", "--no-ui", "--no-slots", "--no-cache-prompt", "--cache-ram", "0",
	}, more...)...)
	// It takes settings from LLAMA_ARG_* variables too.
	e.cmd.Env = []string{}
	e.cmd.Stdout, e.cmd.Stderr = &e.log, &e.log
	if err := e.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		e.cmd.Wait() //nolint:errcheck // it is told to stop
		close(e.ended)
	}()
	t.Cleanup(func() {
		if log := e.stop(); t.Failed() {
			t.Logf("the engine's log:\n%.4000s", log)
		}
	})
	return e
}

// stop ends the engine if it is still running, and gives its log.
func (e *engine) stop() string {
	e.cmd.Process.Signal(syscall.SIGTERM) //nolint:errcheck // it may have ended
	select {
	case <-e.ended:
	case <-time.After(10 * time.Second):
		e.cmd.Process.Kill() //nolint:errcheck // it may have ended
		<-e.ended
	}
	return e.log.String()
}

// waitForEngine gives the first answer that is not ErrUnavailable, or that
// after a minute.
func waitForEngine(m *LocalModel) (vec []float32, err error) {
	for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if vec, err = m.Embed(context.Background(), fact); !errors.Is(err, ErrUnavailable) {
			break
		}
	}
	return vec, err
}

func compareWithEarlier(t *testing.T, m *LocalModel, path string) {
	t.Helper()
	file, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var earlier map[string][]float32
	if err := json.Unmarshal(file, &earlier); err != nil {
		t.Fatal(err)
	}
	lowest := 1.0
	for text, want := range earlier {
		got, err := m.Embed(context.Background(), text)
		if err != nil {
			t.Fatal(err)
		}
		lowest = min(lowest, cosineSimilarity(got, want))
	}
	// On the same Mac, its two processors give 0.9996 of each other.
	t.Logf("%d texts, lowest similarity to their earlier vectors %.6f", len(earlier), lowest)
	if len(earlier) == 0 || lowest < 0.999 {
		t.Error("not the vectors that it gave earlier")
	}
}
