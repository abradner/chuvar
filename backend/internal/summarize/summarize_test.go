package summarize

import (
	"context"
	"testing"
)

func TestStub_WritesNoSummary(t *testing.T) {
	for _, content := range []string{"", "short", "user's medical condition is confidential and must not leak into a summary"} {
		got, err := Stub{}.Summarize(context.Background(), content)
		if err != nil {
			t.Fatalf("Summarize() error = %v", err)
		}
		if got != "" {
			t.Errorf("Summarize(%q) = %q, want none", content, got)
		}
	}
}

type realSummarizer struct{}

func (realSummarizer) Summarize(context.Context, string) (string, error) { return "a summary", nil }

func TestWrites(t *testing.T) {
	if Writes(Stub{}) || Writes(nil) {
		t.Error("Writes() = true for the stub or for no summarizer")
	}
	if !Writes(realSummarizer{}) {
		t.Error("Writes() = false for a real summarizer")
	}
}

func TestIsPlaceholder(t *testing.T) {
	for summary, want := range map[string]bool{
		// Exactly what Stub wrote until January 2027. Facts in existing databases have it.
		"[stub summary: 4 characters, no real summarizer wired yet]":    true,
		"[stub summary: 1234 characters, no real summarizer wired yet]": true,
		"":                                 false,
		"a stub summary":                   false,
		"[stub summary: of something else": false,
	} {
		if got := IsPlaceholder(summary); got != want {
			t.Errorf("IsPlaceholder(%q) = %v, want %v", summary, got, want)
		}
	}
}
