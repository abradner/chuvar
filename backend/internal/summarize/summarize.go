// Package summarize provides the Summarizer interface used to project a
// fact's full content down to a shorter, disclosure-appropriate form for
// summary-depth grants, plus the stand-in for v0, which writes none.
// Interface rather than a bare function for the same reason internal/embed
// is: a real implementation means a real LLM call, which is separately
// gated future work (AGENTS.md §3.3 — no wiring a real AI provider without
// its own gated decision), not speculative abstraction for a hypothetical
// need.
package summarize

import (
	"context"
	"strings"
)

// Summarizer produces a shorter, disclosure-appropriate summary of content
// for summary-depth reads, or "" for none.
type Summarizer interface {
	Summarize(ctx context.Context, content string) (string, error)
}

// Stub is what runs until there is a real Summarizer: it writes no summary. It used to
// write a placeholder, which said how long the content is and nothing else. Older facts
// still have one; see IsPlaceholder.
//
// It is not a truncation of content either. For any fact shorter than the cutoff (the
// common case: most facts here are a sentence or two) that would be the content itself,
// which is what summary depth exists to withhold.
type Stub struct{}

func (Stub) Summarize(context.Context, string) (string, error) { return "", nil }

// Writes reports whether s writes summaries. Without them nobody finds a fact at
// summary depth, and reviewers are told so.
func Writes(s Summarizer) bool {
	_, stub := s.(Stub)
	return s != nil && !stub
}

// IsPlaceholder reports whether summary is what Stub used to write. It counts as no
// summary: nobody may find a fact by its words.
func IsPlaceholder(summary string) bool {
	return strings.HasPrefix(summary, "[stub summary: ") && strings.HasSuffix(summary, " characters, no real summarizer wired yet]")
}
