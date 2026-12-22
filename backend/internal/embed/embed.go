// Package embed provides the Embedder interface used by the bouncer's dedupe step,
// plus a deterministic stub implementation for v0. This is an interface rather than
// a bare function because we already know there's a second, real implementation
// coming (a locally served model, per docs/curation-model-spike.md) — not
// speculative abstraction for a hypothetical future need.
package embed

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"math"
)

// Dim is the embedding dimensionality, matching the `vector(384)` column in the
// facts table. 384 matches all-MiniLM-L6-v2's output size — a common, small, fast
// open embedding model — chosen as a plausible placeholder, not a commitment to
// that specific model. Placeholder pending the Research track's model choice — see
// the migration comment in internal/db/migrations.
const Dim = 384

// Embedder turns text into a fixed-length vector for semantic similarity search.
type Embedder interface {
	Embed(ctx context.Context, text string) ([]float32, error)
}

// Stub is a deterministic, dependency-free Embedder. It is NOT a real semantic
// embedding — near-meaning text does not reliably land near each other in this
// space, only near-identical text does.
//
// Despite the name, this isn't test-only code that happens to live in mainline: it
// is the actual v0 runtime Embedder, wired into cmd/apiserver today (its
// `emb := embed.Stub{}`), not just used from _test.go files. cmd/mcpserver holds
// no Embedder: it is an HTTP client of apiserver. The stub exists so the
// dedupe/retrieval pipeline has something to run against before a real model
// lands. Swap it out behind the Embedder interface when that happens.
//
// Its vectors are not safe to treat as opaque. They come from an unkeyed hash of
// the text, so anyone holding one can confirm a guess at the content by embedding
// the guess. They belong with the content they were made from when that is sealed
// at rest (docs/decisions.md, 2026-12-22).
type Stub struct{}

func (Stub) Embed(_ context.Context, text string) ([]float32, error) {
	vec := make([]float32, Dim)

	// Seeded from SHA-256 rather than a fast non-cryptographic hash:
	// findDedupeCandidate (internal/store, a later PR) picks the single nearest fact
	// by embedding distance, so an adversary who could cheaply engineer a hash
	// collision against a specific existing fact could make unrelated content look
	// like a near-duplicate/contradiction of it. Human approval still gates every
	// commit (AGENTS.md §3.1) so this was never a full bypass, but there's no reason
	// to leave a cheap collision search on the table when a cryptographic hash is a
	// one-line swap. Only the seed derivation matters here — still deterministic,
	// still explicitly not a real embedding, see the Stub doc comment above.
	digest := sha256.Sum256([]byte(text))
	seed := binary.BigEndian.Uint64(digest[:8])

	// A simple splitmix64-style stream: deterministic, well-distributed enough to
	// give distinct strings distinct directions in the space without pulling in a
	// randomness dependency.
	state := seed
	var sumSquares float64
	for i := range vec {
		state += 0x9E3779B97F4A7C15
		z := state
		z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
		z = (z ^ (z >> 27)) * 0x94D049BB133111EB
		z = z ^ (z >> 31)
		// Map to roughly [-1, 1].
		v := float32(int64(z)) / float32(math.MaxInt64)
		vec[i] = v
		sumSquares += float64(v) * float64(v)
	}

	// Unit-normalize so cosine distance behaves sensibly.
	norm := float32(math.Sqrt(sumSquares))
	if norm > 0 {
		for i := range vec {
			vec[i] /= norm
		}
	}
	return vec, nil
}
