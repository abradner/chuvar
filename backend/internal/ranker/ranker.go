// Package ranker holds decrypted facts in memory and ranks the ones it is told to.
//
// Which facts a caller may see is decided in Postgres, before anything here runs
// (store.SearchFacts). Every method that compares facts takes the ids to compare.
// None of them compares "all" facts, and everything it computes, such as how rare a
// word is, comes from the given ids alone. So a fact that is held here, but not
// given, changes neither a result nor the amount of work.
//
// The facts are ordinary Go memory. They are not in locked pages, so they can reach
// swap, and nothing wipes them.
package ranker

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"math"
	"slices"
	"sync"
)

// Fact is a fact in readable form. Never print one or put it into an error.
type Fact struct {
	ID      string
	Content string
	// Summary is empty if the fact has none.
	Summary string
	// Embedding is made from Content, and says as much about it. It is empty if the
	// fact has none.
	Embedding []float32
}

// held is a Fact, prepared for ranking.
type held struct {
	id               string
	content, summary string
	contentWords     *text
	summaryWords     *text     // nil without a summary
	direction        []float32 // the embedding at length 1, nil without one
}

// checkEvery is how many facts a loop looks at between two looks at its context.
const checkEvery = 1024

// stopped returns ctx's error, if it has one, for each checkEvery-th i, 0 included. The loops that read the
// given facts ask it, so that nobody ranks for long for a caller that has gone away. It gets the error, never a part of an
// answer.
func stopped(ctx context.Context, i int) error {
	if i%checkEvery != 0 {
		return nil
	}
	return ctx.Err()
}

// Ranker holds facts by id. Make one with New.
type Ranker struct {
	dim  int
	seed maphash.Seed

	mu    sync.RWMutex
	facts map[string]*held
}

// New returns an empty Ranker for embeddings of dim numbers.
func New(dim int) *Ranker {
	return &Ranker{dim: dim, seed: maphash.MakeSeed(), facts: map[string]*held{}}
}

// Add holds a fact from now on. One with the same id is replaced.
func (r *Ranker) Add(f Fact) error {
	h, err := r.prepare(f)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.facts[f.ID] = h
	return nil
}

// Remove lets go of a fact, if it is held.
func (r *Ranker) Remove(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.facts, id)
}

// Len returns how many facts are held.
func (r *Ranker) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.facts)
}

func (r *Ranker) prepare(f Fact) (*held, error) {
	if f.ID == "" {
		return nil, errors.New("ranker: a fact without an id")
	}
	h := &held{id: f.ID, content: f.Content, summary: f.Summary, contentWords: newText(r.seed, f.Content)}
	if f.Summary != "" {
		h.summaryWords = newText(r.seed, f.Summary)
	}
	if len(f.Embedding) > 0 {
		var err error
		if h.direction, err = r.unit(f.Embedding); err != nil {
			return nil, fmt.Errorf("ranker: the embedding of fact %s %w", f.ID, err)
		}
	}
	return h, nil
}

// unit returns v at length 1, so that the cosine of two vectors is their product.
func (r *Ranker) unit(v []float32) ([]float32, error) {
	if len(v) != r.dim {
		return nil, fmt.Errorf("has %d numbers, want %d", len(v), r.dim)
	}
	var sum float64
	for _, x := range v {
		sum += float64(x) * float64(x)
	}
	if math.IsNaN(sum) || math.IsInf(sum, 0) {
		return nil, errors.New("has a number that is not finite")
	}
	out := make([]float32, len(v))
	if sum == 0 {
		return out, nil
	}
	norm := math.Sqrt(sum)
	for i, x := range v {
		out[i] = float32(float64(x) / norm)
	}
	return out, nil
}

// Fetch reads facts that are not held yet. It has to return every fact that it is
// asked for, or an error.
type Fetch func(ctx context.Context, ids []string) ([]Fact, error)

// get returns the facts with the given ids, in that order. What is not held is
// fetched, and held from then on. A fact that can't be had is an error and never
// left out: the caller may see it, and would not learn that it is missing.
//
// If a fact is replaced while it is being fetched, it can stay here although
// nobody is permitted to see it any more. Then it is never given again.
func (r *Ranker) get(ctx context.Context, n int, id func(int) string, fetch Fetch) ([]*held, error) {
	out := make([]*held, n)
	missing, err := r.lookUp(ctx, out, id)
	if err != nil {
		return nil, err
	}
	if len(missing) == 0 {
		return out, nil
	}
	fetched, err := fetch(ctx, missing)
	if err != nil {
		return nil, err
	}
	now := make(map[string]*held, len(fetched))
	for i, f := range fetched {
		if err := stopped(ctx, i); err != nil {
			return nil, err
		}
		if now[f.ID], err = r.prepare(f); err != nil {
			return nil, err
		}
	}
	for i := range out {
		if out[i] != nil {
			continue
		}
		if out[i] = now[id(i)]; out[i] == nil {
			return nil, fmt.Errorf("ranker: fact %s could not be fetched", id(i))
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, id := range missing {
		r.facts[id] = now[id]
	}
	return out, nil
}

// lookUp sets each out[i] to the fact id(i), and returns the ids of those that are not held.
func (r *Ranker) lookUp(ctx context.Context, out []*held, id func(int) string) (missing []string, err error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for i := range out {
		if err := stopped(ctx, i); err != nil {
			return nil, err
		}
		if out[i] = r.facts[id(i)]; out[i] == nil {
			missing = append(missing, id(i))
		}
	}
	return missing, ctx.Err()
}

// Given is a fact to rank, and what the caller may see of it.
type Given struct {
	ID string
	// SummaryOnly means that the caller sees the summary and nothing else. Then the
	// content and the embedding, which is made from it, have no part in the ranking.
	// Without a summary the fact is not found, and does not count.
	SummaryOnly bool
}

// Hit is a fact that was found.
type Hit struct {
	// At is its place in the list that Rank was given.
	At int
	// Text is the summary if Given said SummaryOnly, and otherwise the content.
	Text string
}

// doc is one given fact, reduced to what the caller may see of it.
type doc struct {
	id        string
	at        int
	shown     string
	words     *text
	direction []float32
}

// rrfK is the usual constant for reciprocal rank fusion (Cormack et al. use 60).
const rrfK = 60

// Rank returns the best limit of the given facts for the query, best first.
//
// Two rankings are fused by their ranks: BM25, over the facts with every word of the
// query, and cosine similarity to embedding, over all facts that have one. A fact in
// neither is not found. Without an embedding for the query only the words count.
// Equal scores are ordered by id, the higher first, which is the newer one.
//
// If ctx ends before the answer is complete, it returns ctx's error and no hits (see stopped). Sorting does not look
// at ctx.
func (r *Ranker) Rank(ctx context.Context, query string, embedding []float32, given []Given, limit int, fetch Fetch) ([]Hit, error) {
	facts, err := r.get(ctx, len(given), func(i int) string { return given[i].ID }, fetch)
	if err != nil {
		return nil, err
	}
	var direction []float32
	if len(embedding) > 0 {
		if direction, err = r.unit(embedding); err != nil {
			return nil, fmt.Errorf("ranker: the embedding of the query %w", err)
		}
	}
	docs := make([]doc, 0, len(facts))
	for i, f := range facts {
		if err := stopped(ctx, i); err != nil {
			return nil, err
		}
		switch {
		case !given[i].SummaryOnly:
			docs = append(docs, doc{id: f.id, at: i, shown: f.content, words: f.contentWords, direction: f.direction})
		case f.summaryWords != nil:
			docs = append(docs, doc{id: f.id, at: i, shown: f.summary, words: f.summaryWords})
		}
	}

	words, err := byWords(ctx, docs, distinctWords(r.seed, query))
	if err != nil {
		return nil, err
	}
	meaning, err := byMeaning(ctx, docs, direction)
	if err != nil {
		return nil, err
	}
	fused := make([]float64, len(docs))
	for _, ranking := range [][]scored{words, meaning} {
		if err := sortScored(ctx, docs, ranking); err != nil {
			return nil, err
		}
		for i, s := range ranking {
			fused[s.doc] += 1 / float64(rrfK+i+1)
		}
	}
	var found []scored
	for i, score := range fused {
		if score > 0 {
			found = append(found, scored{doc: i, score: score})
		}
	}
	if err := sortScored(ctx, docs, found); err != nil {
		return nil, err
	}
	hits := make([]Hit, 0, min(limit, len(found)))
	for _, s := range found[:cap(hits)] {
		hits = append(hits, Hit{At: docs[s.doc].at, Text: docs[s.doc].shown})
	}
	return hits, nil
}

// scored is the score of docs[doc].
type scored struct {
	doc   int
	score float64
}

func sortScored(ctx context.Context, docs []doc, s []scored) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	slices.SortFunc(s, func(a, b scored) int {
		if c := cmp.Compare(b.score, a.score); c != 0 {
			return c
		}
		return cmp.Compare(docs[b.doc].id, docs[a.doc].id)
	})
	return nil
}

// The usual BM25 constants: how soon repeating a word stops counting, and how much
// a long text is held against it.
const (
	bm25K1 = 1.2
	bm25B  = 0.75
)

// byWords scores the docs that have every word of the query. Every number in it
// comes from docs.
func byWords(ctx context.Context, docs []doc, query []uint64) ([]scored, error) {
	if len(query) == 0 {
		return nil, nil
	}
	var found []scored
	for i, d := range docs {
		if err := stopped(ctx, i); err != nil {
			return nil, err
		}
		if d.words.hasAll(query) {
			found = append(found, scored{doc: i})
		}
	}
	if len(found) == 0 {
		return nil, nil
	}
	total := 0
	having := make([]int, len(query)) // how many docs have the word
	for i, d := range docs {
		if err := stopped(ctx, i); err != nil {
			return nil, err
		}
		total += d.words.length
		for j, w := range query {
			if d.words.count(w) > 0 {
				having[j]++
			}
		}
	}
	average := float64(total) / float64(len(docs))
	for i := range found {
		if err := stopped(ctx, i); err != nil {
			return nil, err
		}
		t := docs[found[i].doc].words
		for j, w := range query {
			rarity := math.Log(1 + (float64(len(docs)-having[j])+0.5)/(float64(having[j])+0.5))
			n := float64(t.count(w))
			found[i].score += rarity * n * (bm25K1 + 1) / (n + bm25K1*(1-bm25B+bm25B*float64(t.length)/average))
		}
	}
	return found, nil
}

func (t *text) hasAll(query []uint64) bool {
	for _, w := range query {
		if t.count(w) == 0 {
			return false
		}
	}
	return true
}

// byMeaning scores the docs that have an embedding by its cosine similarity to the
// query's.
func byMeaning(ctx context.Context, docs []doc, query []float32) ([]scored, error) {
	if query == nil {
		return nil, nil
	}
	out := make([]scored, 0, len(docs))
	for i, d := range docs {
		if err := stopped(ctx, i); err != nil {
			return nil, err
		}
		if d.direction != nil {
			out = append(out, scored{doc: i, score: float64(product(d.direction, query))})
		}
	}
	return out, nil
}

// product multiplies two vectors of the same length. Four sums at a time let the
// processor work on them in parallel.
func product(a, b []float32) float32 {
	b = b[:len(a)]
	var s0, s1, s2, s3 float32
	i := 0
	for ; i+4 <= len(a); i += 4 {
		x, y := a[i:i+4:i+4], b[i:i+4:i+4]
		s0 += x[0] * y[0]
		s1 += x[1] * y[1]
		s2 += x[2] * y[2]
		s3 += x[3] * y[3]
	}
	for ; i < len(a); i++ {
		s0 += a[i] * b[i]
	}
	return s0 + s1 + s2 + s3
}

// Match is the fact that is nearest to a new one.
type Match struct {
	// At is its place in the list that Nearest was given.
	At int
	// SameContent means that the two texts are equal, byte for byte.
	SameContent bool
	// Distance is 1 minus the cosine similarity.
	Distance float64
}

// Nearest compares a new fact with the given ones by embedding, whatever the caller
// may see of them: what it may learn of the result is for the store to decide. ok is
// false if none of them has an embedding. Of several at the same distance, one with
// the same content wins if the caller may see its content, and otherwise the highest
// id. So which one wins never depends on content that the caller may not see.
func (r *Ranker) Nearest(ctx context.Context, content string, embedding []float32, given []Given, fetch Fetch) (match Match, ok bool, err error) {
	facts, err := r.get(ctx, len(given), func(i int) string { return given[i].ID }, fetch)
	if err != nil {
		return Match{}, false, err
	}
	direction, err := r.unit(embedding)
	if err != nil {
		return Match{}, false, fmt.Errorf("ranker: the embedding of the new fact %w", err)
	}
	for i, f := range facts {
		if err := stopped(ctx, i); err != nil {
			return Match{}, false, err
		}
		if f.direction == nil {
			continue
		}
		m := Match{At: i, SameContent: f.content == content, Distance: 1 - float64(product(f.direction, direction))}
		if !ok || nearer(m, match, given) {
			match, ok = m, true
		}
	}
	return match, ok, nil
}

func nearer(a, b Match, given []Given) bool {
	if a.Distance != b.Distance {
		return a.Distance < b.Distance
	}
	seen := func(m Match) bool { return m.SameContent && !given[m.At].SummaryOnly }
	if seen(a) != seen(b) {
		return seen(a)
	}
	return given[a.At].ID > given[b.At].ID
}

// AnyWithContent reports whether one of the given facts has exactly this content.
// What it fetches is not held: fetch may read from a transaction that is undone
// later.
func (r *Ranker) AnyWithContent(ctx context.Context, content string, ids []string, fetch Fetch) (bool, error) {
	facts := make([]*held, len(ids))
	missing, err := r.lookUp(ctx, facts, func(i int) string { return ids[i] })
	if err != nil {
		return false, err
	}
	for i, f := range facts {
		if err := stopped(ctx, i); err != nil {
			return false, err
		}
		if f != nil && f.content == content {
			return true, nil
		}
	}
	if len(missing) == 0 {
		return false, nil
	}
	fetched, err := fetch(ctx, missing)
	if err != nil {
		return false, err
	}
	if len(fetched) != len(missing) {
		return false, fmt.Errorf("ranker: %d of %d facts could not be fetched", len(missing)-len(fetched), len(missing))
	}
	for i, f := range fetched {
		if err := stopped(ctx, i); err != nil {
			return false, err
		}
		if f.Content == content {
			return true, nil
		}
	}
	return false, nil
}

// WithoutSummary counts the given facts that have no summary.
func (r *Ranker) WithoutSummary(ctx context.Context, ids []string, fetch Fetch) (int, error) {
	facts, err := r.get(ctx, len(ids), func(i int) string { return ids[i] }, fetch)
	if err != nil {
		return 0, err
	}
	n := 0
	for i, f := range facts {
		if err := stopped(ctx, i); err != nil {
			return 0, err
		}
		if f.summary == "" {
			n++
		}
	}
	return n, nil
}
