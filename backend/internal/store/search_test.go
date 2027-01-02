package store

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pgvector/pgvector-go"
	"github.com/stretchr/testify/require"

	"github.com/abradner/chuvar/backend/internal/scope"
)

// testFact is a fact to put into the database without a proposal and an approval.
type testFact struct {
	id, content, summary string
	scopes               []string
	embedding            []float32
}

func newTestFact(content, summary string, embedding []float32, scopes ...string) testFact {
	return testFact{id: uuid.Must(uuid.NewV7()).String(), content: content, summary: summary, scopes: scopes, embedding: embedding}
}

// insertFacts writes facts as an approval leaves them, except that no Store has them in memory.
func insertFacts(t *testing.T, s *Store, pool *pgxpool.Pool, facts ...testFact) {
	t.Helper()
	ctx := context.Background()
	sl := sealer{key: s.keys.Vault.Key}
	batch := &pgx.Batch{}
	for _, f := range facts {
		sealed, err := sl.sealFact(f.id, f.content, f.summary, f.embedding)
		require.NoError(t, err)
		vector, err := toVectorParam(f.embedding)
		require.NoError(t, err)
		diff := uuid.NewString()
		batch.Queue(`INSERT INTO staged_diffs (id, subject, content, proposed_scopes, status, decided_by, decided_at)
			VALUES ($1, 'test', 'x', $2, 'committed', 'someone', '2027-01-01')`, diff, f.scopes)
		batch.Queue(`INSERT INTO facts (id, content, summary, embedding, content_enc, summary_enc, embedding_enc, source_staged_diff_id, created_at, valid_at)
			VALUES ($1, $2, nullif($3, ''), $4, $5, $6, $7, $8, '2027-01-01', '2027-01-01')`,
			f.id, f.content, f.summary, vector, sealed.content, sealed.summary, sealed.embedding, diff)
		batch.Queue(`INSERT INTO fact_scopes (fact_id, scope) SELECT $1, unnest($2::text[])`, f.id, f.scopes)
	}
	require.NoError(t, pool.SendBatch(ctx, batch).Close())
}

// restarted is s as it would be after a restart: the same keys, and nothing in memory.
func restarted(s *Store) *Store { return NewSealed(s.pool, s.keys) }

func search(t *testing.T, s *Store, query string, embedding []float32, granted []GrantedScope) []Fact {
	t.Helper()
	facts, err := s.SearchFacts(context.Background(), query, embedding, granted, 100)
	require.NoError(t, err)
	return facts
}

func contents(facts []Fact) []string {
	out := []string{}
	for _, f := range facts {
		out = append(out, f.Content+f.Summary)
	}
	return out
}

var someWords = strings.Fields("red green blue tea coffee milk train plane house garden running walked easily secret")

type randomFacts struct{ *rand.Rand }

func (r randomFacts) sentence() string {
	out := make([]string, 2+r.IntN(6))
	for i := range out {
		out[i] = someWords[r.IntN(len(someWords))]
	}
	// Two facts with the same text would be fine here, but hide which one was found.
	return strings.Join(out, " ") + fmt.Sprintf(" n%d", r.Uint32())
}

func (r randomFacts) vector() []float32 {
	v := make([]float32, embeddingDim)
	for i := range v {
		v[i] = r.Float32() - 0.5
	}
	return v
}

func (r randomFacts) some(from []string, most int) []string {
	out := make([]string, 0, most)
	for _, i := range r.Perm(len(from))[:1+r.IntN(most)] {
		out = append(out, from[i])
	}
	return out
}

func (r randomFacts) fact(scopes ...string) testFact {
	f := newTestFact(r.sentence(), "", r.vector(), scopes...)
	if r.IntN(3) > 0 {
		f.summary = r.sentence()
	}
	return f
}

// Names that differ from a granted one by a wildcard, a missing dot or a single tag are the ones that a wrong filter lets through.
var someScopes = []string{"home", "home.kitchen", "homework", "work", "work.a_b", "work.a_b.c", "work.axb.c", "health", "health.teeth"}

// covered says by internal/scope, and not by the SQL under test, whether grants cover a fact.
func covered(scopes []string, granted []GrantedScope) bool {
	for _, tag := range scopes {
		found := false
		for _, g := range granted {
			found = found || scope.Scope(g.Scope).Covers(scope.Scope(tag))
		}
		if !found {
			return false
		}
	}
	return true
}

// Nothing that happens to facts outside the grant may change what the caller gets: not the facts, not their order, not what a proposal
// answers, and not an error either.
func TestSearch_FactsOutsideTheGrantChangeNothing(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	found, verdicts := 0, map[DedupeVerdict]int{}
	for seed := range uint64(25) {
		r := randomFacts{rand.New(rand.NewPCG(seed, 1))} //nolint:gosec // repeatable on purpose
		_, err := pool.Exec(ctx, `TRUNCATE facts, fact_scopes, staged_diffs CASCADE`)
		require.NoError(t, err)
		var granted []GrantedScope
		for _, sc := range r.some(someScopes, 3) {
			granted = append(granted, GrantedScope{Scope: sc, Depth: []string{"summary", "facts", "full"}[r.IntN(3)]})
		}
		outside := func() testFact {
			for {
				if scopes := r.some(someScopes, 2); !covered(scopes, granted) {
					return r.fact(scopes...)
				}
			}
		}
		var visible []testFact
		for range 10 {
			if f := r.fact(r.some(someScopes, 2)...); covered(f.scopes, granted) {
				visible = append(visible, f)
			}
		}
		for range 5 { // so that every round has something to find
			visible = append(visible, r.fact(granted[r.IntN(len(granted))].Scope))
		}
		insertFacts(t, s, pool, visible...)

		query, embedding := someWords[r.IntN(len(someWords))], r.vector()
		guess := visible[r.IntN(len(visible))]
		ask := func(s *Store) []any {
			byBoth := search(t, s, query, embedding, granted)
			byWords := search(t, s, query, nil, granted)
			out := []any{byBoth, byWords}
			for _, content := range []string{guess.content, query} {
				vector := guess.embedding
				if content == query {
					vector = embedding
				}
				_, disclosure, err := s.ProposeDiff(ctx, "agent", content, []string{"home"}, vector, nil, granted)
				require.NoError(t, err)
				out = append(out, disclosure)
			}
			return out
		}
		s = restarted(s)
		if r.IntN(2) == 0 {
			_, err := s.LoadFacts(ctx)
			require.NoError(t, err)
		}
		before := ask(s)
		for _, f := range before[0].([]Fact) {
			require.True(t, covered(f.Scopes, granted), "seed %d: %v is not covered by %v", seed, f.Scopes, granted)
		}
		found += len(before[0].([]Fact)) + len(before[1].([]Fact))
		verdicts[before[2].(DedupeDisclosure).Verdict]++
		verdicts[before[3].(DedupeDisclosure).Verdict]++

		same := func(what string) {
			t.Helper()
			require.Equal(t, before, ask(s), "seed %d: %s", seed, what)
			require.Equal(t, before, ask(restarted(s)), "seed %d: %s, after a restart", seed, what)
		}
		var hidden []string
		for range 12 {
			f := outside()
			switch r.IntN(3) { // the best possible fit for what will be asked
			case 0:
				f.content, f.summary, f.embedding = query, query, embedding
			case 1:
				f.content, f.embedding = guess.content, guess.embedding
			}
			insertFacts(t, s, pool, f)
			hidden = append(hidden, f.id)
		}
		same("added")
		change := outside()
		change.id = hidden[0]
		_, err = pool.Exec(ctx, `DELETE FROM facts WHERE id = $1`, change.id)
		require.NoError(t, err)
		insertFacts(t, s, pool, change)
		_, err = pool.Exec(ctx, `UPDATE facts SET content_enc = '\x00' WHERE id = $1`, hidden[1])
		require.NoError(t, err)
		_, err = pool.Exec(ctx, `UPDATE facts SET content_enc = NULL WHERE id = $1`, hidden[2])
		require.NoError(t, err)
		same("changed and damaged")
		_, err = pool.Exec(ctx, `DELETE FROM facts WHERE id = ANY($1)`, hidden[:6])
		require.NoError(t, err)
		_, err = pool.Exec(ctx, `UPDATE facts SET invalid_at = now(), expired_at = now(), superseded_by = id WHERE id = ANY($1)`, hidden[6:])
		require.NoError(t, err)
		same("removed and replaced")
	}
	// Otherwise it would pass if nothing were ever found.
	require.Greater(t, found, 100)
	for _, v := range []DedupeVerdict{DedupeNovel, DedupeDuplicate, DedupeNeedsReview} {
		require.Positive(t, verdicts[v], "%s never came up: %v", v, verdicts)
	}
}

// Whoever sees a fact only as a summary must learn nothing about its content from any search.
func TestSearch_ContentBehindASummaryChangesNothing(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	summaries := 0
	for seed := range uint64(25) {
		r := randomFacts{rand.New(rand.NewPCG(seed, 2))} //nolint:gosec // repeatable on purpose
		_, err := pool.Exec(ctx, `TRUNCATE facts, fact_scopes, staged_diffs CASCADE`)
		require.NoError(t, err)
		granted := []GrantedScope{{Scope: "home", Depth: "summary"}, {Scope: "work", Depth: "facts"}, {Scope: "health", Depth: "full"}}
		var facts []testFact
		for range 14 {
			f := r.fact(r.some([]string{"home", "work", "health"}, 2)...)
			facts = append(facts, f)
		}
		insertFacts(t, s, pool, facts...)
		query, embedding := someWords[r.IntN(len(someWords))], r.vector()
		ask := func() (out [][]Fact) {
			s := restarted(s)
			for _, q := range append([]string{query, "", "the"}, someWords...) {
				out = append(out, search(t, s, q, embedding, granted), search(t, s, q, nil, granted))
			}
			return out
		}
		before := ask()
		for _, answer := range before {
			for _, f := range answer {
				if f.Depth == "summary" {
					summaries++
					require.Empty(t, f.Content)
					require.NotEmpty(t, f.Summary)
				}
			}
		}
		for _, f := range facts {
			if !strings.Contains(strings.Join(f.scopes, " "), "home") {
				continue
			}
			f.content, f.embedding = r.sentence(), r.vector()
			if r.IntN(2) == 0 {
				f.content, f.embedding = query, embedding
			}
			sealed, err := sealer{key: s.keys.Vault.Key}.sealFact(f.id, f.content, f.summary, f.embedding)
			require.NoError(t, err)
			_, err = pool.Exec(ctx, `UPDATE facts SET content = $2, embedding = $3, content_enc = $4, embedding_enc = $5 WHERE id = $1`,
				f.id, f.content, pgvector.NewVector(f.embedding), sealed.content, sealed.embedding)
			require.NoError(t, err)
		}
		require.Equal(t, before, ask(), "seed %d", seed)
	}
	require.Greater(t, summaries, 100)
}

// Two facts are equally near to a proposal, and the proposer sees one of them only as a summary. The answer must be the same whether or not the
// proposal has exactly the text that they can't see.
func TestProposeDiff_ATieDoesNotTellTheHiddenText(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	granted := []GrantedScope{{Scope: "health", Depth: "summary"}, {Scope: "home", Depth: "facts"}}
	hidden := newTestFact("the hidden text", "in short", unitVector(1), "health")
	readable := newTestFact("the readable text", "", unitVector(1), "home")
	ask := func(guess string) DedupeDisclosure {
		t.Helper()
		_, disclosure, err := s.ProposeDiff(ctx, "agent", guess, []string{"home"}, unitVector(1), nil, granted)
		require.NoError(t, err)
		return disclosure
	}
	for _, newer := range []*testFact{&readable, &hidden} {
		_, err := pool.Exec(ctx, `TRUNCATE facts, fact_scopes, staged_diffs CASCADE`)
		require.NoError(t, err)
		newer.id = uuid.Must(uuid.NewV7()).String()
		insertFacts(t, s, pool, hidden, readable)
		s = restarted(s)
		want := DedupeDisclosure{Verdict: DedupeNeedsReview}
		if newer == &readable {
			want = DedupeDisclosure{Verdict: DedupeContradiction, CandidateFactID: &readable.id}
		}
		require.Equal(t, want, ask("something else"), "the newer one wins")
		require.Equal(t, want, ask(hidden.content), "and the hidden text changes nothing")
		require.Equal(t, DedupeDisclosure{Verdict: DedupeDuplicate, CandidateFactID: &readable.id}, ask(readable.content))
	}
}

// What a later change takes away must not be needed now: with nothing in the readable columns, search and both duplicate checks answer
// the same.
func TestSearch_ReadsNoReadableColumn(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	insertFacts(t, s, pool,
		newTestFact("prefers tea in the morning", "a drink", unitVector(1), "home"),
		newTestFact("keeps bees", "a hobby", unitVector(2), "home"))
	granted := []GrantedScope{{Scope: "home", Depth: "facts"}}
	same, _, err := s.ProposeDiff(ctx, "agent", "keeps bees", []string{"home"}, unitVector(2), nil, nil)
	require.NoError(t, err)

	_, err = pool.Exec(ctx, `UPDATE facts SET content = 'gone', summary = NULL, embedding = NULL`)
	require.NoError(t, err)
	s = restarted(s)
	require.Equal(t, []string{"prefers tea in the morning"}, contents(search(t, s, "tea", nil, granted)))
	require.Equal(t, []string{"keeps bees", "prefers tea in the morning"}, contents(search(t, s, "anything", unitVector(2), granted)))
	require.Equal(t, []string{"a drink"}, contents(search(t, s, "drink", nil, []GrantedScope{{Scope: "home", Depth: "summary"}})))
	_, disclosure, err := s.ProposeDiff(ctx, "agent", "keeps bees", []string{"home"}, unitVector(2), nil, granted)
	require.NoError(t, err)
	require.Equal(t, DedupeDuplicate, disclosure.Verdict)
	_, err = s.CommitDiff(ctx, same.ID, "someone", unitVector(2), "")
	require.ErrorIs(t, err, ErrSameFactExists)
}

// queryLog notes what is sent to Postgres.
type queryLog struct{ sent []string }

func (l *queryLog) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	l.sent = append(l.sent, fmt.Sprintf("%s %v", data.SQL, data.Args))
	return ctx
}
func (*queryLog) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// A search asks Postgres more than once. A fact that is replaced in between must not go missing: the caller would take it for no match.
func TestSearch_AFactIsReplacedMeanwhile(t *testing.T) {
	for query, held := range map[string]bool{"GetFactDetails": true, "GetSealedFacts": false} {
		t.Run(query, func(t *testing.T) {
			s, pool := testStore(t)
			ctx := context.Background()
			old := newTestFact("prefers tea in the morning", "", unitVector(1), "home")
			secret := newTestFact("prefers tea in the evening", "", unitVector(1), "health")
			insertFacts(t, s, pool, old, secret)
			meanwhile := &beforeQuery{name: query, do: func() {
				_, err := pool.Exec(ctx, `UPDATE facts SET invalid_at = now(), expired_at = now(), superseded_by = $2 WHERE id = $1`, old.id, secret.id)
				require.NoError(t, err)
			}}
			cfg := s.pool.Config()
			cfg.ConnConfig.Tracer = meanwhile
			traced, err := pgxpool.NewWithConfig(ctx, cfg)
			require.NoError(t, err)
			t.Cleanup(traced.Close)
			s = NewSealed(traced, s.keys)
			if held {
				_, err := s.LoadFacts(ctx)
				require.NoError(t, err)
			}
			granted := fullDepth([]string{"home"})
			found := search(t, s, "tea", nil, granted)
			require.Equal(t, []string{old.content}, contents(found), "as it was when the search began")
			require.Nil(t, found[0].Provenance.SupersededBy, "the fact that replaced it is outside the grant")
			require.Empty(t, search(t, s, "tea", nil, granted), "and it is gone for the next search")
		})
	}
}

// Postgres can log a statement with its parameters, and shows both in pg_stat_activity.
func TestSearch_SendsNeitherQueryNorContent(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	insertFacts(t, s, pool, newTestFact("prefers xyzzy in the morning", "", unitVector(1), "home"))
	diff, _, err := s.ProposeDiff(ctx, "agent", "a plugh", []string{"home"}, unitVector(3), nil, nil)
	require.NoError(t, err)

	log := &queryLog{}
	cfg := s.pool.Config()
	cfg.ConnConfig.Tracer = log
	traced, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(traced.Close)
	s = NewSealed(traced, s.keys)
	granted := fullDepth([]string{"home"})
	require.Len(t, search(t, s, "xyzzy", unitVector(1), granted), 1)
	_, _, _, err = s.findDedupeCandidate(ctx, "prefers xyzzy in the morning", unitVector(1), granted)
	require.NoError(t, err)
	require.NotEmpty(t, log.sent)
	for _, q := range log.sent {
		// Whether there is a value may be asked, but not which.
		q = strings.NewReplacer("COALESCE(summary <> '', false)::boolean AS has_summary", "", "(embedding IS NOT NULL)::boolean AS has_embedding", "").Replace(q)
		for _, never := range []string{"xyzzy", "embedding ", "content ", "content,", "summary ", "summary,", "content_tsv", "0 0 0", "0,0,0"} {
			require.NotContains(t, q, never)
		}
	}

	log.sent = nil
	_, err = s.CommitDiff(ctx, diff.ID, "someone", unitVector(3), "")
	require.NoError(t, err)
	checked := false
	for _, q := range log.sent {
		checked = checked || strings.Contains(q, "ListCurrentFactIDs")
		if !strings.Contains(q, "INSERT INTO facts") { // it still writes the readable columns
			require.NotContains(t, q, "plugh")
		}
	}
	require.True(t, checked)
}

// beforeQuery runs do once, just before the query with this name is sent.
type beforeQuery struct {
	name string
	do   func()
}

func (b *beforeQuery) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if do := b.do; do != nil && strings.Contains(data.SQL, "name: "+b.name+" ") {
		b.do = nil
		do()
	}
	return ctx
}
func (*beforeQuery) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// How Postgres runs a query depends on how many facts there are. The caller must not see that in the order of a fact's scopes.
func TestSearch_ScopesComeInAFixedOrder(t *testing.T) {
	s, pool := testStore(t)
	insertFacts(t, s, pool, newTestFact("three scopes", "", nil, "work", "health", "home"))
	cfg := s.pool.Config()
	for _, off := range []string{"enable_indexscan", "enable_indexonlyscan", "enable_bitmapscan"} {
		cfg.ConnConfig.RuntimeParams[off] = "off"
	}
	other, err := pgxpool.NewWithConfig(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(other.Close)
	for _, s := range []*Store{s, NewSealed(other, s.keys)} {
		facts := search(t, s, "scopes", nil, fullDepth([]string{"home", "work", "health"}))
		require.Len(t, facts, 1)
		require.Equal(t, []string{"health", "home", "work"}, facts[0].Scopes)
	}
}

func TestSearch_ApprovedFactIsFoundAtOnce(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	other := restarted(s) // loaded before the approval, and not told of it
	_, err := other.LoadFacts(ctx)
	require.NoError(t, err)
	granted := fullDepth([]string{"home"})
	approve := func(content string, target *string) Fact {
		t.Helper()
		d, _, err := s.ProposeDiff(ctx, "agent", content, []string{"home"}, unitVector(1), target, granted)
		require.NoError(t, err)
		f, err := s.CommitDiff(ctx, d.ID, "someone", unitVector(1), "in short")
		require.NoError(t, err)
		return f
	}
	first := approve("takes the train", nil)
	require.Equal(t, 1, s.facts.Len())
	for _, s := range []*Store{s, other} {
		require.Equal(t, []string{"takes the train"}, contents(search(t, s, "train", nil, granted)))
		require.Equal(t, []string{"in short"}, contents(search(t, s, "short", nil, []GrantedScope{{Scope: "home", Depth: "summary"}})))
	}
	approve("takes the train at eight", &first.ID)
	require.Equal(t, 1, s.facts.Len(), "the replaced one is not kept")
	for _, s := range []*Store{s, other} {
		require.Equal(t, []string{"takes the train at eight"}, contents(search(t, s, "train", nil, granted)))
	}
}

// All of a batch or nothing, in memory too. The second batch fails as late as it can: when Postgres commits.
func TestCommitDiffs_NothingIsInMemoryAfterARollback(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	propose := func(content string) DiffToCommit {
		t.Helper()
		d, _, err := s.ProposeDiff(ctx, "agent", content, []string{"home"}, nil, nil, nil)
		require.NoError(t, err)
		return DiffToCommit{ID: d.ID}
	}
	one, two, twoAgain := propose("one thing"), propose("another thing"), propose("another thing")

	_, err := s.CommitDiffs(ctx, []DiffToCommit{one, two, twoAgain}, "someone")
	var which *DiffError
	require.ErrorAs(t, err, &which)
	require.ErrorIs(t, err, ErrSameFactExists, "the same batch made the other one")
	require.Equal(t, twoAgain.ID, which.DiffID)
	require.Zero(t, s.facts.Len())

	_, err = pool.Exec(ctx, `
		CREATE FUNCTION test_refuse() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''refused''; END';
		CREATE CONSTRAINT TRIGGER test_refuse AFTER INSERT ON facts DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION test_refuse()`)
	require.NoError(t, err)
	remove := func() {
		_, err := pool.Exec(ctx, `DROP TRIGGER IF EXISTS test_refuse ON facts; DROP FUNCTION IF EXISTS test_refuse()`)
		require.NoError(t, err)
	}
	t.Cleanup(remove)
	_, err = s.CommitDiffs(ctx, []DiffToCommit{one, two}, "someone")
	require.ErrorContains(t, err, "commit staged diffs")
	require.Zero(t, s.facts.Len())
	require.Empty(t, search(t, s, "thing", nil, fullDepth([]string{"home"})))

	remove()
	_, err = s.CommitDiffs(ctx, []DiffToCommit{one, two}, "someone")
	require.NoError(t, err)
	require.Len(t, search(t, s, "thing", nil, fullDepth([]string{"home"})), 2)
}

// The check at approval looks at every current fact, also at one that another approval committed and that is not in memory here. It uses the
// connection of its transaction: with one connection in the pool, a second one would be waited for until the request times out.
func TestCommitDiff_SeesAFactThatIsNotInMemory(t *testing.T) {
	s, pool := testStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	d, _, err := s.ProposeDiff(ctx, "agent", "plays the oboe", []string{"home"}, nil, nil, nil)
	require.NoError(t, err)
	existing := newTestFact("plays the oboe", "", nil, "health")
	insertFacts(t, s, pool, existing)

	cfg := s.pool.Config()
	cfg.MaxConns = 1
	single, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(single.Close)
	s = NewSealed(single, s.keys)
	_, err = s.CommitDiff(ctx, d.ID, "someone", nil, "")
	require.ErrorIs(t, err, ErrSameFactExists)

	// Not if it is the fact that the proposal replaces.
	replacement, _, err := s.ProposeDiff(ctx, "agent", "plays the oboe", []string{"home"}, nil, &existing.id, fullDepth([]string{"health"}))
	require.NoError(t, err)
	_, err = s.CommitDiff(ctx, replacement.ID, "someone", nil, "")
	require.NoError(t, err)

	// A fact that can't be read could be the same one.
	damaged := newTestFact("something else", "", nil, "health")
	insertFacts(t, s, pool, damaged)
	_, err = pool.Exec(ctx, `UPDATE facts SET content_enc = '\x00' WHERE id = $1`, damaged.id)
	require.NoError(t, err)
	d, _, err = s.ProposeDiff(ctx, "agent", "plays the harp", []string{"home"}, nil, nil, nil)
	require.NoError(t, err)
	_, err = s.CommitDiff(ctx, d.ID, "someone", nil, "")
	require.ErrorContains(t, err, damaged.id)
}

// Someone who can write to the database can change the text that the reviewer reads, but not the sealed one.
func TestCommitDiff_RefusesAnEditedProposal(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	d, _, err := s.ProposeDiff(ctx, "agent", "the original", []string{"home"}, nil, nil, nil)
	require.NoError(t, err)
	for _, change := range []string{`content = 'the edited one'`, `content_enc = '\x00'`, `content_enc = NULL`} {
		_, err = pool.Exec(ctx, `UPDATE staged_diffs SET `+change)
		require.NoError(t, err)
		_, err = s.CommitDiff(ctx, d.ID, "someone", nil, "")
		require.ErrorContains(t, err, d.ID, change)
		require.ErrorContains(t, err, "content_enc", change)
		require.NotContains(t, err.Error(), "original")
		require.NotContains(t, err.Error(), "edited")
	}
}

func TestLoadFacts(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	a := newTestFact("classified alpha", "classified summary", unitVector(1), "home")
	b := newTestFact("classified beta", "", nil, "health")
	old := newTestFact("classified gamma", "", nil, "home")
	insertFacts(t, s, pool, a, b, old)
	_, err := pool.Exec(ctx, `UPDATE facts SET invalid_at = now(), expired_at = now(), superseded_by = $2 WHERE id = $1`, old.id, a.id)
	require.NoError(t, err)

	s = restarted(s)
	report, err := s.LoadFacts(ctx)
	require.NoError(t, err)
	require.Equal(t, LoadReport{Opened: 3, Held: 2}, report)
	require.Equal(t, 2, s.facts.Len(), "a fact that was replaced is not kept")
	// The check of the sealed copies takes an empty summary for none, so there is no copy of it.
	_, err = pool.Exec(ctx, `UPDATE facts SET summary = '' WHERE id = $1`, b.id)
	require.NoError(t, err)
	_, err = restarted(s).LoadFacts(ctx)
	require.NoError(t, err)

	sealed, err := sealer{key: s.keys.Vault.Key}.sealFact(a.id, a.content, a.summary, a.embedding)
	require.NoError(t, err)
	short, err := sealer{key: s.keys.Vault.Key}.seal(sealedFactEmbedding, a.id, make([]byte, 12))
	require.NoError(t, err)
	for name, tt := range map[string]struct {
		id, change string
		args       []any
		column     string
	}{
		"no sealed copy":        {id: b.id, change: `content_enc = NULL`, column: "content_enc"},
		"no sealed summary":     {id: a.id, change: `summary_enc = NULL`, column: "summary_enc"},
		"no sealed embedding":   {id: a.id, change: `embedding_enc = NULL`, column: "embedding_enc"},
		"damaged":               {id: b.id, change: `content_enc = set_byte(content_enc, 20, get_byte(content_enc, 20) # 1)`, column: "content_enc"},
		"empty":                 {id: b.id, change: `content_enc = ''`, column: "content_enc"},
		"of another row":        {id: b.id, change: `content_enc = $2`, args: []any{sealed.content}, column: "content_enc"},
		"of another column":     {id: a.id, change: `summary_enc = $2`, args: []any{sealed.content}, column: "summary_enc"},
		"damaged embedding":     {id: a.id, change: `embedding_enc = '\x00'`, column: "embedding_enc"},
		"embedding of 3":        {id: a.id, change: `embedding_enc = $2`, args: []any{short}, column: "embedding"},
		"damaged, but replaced": {id: old.id, change: `content_enc = '\x00'`, column: "content_enc"},
	} {
		t.Run(name, func(t *testing.T) {
			var before [3][]byte
			require.NoError(t, pool.QueryRow(ctx, `SELECT content_enc, summary_enc, embedding_enc FROM facts WHERE id = $1`, tt.id).Scan(&before[0], &before[1], &before[2]))
			_, err := pool.Exec(ctx, `UPDATE facts SET `+tt.change+` WHERE id = $1`, append([]any{tt.id}, tt.args...)...)
			require.NoError(t, err)
			defer func() {
				_, err := pool.Exec(ctx, `UPDATE facts SET content_enc = $2, summary_enc = $3, embedding_enc = $4 WHERE id = $1`, tt.id, before[0], before[1], before[2])
				require.NoError(t, err)
			}()

			namesTheRow := func(t *testing.T, err error) {
				t.Helper()
				require.ErrorContains(t, err, tt.id)
				require.ErrorContains(t, err, tt.column)
				require.NotContains(t, err.Error(), "classified")
			}
			t.Run("load", func(t *testing.T) {
				_, err := restarted(s).LoadFacts(ctx)
				namesTheRow(t, err)
			})
			t.Run("later fetch", func(t *testing.T) { // a caller who may see it must not be told less in silence
				_, err := restarted(s).SearchFacts(ctx, "classified", nil, fullDepth([]string{"home", "health"}), 10)
				if tt.id == old.id {
					require.NoError(t, err)
					return
				}
				namesTheRow(t, err)
			})
		})
	}
	_, err = restarted(s).LoadFacts(ctx)
	require.NoError(t, err)

	wrongKey := NewSealed(s.pool, testKeys(t))
	_, err = wrongKey.LoadFacts(ctx)
	require.Error(t, err)
	_, err = New(s.pool).LoadFacts(ctx)
	require.ErrorContains(t, err, "without the vault key")
	_, err = New(s.pool).SearchFacts(ctx, "x", nil, fullDepth([]string{"nothing.here"}), 10)
	require.ErrorContains(t, err, "without the vault key")
}

// The placeholder that older versions wrote counts as no summary.
func TestSearch_FactsWithoutASummary(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	const placeholder = "[stub summary: 15 characters, no real summarizer wired yet]"
	insertFacts(t, s, pool,
		newTestFact("the first fact", placeholder, unitVector(1), "home"),
		newTestFact("the second fact", "", unitVector(2), "home"),
		newTestFact("the third fact", "a real summary", unitVector(3), "home"),
		newTestFact("the fourth fact", placeholder, unitVector(4), "health"))
	d, _, err := s.ProposeDiff(ctx, "agent", "the fifth fact", []string{"home"}, unitVector(5), nil, nil)
	require.NoError(t, err)
	fifth, err := s.CommitDiff(ctx, d.ID, "someone", unitVector(5), placeholder)
	require.NoError(t, err)
	atSummary := []GrantedScope{{Scope: "home", Depth: "summary"}}
	for _, s := range []*Store{s, restarted(s)} {
		for _, q := range append(strings.Fields("stub summary 15 characters real summarizer wired yet fact first"), placeholder) {
			for _, embedding := range [][]float32{nil, unitVector(1)} {
				for _, f := range search(t, s, q, embedding, atSummary) {
					require.Equal(t, "a real summary", f.Summary, "found by %q", q)
				}
			}
		}
		require.Len(t, search(t, s, "summary", nil, atSummary), 1)
		n, err := s.CountFactsWithoutSummary(ctx)
		require.NoError(t, err)
		require.Equal(t, 4, n)
	}
	_, err = pool.Exec(ctx, `UPDATE facts SET invalid_at = now(), expired_at = now(), superseded_by = id WHERE id = $1`, fifth.ID)
	require.NoError(t, err)
	n, err := s.CountFactsWithoutSummary(ctx)
	require.NoError(t, err)
	require.Equal(t, 3, n, "only current facts count")
}

// There are two statements that decide what a caller may see. They must agree.
func TestScopeFilters_Agree(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	r := randomFacts{rand.New(rand.NewPCG(7, 7))} //nolint:gosec // repeatable on purpose
	var facts []testFact
	for range 40 {
		facts = append(facts, r.fact(r.some(someScopes, 3)...))
	}
	insertFacts(t, s, pool, facts...)
	_, err := pool.Exec(ctx, `DELETE FROM fact_scopes WHERE fact_id = $1`, facts[0].id)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `UPDATE facts SET invalid_at = now(), expired_at = now(), superseded_by = id WHERE id = $1`, facts[1].id)
	require.NoError(t, err)
	seen := 0
	for range 20 {
		grants := r.some(someScopes, 4)
		rows, err := s.permittedFacts(ctx, s.q, grants)
		require.NoError(t, err)
		permitted := map[string]bool{}
		for _, row := range rows {
			permitted[row.ID] = true
		}
		seen += len(rows)
		for i, f := range facts {
			want := i > 1 && covered(f.scopes, fullDepth(grants))
			require.Equal(t, want, permitted[f.id], "%v with %v", f.scopes, grants)
			one, err := s.factVisibleToScopes(ctx, f.id, grants)
			require.NoError(t, err)
			require.Equal(t, want, one, "%v with %v", f.scopes, grants)
		}
	}
	require.Positive(t, seen)
}

// Approvals and searches at the same time. Run it with -race where that works.
func TestSearch_WhileFactsAreApproved(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	granted := fullDepth([]string{"home"})
	done := make(chan error, 2)
	go func() {
		var last *string
		for i := range 30 {
			d, _, err := s.ProposeDiff(ctx, "agent", fmt.Sprintf("number %d is the latest", i), []string{"home"}, unitVector(i), last, granted)
			if err != nil {
				done <- err
				return
			}
			f, err := s.CommitDiff(ctx, d.ID, "someone", unitVector(i), "")
			if err != nil {
				done <- err
				return
			}
			last = &f.ID
		}
		done <- nil
	}()
	go func() {
		for range 100 {
			facts, err := s.SearchFacts(ctx, "latest", unitVector(1), granted, 10)
			if err != nil || len(facts) > 1 {
				done <- fmt.Errorf("%d current facts, error %w", len(facts), err)
				return
			}
		}
		done <- nil
	}()
	require.NoError(t, <-done)
	require.NoError(t, <-done)
}
