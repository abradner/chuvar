package ranker

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const testDim = 8

// noFetch is for tests in which every fact is held already.
func noFetch(_ context.Context, ids []string) ([]Fact, error) {
	return nil, fmt.Errorf("unexpected fetch of %v", ids)
}

func holding(t testing.TB, facts ...Fact) *Ranker {
	t.Helper()
	r := New(testDim)
	for _, f := range facts {
		require.NoError(t, r.Add(f))
	}
	return r
}

func all(ids ...string) []Given {
	out := make([]Given, len(ids))
	for i, id := range ids {
		out[i].ID = id
	}
	return out
}

func rank(t testing.TB, r *Ranker, query string, embedding []float32, given []Given) []string {
	t.Helper()
	hits, err := r.Rank(context.Background(), query, embedding, given, 1000, noFetch)
	require.NoError(t, err)
	out := []string{}
	for _, h := range hits {
		out = append(out, given[h.At].ID)
	}
	return out
}

func axis(i int) []float32 {
	v := make([]float32, testDim)
	v[i] = 1
	return v
}

func words(s string) []string {
	out := []string{}
	eachWord(s, func(w string) { out = append(out, w) })
	return out
}

func TestEachWord(t *testing.T) {
	for in, want := range map[string][]string{
		"The user's favourite coffees, obviously": {"user", "favourit", "coffe", "obvious"},
		"the and of":               {},
		"":                         {},
		"flat-white":               {"flat", "white"},
		"room B12 and 2027":        {"room", "b12", "2027"},
		"a\xff\xfeb coffee\xc3":    {"b", "coffe"},
		"cof\u200bfee":             {"coffe"},
		"cafe\u0301":               {"cafe\u0301"},
		"\u0301\u200b":             {},
		"КОФЕ 咖啡":                  {"кофе", "咖啡"},
		"\ufffd":                   {},
		"generously communicating": {"generous", "communic"},
	} {
		require.Equal(t, want, words(in), "%q", in)
	}
}

func TestOddInputIsFastAndDoesNotPanic(t *testing.T) {
	const size = 10 << 20
	for name, s := range map[string]string{
		"one long word":          strings.Repeat("a", size),
		"one long word of y":     strings.Repeat("y", size),
		"zero-width characters":  strings.Repeat("\u200b", size/3),
		"accents only":           strings.Repeat("\u0301", size/2),
		"a letter, then accents": "a" + strings.Repeat("\u0301", size/2),
		"invalid bytes":          strings.Repeat("\xff", size),
		"cut characters":         strings.Repeat("a\xc3", size/2),
		"apostrophes":            strings.Repeat("'", size),
		"NUL":                    strings.Repeat("\x00", size),
	} {
		start := time.Now()
		r := holding(t, Fact{ID: "odd", Content: s, Summary: s, Embedding: axis(0)}, Fact{ID: "tea", Content: "tea"})
		require.Equal(t, []string{"tea"}, rank(t, r, "tea", nil, all("odd", "tea")), name)
		rank(t, r, s, axis(0), all("odd", "tea"))
		require.Less(t, time.Since(start), time.Minute, name)
	}
}

func TestStemmerMayPanic(t *testing.T) {
	require.Equal(t, "word", orItself(func(string) string { panic("no") }, "word"))
	require.Equal(t, "run", orItself(snowball, "running"))
}

func FuzzEachWord(f *testing.F) {
	for _, s := range []string{"", "skis", "ying's", "'''", "yyyy", "é\u0301y", "\xff\x00", "arsenal communes generally", "ied ies sses"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		eachWord(s, func(w string) {
			if w == "" {
				t.Errorf("an empty word in %q", s)
			}
		})
	})
}

func TestRank_RareWordsAndShortTextsComeFirst(t *testing.T) {
	r := holding(t,
		Fact{ID: "1", Content: "coffee"},
		Fact{ID: "2", Content: "coffee and a long story about many other unrelated things"},
		Fact{ID: "3", Content: "coffee coffee coffee"},
		Fact{ID: "4", Content: "tea"},
	)
	require.Equal(t, []string{"3", "1", "2"}, rank(t, r, "coffee", nil, all("1", "2", "3", "4")))
	require.Equal(t, []string{"2"}, rank(t, r, "coffee story", nil, all("1", "2", "3", "4")), "every word of the query has to be there")
	require.Empty(t, rank(t, r, "the", nil, all("1", "2", "3", "4")), "a stop word finds nothing")
	require.Empty(t, rank(t, r, "coffee", nil, nil))
}

func TestRank_FusesBothRankings(t *testing.T) {
	near, far := axis(0), axis(1)
	near[1] = 0.1
	r := holding(t,
		Fact{ID: "a", Content: "tea", Embedding: axis(0)},
		Fact{ID: "b", Content: "coffee", Embedding: near},
		Fact{ID: "c", Content: "coffee in the morning", Embedding: far},
		Fact{ID: "d", Content: "coffee without a vector of its own"},
		Fact{ID: "e", Content: "neither"},
	)
	// b: words 1st, meaning 2nd. c: 2nd and 3rd. a: meaning 1st. d: words 3rd.
	require.Equal(t, []string{"b", "c", "a", "d"}, rank(t, r, "coffee", axis(0), all("a", "b", "c", "d", "e")))
	hits, err := r.Rank(context.Background(), "coffee", axis(0), all("a", "b", "c"), 1, noFetch)
	require.NoError(t, err)
	require.Equal(t, []Hit{{At: 1, Text: "coffee"}}, hits)
}

func TestRank_TiesDoNotDependOnTheOrderGiven(t *testing.T) {
	r := holding(t, Fact{ID: "1", Content: "red"}, Fact{ID: "2", Content: "red"}, Fact{ID: "3", Content: "red"})
	for _, given := range [][]Given{all("1", "2", "3"), all("2", "3", "1"), all("3", "1", "2")} {
		require.Equal(t, []string{"3", "2", "1"}, rank(t, r, "red", nil, given))
	}
}

func TestRank_SummaryOnly(t *testing.T) {
	r := holding(t,
		Fact{ID: "1", Content: "allergic to penicillin", Summary: "a medical fact", Embedding: axis(0)},
		Fact{ID: "2", Content: "allergic to penicillin too", Embedding: axis(0)},
		Fact{ID: "3", Content: "a medical appointment", Embedding: axis(1)},
	)
	given := []Given{{ID: "1", SummaryOnly: true}, {ID: "2", SummaryOnly: true}, {ID: "3"}}
	require.Empty(t, rank(t, r, "penicillin", nil, given))
	require.Equal(t, []string{"3"}, rank(t, r, "penicillin", axis(0), given), "an embedding doesn't find a summary")
	hits, err := r.Rank(context.Background(), "medical", nil, given, 10, noFetch)
	require.NoError(t, err)
	require.ElementsMatch(t, []Hit{{At: 0, Text: "a medical fact"}, {At: 2, Text: "a medical appointment"}}, hits)
}

// Facts that are held but not given, and content that the caller sees only as a
// summary, must make no difference: not to the result, not to the order.
func TestRank_OnlyWhatIsGivenCounts(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // repeatable on purpose
	vocabulary := strings.Fields("red green blue tea coffee milk train plane house garden running walked easily")
	sentence := func() string {
		out := make([]string, 1+rng.IntN(8))
		for i := range out {
			out[i] = vocabulary[rng.IntN(len(vocabulary))]
		}
		return strings.Join(out, " ")
	}
	vector := func() []float32 {
		v := make([]float32, testDim)
		for i := range v {
			v[i] = rng.Float32() - 0.5
		}
		return v
	}
	for range 300 {
		r := New(testDim)
		var given []Given
		var ids []string
		for i := range 12 {
			f := Fact{ID: fmt.Sprint("given-", i), Content: sentence(), Embedding: vector()}
			if rng.IntN(3) > 0 {
				f.Summary = sentence()
			}
			require.NoError(t, r.Add(f))
			given = append(given, Given{ID: f.ID, SummaryOnly: rng.IntN(2) == 0})
			ids = append(ids, f.ID)
		}
		query, embedding := vocabulary[rng.IntN(len(vocabulary))], vector()
		ask := func() any {
			ranked, err := r.Rank(context.Background(), query, embedding, given, 50, noFetch)
			require.NoError(t, err)
			nearest, ok, err := r.Nearest(context.Background(), query, embedding, ids, noFetch)
			require.NoError(t, err)
			return []any{ranked, nearest, ok}
		}
		before := ask()
		for i := range 30 {
			require.NoError(t, r.Add(Fact{ID: fmt.Sprint("other-", i), Content: query + " " + sentence(), Summary: query, Embedding: embedding}))
		}
		require.Equal(t, before, ask())

		ranked := func() []Hit {
			hits, err := r.Rank(context.Background(), query, embedding, given, 50, noFetch)
			require.NoError(t, err)
			return hits
		}
		hits := ranked()
		for _, g := range given {
			if g.SummaryOnly {
				f := r.facts[g.ID]
				require.NoError(t, r.Add(Fact{ID: g.ID, Content: query + " " + sentence(), Summary: f.summary, Embedding: embedding}))
			}
		}
		require.Equal(t, hits, ranked())
	}
}

// A fact that the caller can't find must not count either: it would change how long a text is on average, and how rare a word is.
func TestRank_AFactWithoutASummaryDoesNotCount(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 6)) //nolint:gosec // repeatable on purpose
	vocabulary := strings.Fields("red green blue tea coffee milk train plane")
	for range 300 {
		r := New(testDim)
		var given []Given
		for i := range 8 {
			out := []string{"tea", "milk"}
			for range rng.IntN(12) {
				out = append(out, vocabulary[rng.IntN(len(vocabulary))])
			}
			id := fmt.Sprint("found-", i)
			require.NoError(t, r.Add(Fact{ID: id, Content: "x", Summary: strings.Join(out, " ")}))
			given = append(given, Given{ID: id, SummaryOnly: true})
		}
		before := rank(t, r, "tea milk", nil, given)
		require.Len(t, before, 8)
		for i := range 30 {
			id := fmt.Sprint("without-", i)
			require.NoError(t, r.Add(Fact{ID: id, Content: "tea milk"}))
			given = append(given, Given{ID: id, SummaryOnly: true})
		}
		require.Equal(t, before, rank(t, r, "tea milk", nil, given))
	}
}

func TestGet_FetchesWhatIsNotHeld(t *testing.T) {
	r := holding(t, Fact{ID: "1", Content: "tea one"})
	asked := 0
	fetch := func(_ context.Context, ids []string) ([]Fact, error) {
		asked++
		require.Equal(t, []string{"2"}, ids)
		return []Fact{{ID: "2", Content: "tea two"}}, nil
	}
	for range 2 {
		hits, err := r.Rank(context.Background(), "tea", nil, all("1", "2"), 10, fetch)
		require.NoError(t, err)
		require.Len(t, hits, 2)
	}
	require.Equal(t, 1, asked, "the second time it is held")

	broken := errors.New("broken")
	_, err := r.Rank(context.Background(), "tea", nil, all("1", "3"), 10, func(context.Context, []string) ([]Fact, error) { return nil, broken })
	require.ErrorIs(t, err, broken)
	_, err = r.Rank(context.Background(), "tea", nil, all("1", "3"), 10, func(context.Context, []string) ([]Fact, error) { return nil, nil })
	require.ErrorContains(t, err, "fact 3 could not be fetched")
	_, _, err = r.Nearest(context.Background(), "tea", axis(0), []string{"3"}, func(context.Context, []string) ([]Fact, error) { return nil, nil })
	require.Error(t, err)
}

func TestNearest(t *testing.T) {
	near := axis(0)
	near[1] = 0.1
	r := holding(t,
		Fact{ID: "1", Content: "same direction", Embedding: axis(0)},
		Fact{ID: "2", Content: "the same text", Embedding: axis(0)},
		Fact{ID: "3", Content: "same direction too", Embedding: axis(0)},
		Fact{ID: "4", Content: "close", Embedding: near},
		Fact{ID: "5", Content: "no vector"},
	)
	find := func(content string, ids ...string) (Match, bool) {
		m, ok, err := r.Nearest(context.Background(), content, axis(0), ids, noFetch)
		require.NoError(t, err)
		return m, ok
	}
	m, ok := find("the same text", "1", "2", "3", "4", "5")
	require.True(t, ok)
	require.Equal(t, Match{At: 1, SameContent: true}, m)
	m, _ = find("something else", "1", "3", "4")
	require.Equal(t, Match{At: 1}, m, "the newer of two")
	m, _ = find("close", "4")
	require.InDelta(t, 0.005, m.Distance, 0.001)
	_, ok = find("no vector", "5")
	require.False(t, ok)
	_, ok = find("nothing")
	require.False(t, ok)
}

func TestAnyWithContent_HoldsNothingItFetched(t *testing.T) {
	r := holding(t, Fact{ID: "1", Content: "one"})
	fetch := func(_ context.Context, ids []string) ([]Fact, error) {
		return []Fact{{ID: ids[0], Content: "two"}}, nil
	}
	for content, want := range map[string]bool{"one": true, "two": true, "three": false, "One": false} {
		got, err := r.AnyWithContent(context.Background(), content, []string{"1", "2"}, fetch)
		require.NoError(t, err)
		require.Equal(t, want, got, content)
	}
	require.Equal(t, 1, r.Len())
	_, err := r.AnyWithContent(context.Background(), "x", []string{"1", "2"}, func(context.Context, []string) ([]Fact, error) { return nil, nil })
	require.Error(t, err, "a fact that can't be read must not pass for a different one")
}

func TestWrongEmbeddingsAreRefusedWithoutQuotingAnything(t *testing.T) {
	r := New(testDim)
	nan := axis(0)
	nan[3] = float32(0) / (nan[1]) // 0/0
	for _, v := range [][]float32{{1, 2, 3}, nan} {
		err := r.Add(Fact{ID: "the-id", Content: "secret content", Summary: "secret summary", Embedding: v})
		require.ErrorContains(t, err, "the-id")
		require.NotContains(t, err.Error(), "secret")
		_, err = r.Rank(context.Background(), "secret query", v, nil, 10, noFetch)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "secret")
	}
	require.Zero(t, r.Len())
}

func TestProduct(t *testing.T) {
	for n := range 11 {
		a, b := make([]float32, n), make([]float32, n)
		want := float32(0)
		for i := range n {
			a[i], b[i] = float32(i+1), float32(2*i-3)
			want += a[i] * b[i]
		}
		require.Equal(t, want, product(a, b))
	}
}

// The amount of work must not grow with the facts that are held but not given.
func BenchmarkRank(b *testing.B) {
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // repeatable on purpose
	build := func(n int) (*Ranker, []Given) {
		r := New(384)
		var given []Given
		for i := range n {
			v := make([]float32, 384)
			for j := range v {
				v[j] = rng.Float32() - 0.5
			}
			id := fmt.Sprintf("%036d", i)
			if err := r.Add(Fact{ID: id, Content: fmt.Sprintf("fact %d says that word%d goes with word%d in the morning", i, i%100, i%77), Embedding: v}); err != nil {
				b.Fatal(err)
			}
			given = append(given, Given{ID: id})
		}
		return r, given
	}
	query := slices.Repeat([]float32{0.5, -0.5}, 192)
	for _, held := range []int{1000, 100_000} {
		r, given := build(held)
		for _, n := range slices.Compact([]int{1000, held}) {
			b.Run(fmt.Sprintf("held=%d/given=%d", held, n), func(b *testing.B) {
				for b.Loop() {
					if _, err := r.Rank(context.Background(), "word7 morning", query, given[:n], 20, noFetch); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
