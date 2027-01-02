package store

import (
	"context"
	"math"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pgvector/pgvector-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sqlRanking is the ranking that ran in Postgres until January 2027, over the readable columns, without its scope filter: here every fact is
// permitted. It is only here to compare with. It has to go when the readable columns do.
const sqlRanking = `
WITH keyword_ranked AS (
    SELECT f.id, ts_rank(f.content_tsv, plainto_tsquery('english', $1)) AS score,
           row_number() OVER (ORDER BY ts_rank(f.content_tsv, plainto_tsquery('english', $1)) DESC) AS rank
    FROM facts f WHERE f.content_tsv @@ plainto_tsquery('english', $1)
), vector_ranked AS (
    SELECT f.id, row_number() OVER (ORDER BY f.embedding <=> $2::vector) AS rank
    FROM facts f WHERE f.embedding IS NOT NULL AND $2::vector IS NOT NULL
)
SELECT f.content, coalesce(k.score, 0)
FROM facts f LEFT JOIN keyword_ranked k ON k.id = f.id LEFT JOIN vector_ranked v ON v.id = f.id
WHERE k.id IS NOT NULL OR v.id IS NOT NULL
ORDER BY coalesce(1.0 / (60 + k.rank), 0) + coalesce(1.0 / (60 + v.rank), 0) DESC`

// searchInSQL also returns the score of the words, by content. Postgres puts facts with equal scores in any order.
func searchInSQL(t *testing.T, pool *pgxpool.Pool, query string, embedding []float32) ([]string, map[string]float32) {
	t.Helper()
	var vector *pgvector.Vector
	if embedding != nil {
		v := pgvector.NewVector(embedding)
		vector = &v
	}
	rows, err := pool.Query(context.Background(), sqlRanking, query, vector)
	require.NoError(t, err)
	defer rows.Close()
	found, scores := []string{}, map[string]float32{}
	for rows.Next() {
		var content string
		var score float32
		require.NoError(t, rows.Scan(&content, &score))
		found = append(found, content)
		scores[content] = score
	}
	require.NoError(t, rows.Err())
	return found, scores
}

var comparedFacts = []string{
	"The user's favourite coffee is a flat white.",
	"Coffee after 3pm keeps the user awake, so coffee is for the morning.",
	"Buys coffee beans from the roaster near the station, and grinds the coffee at home on Sundays before the week starts",
	"Prefers tea when travelling",
	"Is allergic to penicillin",
	"Was allergic to cats as a child, but is not any more",
	"Runs every morning along the river; running helps with sleep",
	"Ran the Melbourne marathon in 2024",
	"Lives in Melbourne, Australia",
	"Works as a software engineer on distributed systems",
	"The sister is called Noémie and lives in Lyon",
	"Has two children: Ada (7) and Max (4)",
	"Plans to move house in March 2027",
	"The house has a garden with apple trees",
	"Generally communicates by e-mail, not by phone",
	"Studies German; studied French at school",
	"The happiest memory is hiking the Overland Track",
	"Hikes in the mountains, happily, whatever the weather",
	"Doesn't eat meat, and hasn't since 2015",
	"The project's deadline is the 15th of April",
	"Drives an old car, but drives rarely: the car is for the mountains and the mountains are far",
	"Rents a car in the mountains",
}

// Every difference in order, and why there is one. In all other queries the order is the same, apart from facts that Postgres scores alike
// and so puts in any order. They are all of one kind: ts_rank counts how often a word is in the fact, and BM25 sets that against the length
// of the fact too.
var orderDiffers = map[string]string{
	"coffee":        "the fact about the roaster has the word twice, but is four times as long as the one about the flat white",
	"Coffee":        "as for coffee",
	"car":           "the fact about the old car has the word twice, but is several times as long as the one about renting a car",
	"mountains":     "the same two facts as for car",
	"car mountains": "the same two facts as for car",
}

func TestSearch_FindsWhatTheSQLRankingFound(t *testing.T) {
	s, pool := testStore(t)
	r := randomFacts{rand.New(rand.NewPCG(3, 3))} //nolint:gosec // repeatable on purpose
	var facts []testFact
	for _, content := range comparedFacts {
		facts = append(facts, newTestFact(content, "", r.vector(), "home"))
	}
	insertFacts(t, s, pool, facts...)
	queries := []string{
		"coffee", "coffee morning", "morning", "flat white", "allergic", "penicillin allergic", "run", "running", "mountains", "car mountains",
		"mountains drives", "car", "Melbourne", "live in Melbourne", "studied", "happy", "house", "house garden", "2027", "user", "user's coffee",
		"Noémie", "e-mail", "the", "", "zebra", "coffee zebra", "children Ada 7", "15th of April", "does not eat meat",
	}
	// And every word as it is written in one of the facts.
	for _, content := range comparedFacts {
		for _, w := range strings.Fields(content) {
			queries = append(queries, strings.Trim(w, ".,;:()"))
		}
	}
	for _, depth := range []string{"facts", "full"} {
		granted := []GrantedScope{{Scope: "home", Depth: depth}}
		for _, q := range queries {
			want, score := searchInSQL(t, pool, q, nil)
			got := contents(search(t, s, q, nil, granted))
			require.ElementsMatch(t, want, got, "%q", q)
			var differences []string
			for i, above := range got {
				for _, below := range got[i+1:] {
					if score[below] > score[above] {
						differences = append(differences, above+" | is now above | "+below)
					}
				}
			}
			if _, listed := orderDiffers[q]; listed {
				require.NotEmpty(t, differences, "%q is listed as different, and is not", q)
			} else {
				assert.Empty(t, differences, "%q: this difference is not listed", q)
			}

			embedding := r.vector()
			want, _ = searchInSQL(t, pool, q, embedding)
			got = contents(search(t, s, q, embedding, granted))
			require.ElementsMatch(t, want, got, "%q with an embedding", q)
			if len(score) == 0 { // only the embedding ranks
				for i := range want {
					// Two facts can swap if they are equally near, up to rounding.
					require.InDelta(t, similarity(facts, want[i], embedding), similarity(facts, got[i], embedding), 1e-6, "%q with an embedding, place %d", q, i)
				}
			}
		}
	}
}

// similarity is the cosine of a fact's embedding and another one, without the rounding of 32-bit numbers.
func similarity(facts []testFact, content string, other []float32) float64 {
	var dot, a, b float64
	for _, f := range facts {
		if f.content != content {
			continue
		}
		for i, x := range f.embedding {
			y := float64(other[i])
			dot, a, b = dot+float64(x)*y, a+float64(x)*float64(x), b+y*y
		}
	}
	return dot / math.Sqrt(a*b)
}

// Postgres knows addresses, host names and words with hyphens as units. The ranker splits at everything that is no letter or digit. So it finds
// more, and with all of it written as in the fact, the same.
func TestSearch_SplitsSomeWordsThatPostgresKeeps(t *testing.T) {
	s, pool := testStore(t)
	mail, drink, host, path := "Write to alex@example.com", "A flat white", "The printer is nas.home.arpa", "The notes are in /srv/notes/2027"
	for _, content := range []string{mail, drink, host, path} {
		insertFacts(t, s, pool, newTestFact(content, "", nil, "home"))
	}
	for query, want := range map[string]struct{ sql, now []string }{
		"alex@example.com": {[]string{mail}, []string{mail}},
		"alex":             {nil, []string{mail}},
		"flat-white":       {nil, []string{drink}},
		"nas.home.arpa":    {[]string{host}, []string{host}},
		"arpa":             {nil, []string{host}},
		"/srv/notes/2027":  {[]string{path}, []string{path}},
		"srv":              {nil, []string{path}},
	} {
		sql, _ := searchInSQL(t, pool, query, nil)
		require.ElementsMatch(t, want.sql, sql, "%q in SQL", query)
		require.ElementsMatch(t, want.now, contents(search(t, s, query, nil, fullDepth([]string{"home"}))), "%q", query)
	}
}
