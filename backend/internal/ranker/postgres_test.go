package ranker

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/abradner/chuvar/backend/internal/db"
)

// The words come out as in the full-text search of Postgres, which did this job before. It only reads from Postgres, and needs no tables.
func TestEachWord_AsInPostgres(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx := context.Background()
	address, err := db.ParseAddress(url)
	require.NoError(t, err)
	conn, err := pgx.Connect(ctx, address.String())
	require.NoError(t, err)
	defer conn.Close(ctx) //nolint:errcheck // nothing was changed

	list := strings.Fields(`coffee coffees generously communication communities arsenal generic skis skies dying lying tying idly gently ugly early only
		singly sky news howe atlas cosmos bias andes added adding addedly egged egging erred erring ebbing offing adds inning outing canning herring earring proceed exceed succeed happy happily happier happiest
		running runs ran runner easily relational conditional rational valence digitizer conformably radically differently vileness analogously
		vietnamization predication operator feudalism decisiveness hopefulness callousness formality sensitivity sensibility triplicate formative
		formalize electricity electrical hopeful goodness revival allowance inference airliner gyroscopic adjustable defensible irritant
		replacement adjustment dependent adoption homologous communism activate angularity effective bowdlerize probate rate cease controlling
		rolling falling hopping hoping tanned tan hissing fizzed failing filing sized agreed feed plastered bled motoring sing caresses ponies ties
		caress cats gaps gas this kiwis yes say boy enjoy cry by youth yellow toy beyond employer trying flies died mules denied owned humbly meeting
		stating itemization sensational traditional reference colonizer plotted knives wolves wives allergies allergic penicillin engineering
		engineers marathon travelling traveller favourite studies studied studying Noémie café cafés résumés naïvely größer B12 264 15th x2y`)
	for w := range stopWords {
		list = append(list, w)
	}
	for _, w := range list {
		// The words of a text that to_tsvector keeps, in alphabetical order, each once.
		var want []string
		require.NoError(t, conn.QueryRow(ctx, `SELECT coalesce(array_agg(lexeme), '{}') FROM unnest(to_tsvector('english', $1))`, w).Scan(&want))
		require.Equal(t, want, words(w), "%q", w)
	}

	if path := os.Getenv("CHUVAR_TEST_WORDS"); path != "" { // any list, one word per line
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		all := strings.Fields(string(raw))
		rows, err := conn.Query(ctx, `SELECT w, (SELECT coalesce(array_agg(lexeme), '{}') FROM unnest(to_tsvector('english', w))) FROM unnest($1::text[]) w`, all)
		require.NoError(t, err)
		different := 0
		for rows.Next() {
			var w string
			var want []string
			require.NoError(t, rows.Scan(&w, &want))
			if got := words(w); strings.Join(got, " ") != strings.Join(want, " ") {
				if different++; different <= 40 {
					t.Logf("%q: %v, in Postgres %v", w, got, want)
				}
			}
		}
		require.NoError(t, rows.Err())
		t.Logf("%d of %d words are different", different, len(all))
	}
}
