package store

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"runtime"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/pgvector/pgvector-go"
	"github.com/stretchr/testify/require"
)

// The size that search is planned for. Run it on its own, with CHUVAR_TEST_SCALE=1 and -v: it takes minutes, and its result is what it logs.
// The time that the processor worked says more than the clock if the machine is busy with other things.
func TestScale_HundredThousandFacts(t *testing.T) {
	if os.Getenv("CHUVAR_TEST_SCALE") == "" {
		t.Skip("CHUVAR_TEST_SCALE is not set")
	}
	s, pool := testStore(t)
	ctx := context.Background()
	const n, narrow = 100_000, 1000
	r := randomFacts{rand.New(rand.NewPCG(9, 9))} //nolint:gosec // repeatable on purpose
	page := make([]testFact, 0, 1000)
	for i := range n {
		sc := "home.kitchen"
		if i%(n/narrow) == 0 {
			sc = "work"
		}
		f := newTestFact(fmt.Sprintf("The user told %s about %s on day %d and %s about it since then", someWords[i%len(someWords)], r.sentence(), i%400, r.sentence()),
			r.sentence(), r.vector(), sc)
		if page = append(page, f); len(page) == cap(page) {
			insertFacts(t, s, pool, page...)
			page = page[:0]
		}
	}
	_, err := pool.Exec(ctx, `ANALYZE facts; ANALYZE fact_scopes`)
	require.NoError(t, err)

	measure := func(name string, times int, do func()) {
		t.Helper()
		took := make([]time.Duration, times)
		before := processorTime()
		for i := range took {
			start := time.Now()
			do()
			took[i] = time.Since(start)
		}
		worked := (processorTime() - before) / time.Duration(times)
		slices.Sort(took)
		t.Logf("%-45s fastest %v, median %v, processor time of this process %v", name,
			took[0].Round(time.Millisecond/10), took[times/2].Round(time.Millisecond/10), worked.Round(time.Millisecond/10))
	}
	memory := func() uint64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	s = restarted(s)
	before := memory()
	measure("load", 1, func() {
		report, err := s.LoadFacts(ctx)
		require.NoError(t, err)
		require.Equal(t, n, report.Held)
	})
	t.Logf("memory: %d MB", (memory()-before)>>20)

	all, some := fullDepth([]string{"home", "work"}), fullDepth([]string{"work"})
	query := r.vector()
	measure("search, all facts permitted", 15, func() { require.Len(t, search(t, s, "coffee garden", query, all), 100) })
	measure("search, 1,000 facts permitted", 15, func() { require.Len(t, search(t, s, "coffee garden", query, some), 100) })
	measure("of that in Postgres, all facts permitted", 15, func() {
		_, err := s.permittedFacts(ctx, s.q, []string{"home", "work"})
		require.NoError(t, err)
	})
	measure("of that in Postgres, 1,000 facts permitted", 15, func() {
		_, err := s.permittedFacts(ctx, s.q, []string{"work"})
		require.NoError(t, err)
	})
	vector := pgvector.NewVector(query)
	measure("the SQL ranking before, all facts", 5, func() {
		rows, err := pool.Query(ctx, sqlRanking+` LIMIT 100`, "coffee garden", &vector)
		require.NoError(t, err)
		rows.Close()
		require.NoError(t, rows.Err())
	})
	measure("duplicate check of a proposal", 15, func() {
		_, _, _, err := s.findDedupeCandidate(ctx, "something new", query, all)
		require.NoError(t, err)
	})
	i := 0
	measure("approve 20 proposals", 3, func() {
		var diffs []DiffToCommit
		for range 20 {
			i++
			d, _, err := s.ProposeDiff(ctx, "agent", fmt.Sprint("new fact ", i), []string{"work"}, nil, nil, nil)
			require.NoError(t, err)
			diffs = append(diffs, DiffToCommit{ID: d.ID})
		}
		_, err := s.CommitDiffs(ctx, diffs, "someone")
		require.NoError(t, err)
	})
	without, err := s.CountFactsWithoutSummary(ctx)
	require.NoError(t, err)
	t.Logf("facts without a summary: %d", without)
}

func processorTime() time.Duration {
	var u syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &u) != nil {
		return 0
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}
