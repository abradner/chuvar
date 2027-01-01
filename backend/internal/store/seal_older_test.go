package store

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/abradner/chuvar/backend/internal/custody"
)

const allSealedColumns = `'{content_enc,summary_enc,embedding_enc,justification_enc}'::text[]`

// addRows writes n proposals, facts and requests of varied shape, half of them
// without a summary or an embedding.
func addRows(t *testing.T, s *Store, n int) {
	t.Helper()
	ctx := context.Background()
	scopes := []string{"home"}
	for i := range n {
		var emb []float32
		summary := ""
		if i%2 == 0 {
			emb = unitVector(i)
			emb[7], emb[8] = float32(math.Copysign(0, -1)), 1e-42 // exact bits have to survive
			summary = fmt.Sprintf("summary %d", i)
		}
		diff, _, err := s.ProposeDiff(ctx, "agent", fmt.Sprintf("  fact %d é e\u0301 🗝\n", i), scopes, nil, nil, nil)
		require.NoError(t, err)
		_, err = s.CommitDiff(ctx, diff.ID, "reviewer", emb, summary)
		require.NoError(t, err)
		_, err = s.RequestGrant(ctx, "agent", scopes, "", "facts", nil, []string{"", "because"}[i%2])
		require.NoError(t, err)
	}
}

// unseal makes every row look as if an older version had written it.
func unseal(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	_, err := pool.Exec(context.Background(), `
		UPDATE facts SET content_enc = NULL, summary_enc = NULL, embedding_enc = NULL;
		UPDATE staged_diffs SET content_enc = NULL;
		UPDATE grant_requests SET justification_enc = NULL`)
	require.NoError(t, err)
}

// rowsAsText returns every row of the three tables, without its sealed columns
// or with those alone.
func rowsAsText(t *testing.T, pool *pgxpool.Pool, sealed bool) []string {
	t.Helper()
	columns := `to_jsonb(t) - ` + allSealedColumns
	if sealed {
		columns = `jsonb_build_array(t.id, to_jsonb(t)->'content_enc', to_jsonb(t)->'summary_enc', to_jsonb(t)->'embedding_enc', to_jsonb(t)->'justification_enc')`
	}
	var out []string
	for _, table := range []string{"facts", "staged_diffs", "grant_requests"} {
		rows, err := pool.Query(context.Background(), `SELECT (`+columns+`)::text FROM `+table+` t ORDER BY id`)
		require.NoError(t, err)
		for rows.Next() {
			var row string
			require.NoError(t, rows.Scan(&row))
			out = append(out, row)
		}
		require.NoError(t, rows.Err())
	}
	return out
}

func unsealedRows(t *testing.T, pool *pgxpool.Pool) (n int) {
	t.Helper()
	require.NoError(t, pool.QueryRow(context.Background(), `SELECT
		(SELECT count(*) FROM facts WHERE content_enc IS NULL) +
		(SELECT count(*) FROM staged_diffs WHERE content_enc IS NULL) +
		(SELECT count(*) FROM grant_requests WHERE justification_enc IS NULL)`).Scan(&n))
	return n
}

func TestSealOlderRows_SealsEverythingAndTouchesNothingElse(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	addRows(t, s, 7)
	unseal(t, pool)
	before := rowsAsText(t, pool, false)
	require.Len(t, before, 21)

	report, err := s.sealOlderRows(ctx, 3)
	require.NoError(t, err)
	require.Equal(t, SealReport{Sealed: 21, Checked: 21}, report)
	require.Equal(t, before, rowsAsText(t, pool, false), "a readable column changed")
	require.Zero(t, unsealedRows(t, pool))

	sealed := rowsAsText(t, pool, true)
	report, err = s.sealOlderRows(ctx, 3)
	require.NoError(t, err)
	require.Equal(t, SealReport{Sealed: 0, Checked: 21}, report)
	require.Equal(t, sealed, rowsAsText(t, pool, true), "a second run replaced sealed values")
}

// A run that dies keeps the pages it finished, and the next one does the rest.
func TestSealOlderRows_CarriesOnAfterAnInterruption(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	addRows(t, s, 7)
	unseal(t, pool)
	before := rowsAsText(t, pool, false)
	// "fact 5" is the sixth, so it is in the third page of two.
	_, err := pool.Exec(ctx, `
		CREATE FUNCTION test_stop() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'stopped here'; END $$;
		CREATE TRIGGER test_stop BEFORE UPDATE ON facts FOR EACH ROW WHEN (OLD.content LIKE '%fact 5%') EXECUTE FUNCTION test_stop()`)
	require.NoError(t, err)
	drop := func() {
		_, err := pool.Exec(ctx, `DROP FUNCTION IF EXISTS test_stop CASCADE`)
		require.NoError(t, err)
	}
	t.Cleanup(drop)

	report, err := s.sealOlderRows(ctx, 2)
	require.ErrorContains(t, err, "stopped here")
	require.Equal(t, SealReport{Sealed: 4}, report)
	require.Equal(t, 17, unsealedRows(t, pool), "the page that failed was half kept")
	kept := rowsAsText(t, pool, true)[:4]

	drop()
	report, err = s.sealOlderRows(ctx, 2)
	require.NoError(t, err)
	require.Equal(t, SealReport{Sealed: 17, Checked: 21}, report)
	require.Equal(t, kept, rowsAsText(t, pool, true)[:4], "finished rows were sealed again")
	require.Equal(t, before, rowsAsText(t, pool, false))
}

// A tripwire destroys the keys whatever is going on.
func TestSealOlderRows_KeysDestroyedHalfway(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	raw, err := custody.GenerateKey()
	require.NoError(t, err)
	again, err := custody.NewKey(bytes.Clone(raw))
	require.NoError(t, err)
	t.Cleanup(again.Destroy)
	first, err := custody.NewKey(raw)
	require.NoError(t, err)
	keys := Keys{Secrets: s.keys.Secrets, Vault: DataKey{ID: s.keys.Vault.ID, Key: first}}
	next := Keys{Secrets: s.keys.Secrets, Vault: DataKey{ID: s.keys.Vault.ID, Key: again}}
	addRows(t, s, 7)
	unseal(t, pool)
	before := rowsAsText(t, pool, false)

	// The fifth fact is the first of the third page. The keys go while Postgres holds that page up.
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx) //nolint:errcheck // it writes nothing
	_, err = tx.Exec(ctx, `SELECT FROM facts WHERE id = (SELECT id FROM facts ORDER BY id OFFSET 4 LIMIT 1) FOR UPDATE`)
	require.NoError(t, err)
	type result struct {
		report SealReport
		err    error
	}
	done := make(chan result, 1)
	go func() {
		report, err := NewSealed(pool, keys).sealOlderRows(ctx, 2)
		done <- result{report, err}
	}()
	require.Eventually(t, func() bool {
		var waiting bool
		err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock')`).Scan(&waiting)
		return err == nil && waiting
	}, 10*time.Second, 10*time.Millisecond)
	first.Destroy()
	require.NoError(t, tx.Rollback(ctx))
	stopped := <-done
	require.ErrorIs(t, stopped.err, custody.ErrKeyDestroyed)
	require.Equal(t, SealReport{Sealed: 4}, stopped.report)
	require.Equal(t, 17, unsealedRows(t, pool), "the page that failed was half kept")
	kept := rowsAsText(t, pool, true)[:4]

	report, err := NewSealed(pool, next).sealOlderRows(ctx, 2)
	require.NoError(t, err)
	require.Equal(t, SealReport{Sealed: 17, Checked: 21}, report)
	require.Equal(t, kept, rowsAsText(t, pool, true)[:4], "finished rows were sealed again")
	require.Equal(t, before, rowsAsText(t, pool, false))
}

func TestSealOlderRows_FindsEveryCopyThatDoesNotMatch(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	for name, tc := range map[string]struct{ sql, want string }{
		"proposal changed":      {`UPDATE staged_diffs SET content = 'changed'`, "staged_diffs.content_enc of row %s differs"},
		"justification changed": {`UPDATE grant_requests SET justification = 'changed'`, "grant_requests.justification_enc of row %s differs"},
		"fact changed":          {`UPDATE facts SET content = 'changed'`, "facts.content_enc of row %s differs"},
		"summary changed":       {`UPDATE facts SET summary = 'changed'`, "facts.summary_enc of row %s differs"},
		"summary removed":       {`UPDATE facts SET summary = NULL`, "facts.summary_enc of row %s differs"},
		"summary copy removed":  {`UPDATE facts SET summary_enc = NULL`, "facts.summary_enc of row %s is missing"},
		// Sealing it again would replace the two copies that are still there.
		"only the content copy removed": {`UPDATE facts SET content_enc = NULL, summary = 'changed'`, "facts.content_enc of row %s is missing"},
		"embedding changed":             {`UPDATE facts SET embedding = array_fill(0.5, ARRAY[384])::vector`, "facts.embedding_enc of row %s differs"},
		"embedding copy removed":        {`UPDATE facts SET embedding_enc = NULL`, "facts.embedding_enc of row %s is missing"},
		"copy damaged":                  {`UPDATE facts SET content_enc = set_byte(content_enc, 20, get_byte(content_enc, 20) # 1)`, "facts.content_enc of row %s does not open"},
		"copy from another column":      {`UPDATE facts SET content_enc = summary_enc`, "facts.content_enc of row %s does not open"},
		"proposal copy from a fact":     {`UPDATE staged_diffs SET content_enc = (SELECT content_enc FROM facts)`, "staged_diffs.content_enc of row %s does not open"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := pool.Exec(ctx, `TRUNCATE facts, staged_diffs, grant_requests, audit_log CASCADE`)
			require.NoError(t, err)
			addRows(t, s, 1)
			_, err = pool.Exec(ctx, tc.sql)
			require.NoError(t, err)
			before := rowsAsText(t, pool, true)

			_, err = s.SealOlderRows(ctx)
			require.ErrorIs(t, err, ErrSealedCopyWrong)
			table, _, _ := strings.Cut(tc.want, ".")
			var id string
			require.NoError(t, pool.QueryRow(ctx, `SELECT id FROM `+table).Scan(&id))
			count := 1
			if name == "only the content copy removed" {
				count = 2 // the changed summary as well
			}
			require.ErrorContains(t, err, fmt.Sprintf("%d wrong, starting with: "+tc.want, count, id))
			require.NotContains(t, err.Error(), "changed", "quoted the content")
			require.Equal(t, before, rowsAsText(t, pool, true), "replaced a sealed value")
		})
	}
}

// Rows sealed under a key that is gone: an apiserver that was still running while
// the vault was started again leaves these.
func TestSealOlderRows_CountsAllButShowsFew(t *testing.T) {
	old, pool := testStore(t)
	addRows(t, old, 3)
	keys := testKeys(t)
	registerKeys(t, pool, keys)
	_, err := NewSealed(pool, keys).SealOlderRows(context.Background())
	require.ErrorIs(t, err, ErrSealedCopyWrong)
	require.ErrorContains(t, err, "13 wrong") // 3 facts with 2 summaries and 2 embeddings, 3 proposals, 3 requests
	require.Less(t, len(err.Error()), 700)
}

// Two apiservers starting together get in each other's way but do no harm.
func TestSealOlderRows_TwoAtOnce(t *testing.T) {
	s, pool := testStore(t)
	addRows(t, s, 12)
	unseal(t, pool)
	before := rowsAsText(t, pool, false)
	var reports [2]SealReport
	var errs [2]error
	var wg sync.WaitGroup
	for i := range reports {
		wg.Go(func() { reports[i], errs[i] = s.sealOlderRows(context.Background(), 2) })
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil { // the other one had not finished sealing yet
			require.ErrorIs(t, err, ErrSealedCopyWrong)
			require.ErrorContains(t, err, "is missing")
		}
	}
	require.Equal(t, 36, reports[0].Sealed+reports[1].Sealed)
	require.Equal(t, before, rowsAsText(t, pool, false))
	report, err := s.SealOlderRows(context.Background())
	require.NoError(t, err)
	require.Equal(t, SealReport{Checked: 36}, report)
}

// An empty value still needs a copy, except where having none is normal.
func TestCheckCopy_MissingCopyOfAnEmptyValue(t *testing.T) {
	s := NewSealed(nil, testKeys(t))
	require.ErrorContains(t, s.checkCopy(sealedJustification, "x", nil, nil, false), "is missing")
	require.NoError(t, s.checkCopy(sealedFactSummary, "x", nil, nil, true))
}

func TestSealOlderRows_NeedsTheVaultKey(t *testing.T) {
	s, pool := testStore(t)
	addRows(t, s, 1)
	unseal(t, pool)
	_, err := New(pool).SealOlderRows(context.Background())
	require.ErrorContains(t, err, `without the "vault" data key`)
	require.Equal(t, 3, unsealedRows(t, pool))
}
