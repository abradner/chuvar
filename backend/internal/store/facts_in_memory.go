package store

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/abradner/chuvar/backend/internal/ranker"
	"github.com/abradner/chuvar/backend/internal/store/sqlcgen"
	"github.com/abradner/chuvar/backend/internal/summarize"
)

// loadPageSize is how many facts are read and opened at a time.
const loadPageSize = 1000

// LoadReport counts facts.
type LoadReport struct {
	// Opened is how many there are. Held is how many of them are current, and now in memory.
	Opened, Held int
}

// LoadFacts opens the sealed copy of every fact and keeps the current ones in
// memory for search and the duplicate checks. It stops at the first fact that lacks a
// sealed copy or has one that does not open. The facts that have been replaced are
// opened too, because search would never notice that one of them is damaged, but not
// kept.
//
// Search is right without it: a fact that is not in memory is fetched when a caller
// may see it. apiserver calls it so that a damaged fact is found at the start, and
// so that the first search does not take as long as this.
func (s *Store) LoadFacts(ctx context.Context) (report LoadReport, err error) {
	err = eachPage(
		func(after *string) ([]sqlcgen.ListFactsToLoadRow, error) {
			return s.q.ListFactsToLoad(ctx, sqlcgen.ListFactsToLoadParams{After: after, Lim: loadPageSize})
		},
		func(r sqlcgen.ListFactsToLoadRow) string { return r.ID },
		func(rows []sqlcgen.ListFactsToLoadRow) error {
			for _, r := range rows {
				f, err := s.openFact(sqlcgen.GetSealedFactsRow{
					ID: r.ID, ContentEnc: r.ContentEnc, SummaryEnc: r.SummaryEnc, EmbeddingEnc: r.EmbeddingEnc,
					HasSummary: r.HasSummary, HasEmbedding: r.HasEmbedding,
				})
				if err != nil {
					return err
				}
				report.Opened++
				if !r.IsCurrent {
					continue
				}
				if err := s.facts.Add(f); err != nil {
					return err
				}
				report.Held++
			}
			return nil
		})
	if err != nil {
		return report, fmt.Errorf("store: load facts: %w", err)
	}
	return report, nil
}

// openFact opens the sealed copies of one fact. Its errors name the row and the
// column, never what is in them.
func (s *Store) openFact(r sqlcgen.GetSealedFactsRow) (ranker.Fact, error) {
	for c, missing := range map[sealedColumn]bool{
		sealedFactContent:   r.ContentEnc == nil,
		sealedFactSummary:   r.SummaryEnc == nil && r.HasSummary,
		sealedFactEmbedding: r.EmbeddingEnc == nil && r.HasEmbedding,
	} {
		if missing {
			return ranker.Fact{}, fmt.Errorf("store: %s.%s of row %s is missing", c.table, c.column, r.ID)
		}
	}
	content, err := s.open(sealedFactContent, r.ID, r.ContentEnc)
	if err != nil {
		return ranker.Fact{}, err
	}
	defer clear(content)
	var summary, encoded []byte
	if r.SummaryEnc != nil {
		if summary, err = s.open(sealedFactSummary, r.ID, r.SummaryEnc); err != nil {
			return ranker.Fact{}, err
		}
		defer clear(summary)
	}
	if r.EmbeddingEnc != nil {
		if encoded, err = s.open(sealedFactEmbedding, r.ID, r.EmbeddingEnc); err != nil {
			return ranker.Fact{}, err
		}
		defer clear(encoded)
	}
	embedding, err := decodeEmbedding(encoded)
	if err != nil {
		return ranker.Fact{}, fmt.Errorf("store: %s.%s of row %s: %w", sealedFactEmbedding.table, sealedFactEmbedding.column, r.ID, err)
	}
	return toHold(r.ID, string(content), string(summary), embedding), nil
}

// toHold makes the form of a fact that is kept in memory. A summary that is only a
// placeholder counts as none there, so nobody finds a fact by its words.
func toHold(id, content, summary string, embedding []float32) ranker.Fact {
	if summarize.IsPlaceholder(summary) {
		summary = ""
	}
	return ranker.Fact{ID: id, Content: content, Summary: summary, Embedding: embedding}
}

// fetchWith reads and opens facts that are not in memory. Inside a transaction q has
// to belong to it. A second connection would not see what the transaction has
// written, and waiting for one while holding the first can block every request.
func (s *Store) fetchWith(q *sqlcgen.Queries) ranker.Fetch {
	return func(ctx context.Context, ids []string) ([]ranker.Fact, error) {
		facts := make([]ranker.Fact, 0, len(ids))
		for page := range slices.Chunk(ids, loadPageSize) {
			rows, err := q.GetSealedFacts(ctx, page)
			if err != nil {
				return nil, fmt.Errorf("store: fetch sealed facts: %w", err)
			}
			for _, r := range rows {
				f, err := s.openFact(r)
				if err != nil {
					return nil, err
				}
				facts = append(facts, f)
			}
		}
		return facts, nil
	}
}

// permittedFacts returns the id and the scopes of every current fact that is covered
// by grantedScopes. Search and the duplicate check of a proposal rank only these.
func (s *Store) permittedFacts(ctx context.Context, q *sqlcgen.Queries, grantedScopes []string) ([]sqlcgen.PermittedFactsRow, error) {
	if s.keys.Vault.Key == nil {
		return nil, errors.New("store: cannot search without the vault key (build the Store with NewSealed)")
	}
	rows, err := q.PermittedFacts(ctx, sqlcgen.PermittedFactsParams{
		GrantedScopes: grantedScopes,
		ScopePrefixes: scopePrefixes(grantedScopes),
	})
	if err != nil {
		return nil, fmt.Errorf("store: permitted facts: %w", err)
	}
	return rows, nil
}

// CountFactsWithoutSummary returns how many current facts have no summary, so that
// nobody finds them at "summary" depth. It is for reviewers: it looks at all facts.
func (s *Store) CountFactsWithoutSummary(ctx context.Context) (int, error) {
	ids, err := s.q.ListCurrentFactIDs(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("store: list current facts: %w", err)
	}
	return s.facts.WithoutSummary(ctx, ids, s.fetchWith(s.q))
}
