package store

import (
	"context"
	"fmt"
	"strings"

	"github.com/abradner/chuvar/backend/internal/ranker"
	"github.com/abradner/chuvar/backend/internal/scope"
	"github.com/abradner/chuvar/backend/internal/store/sqlcgen"
)

// likeEscaper escapes Postgres LIKE metacharacters (and the escape character
// itself) in a literal string, using LIKE's default escape character (backslash).
// scope.Validate allows `_` in scope segments — e.g. "identity.date_of_birth" — but
// Postgres LIKE treats an unescaped `_` as "match any one character." Without this,
// a granted scope containing `_` would silently widen the WHERE-clause scope filter
// beyond what was actually granted (e.g. "projects_alpha.%" would also match
// "projectsXalpha.secret" for any character X) — a real boundary-widening bug this
// escapes, not a defensive nicety.
var likeEscaper = strings.NewReplacer(`\`, `\\`, `_`, `\_`, `%`, `\%`)

// validateMemoryFactScopes enforces that every scope destined for a memory
// fact is untargeted (scope.ValidateMemory). This is the precondition
// scopePrefixes below silently relies on: it builds `<scope>.%` LIKE patterns
// that treat the whole scope string as a dotted path with no notion of the
// ":" target delimiter, so a targeted fact scope ("git.sign:repo.child")
// would be matched by a grant's ancestor prefix ("git.sign:repo.%") exactly
// as if the target were more dotted segments — a cross-target read Covers
// forbids in Go, leaking in through SQL. Enforced at the fact write paths
// (ProposeDiff, ApproveStagedDiff) so the read paths never have to. Found in
// review of #99.
func validateMemoryFactScopes(scopes []string) error {
	for _, s := range scopes {
		if err := scope.ValidateMemory(scope.Scope(s)); err != nil {
			return fmt.Errorf("store: fact scope: %w", err)
		}
	}
	return nil
}

// scopePrefixes converts grantedScopes into LIKE patterns that match a scope's
// dotted descendants (e.g. "projects.spritz" -> "projects.spritz.%"), escaping
// LIKE metacharacters. permittedFacts uses it for SearchFacts and
// findDedupeCandidate — both need identical scope-visibility semantics, since the
// dedupe candidate search is a second read path with the same confidentiality
// requirement as search: a fact outside the caller's grants must not be observable
// through it either. factVisibleToScopes asks the same about one fact.
//
// Every scope reaching here is untargeted: fact scopes are validated by
// validateMemoryFactScopes at write time, and grantedScopes come from memory
// grants (validateScopesForKind rejects targeted memory-grant scopes).
// Capability scopes never reach this function — they authorize via brokerd's
// exact-match Covers, not this LIKE path.
func scopePrefixes(grantedScopes []string) []string {
	prefixes := make([]string, len(grantedScopes))
	for i, g := range grantedScopes {
		prefixes[i] = likeEscaper.Replace(g) + ".%"
	}
	return prefixes
}

// GetFact fetches a single active or superseded fact by ID. Used by the approval
// UI's REST API to show what a staged diff's target_fact_id actually is before a
// human approves — the reviewer should see the content being replaced, not just
// an opaque UUID. No scope filtering here: this is a reviewer-facing lookup keyed
// by an ID the reviewer already has from a staged diff they're actively deciding
// on (internal/api's shared-token auth is what gates who can reach this at all),
// not a search endpoint that needs to hide facts a caller hasn't been granted.
func (s *Store) GetFact(ctx context.Context, id string) (Fact, error) {
	row, err := s.q.GetFact(ctx, id)
	if err != nil {
		return Fact{}, fmt.Errorf("store: get fact %s: %w", id, err)
	}
	return Fact{ID: row.ID, Content: row.Content, Scopes: row.Scopes, CreatedAt: row.CreatedAt, ValidAt: row.ValidAt}, nil
}

// SearchFacts returns the facts that fit the query best, out of those whose scope
// tags are ALL covered by some scope in granted.
//
// It has three steps. Postgres decides which facts are permitted
// (permittedFacts). effectiveDepth says, fact by fact, what the caller may see of
// each. Then internal/ranker ranks those facts in memory, each by what the caller may
// see of it: words (BM25) and meaning (cosine similarity), fused by reciprocal rank.
// The order is the security property of AGENTS.md §3.2: a fact that is not permitted
// never gets to the ranker, and no number in the ranking comes from it.
//
// At "facts" and "full" depth a fact is ranked by its content and its embedding. At
// "summary" it is ranked by its summary alone, because whether and where it is found
// would otherwise tell the caller about the words in the content. A fact without a
// summary can't be found at that depth at all.
//
// Neither the query nor its embedding is sent to Postgres, and no readable column is
// read.
//
// Content, Summary and Provenance of a returned Fact are set by its Depth, here and
// nowhere else. "full" adds the fact's *provenance* to its content (the init
// migration's "progressive disclosure per Notion §3": summary → facts → full
// provenance) — see mcptools.factView's doc comment for why that level is worth
// keeping distinct from "facts" rather than treated as a duplicate.
//
// Depth is enforced on THIS read path only. It is not a system-wide chokepoint,
// and describing it as one would be wrong: findDedupeCandidate (staged_diffs.go,
// reached via propose_write) also compares content that a summary-depth holder may
// not read. What the proposer learns of that is limited by disclosureForProposer.
//
// An empty granted returns no results — no grant means no access, not "search
// everything and filter later."
func (s *Store) SearchFacts(ctx context.Context, queryText string, queryEmbedding []float32, granted []GrantedScope, limit int) ([]Fact, error) {
	if len(granted) == 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = 20
	}
	if err := checkEmbedding(queryEmbedding); err != nil {
		return nil, err
	}

	var (
		permitted []sqlcgen.PermittedFactsRow
		depths    []string
		hits      []ranker.Hit
		details   = map[string]sqlcgen.GetFactDetailsRow{}
	)
	// One snapshot for all of it. Otherwise a fact that is replaced in between would be
	// missing from the answer, and so would the one that replaced it.
	err := s.snapshot(ctx, func(q *sqlcgen.Queries) (err error) {
		if permitted, err = s.permittedFacts(ctx, q, grantedScopeStrings(granted)); err != nil {
			return err
		}
		depths = make([]string, len(permitted))
		given := make([]ranker.Given, len(permitted))
		for i, p := range permitted {
			if depths[i], err = effectiveDepth(p.Scopes, granted); err != nil {
				return err
			}
			given[i] = ranker.Given{ID: p.ID, SummaryOnly: depths[i] == "summary"}
		}
		if hits, err = s.facts.Rank(ctx, queryText, queryEmbedding, given, limit, s.fetchWith(q)); err != nil || len(hits) == 0 {
			return err
		}
		ids := make([]string, len(hits))
		for i, h := range hits {
			ids[i] = permitted[h.At].ID
		}
		rows, err := q.GetFactDetails(ctx, ids)
		for _, r := range rows {
			details[r.ID] = r
		}
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("store: search facts: %w", err)
	}

	var facts []Fact
	for _, h := range hits {
		r, ok := details[permitted[h.At].ID]
		if !ok {
			return nil, fmt.Errorf("store: search facts: no details of fact %s", permitted[h.At].ID)
		}
		depth := depths[h.At]
		f := Fact{ID: r.ID, Scopes: permitted[h.At].Scopes, CreatedAt: r.CreatedAt, ValidAt: r.ValidAt, Depth: depth}
		// h.Text is what the ranker was told that the caller may see. The content of
		// a fact at summary depth never gets here.
		if depth == "summary" {
			f.Summary = h.Text
		} else {
			f.Content = h.Text
		}
		// The one place this depth gate is applied: Provenance is attached to the
		// Fact only when this row's own effective depth is "full", the same
		// per-row rule that picks Content vs Summary above. It is never set and
		// then filtered out downstream — mcptools.factView has no independent
		// depth check to get wrong, because there is nothing for it to check;
		// a "facts"-depth Fact simply never carries a non-nil Provenance to leak.
		if depth == "full" {
			f.Provenance = &FactProvenance{
				SourceStagedDiffID: r.SourceStagedDiffID,
				DecidedBy:          r.DecidedBy,
				DecidedAt:          r.DecidedAt,
				SupersededBy:       r.SupersededBy,
				InvalidAt:          r.InvalidAt,
				ExpiredAt:          r.ExpiredAt,
			}
		}
		facts = append(facts, f)
	}
	return facts, nil
}

// effectiveDepth computes the depth a fact should be read at, given the fact's own
// scope tags and the caller's granted (scope, depth) pairs. Composition mirrors the
// two rules internal/scope already encodes rather than inventing a third: grants
// union across a subject's scopes (scope.AnyCovers — a scope is granted if ANY
// active grant covers it, per GrantedScopes' own doc comment), while a fact's tags
// compose as an intersection (scope.Satisfied — every tag must be covered). So for
// each of the fact's tags, take the MOST permissive depth among grants covering
// that tag (a tag can be covered by more than one active grant — union); then take
// the LEAST permissive of those per-tag results across the fact's tags
// (intersection), since a fact is one indivisible blob: a broadly-granted
// unrelated tag must not pull full content out of a fact that also carries a tag
// only granted at summary depth.
//
// Union-across-grants for a single tag (rather than most-recent-wins) matches how
// scope visibility itself already behaves: a stale broad-depth grant already
// confers read access at all, which is strictly worse than conferring it at
// greater depth, and the system's designed remedy for a stale grant is
// revocation/TTL (both audited), not a silent precedence rule a reviewer can't
// see. The caller surfaces the result as Fact.Depth so this is observable per
// fact, not silent.
//
// factScopes with a tag no covering grant is found for shouldn't happen — the
// PermittedFacts query already guarantees every tag is covered by some granted
// scope before a fact reaches here — but fails closed to "summary" rather than
// assuming "full" if it ever does. An error return means a granted depth or a
// computed rank fell outside the closed vocabulary (see grants.go's depthRank
// and depthName) — unreachable today given the DB CHECK constraint, but the
// caller must deny rather than guess a permissiveness level in that case.
func effectiveDepth(factScopes []string, granted []GrantedScope) (string, error) {
	best := -1
	for _, tag := range factScopes {
		tagRank := -1
		for _, g := range granted {
			if scope.Scope(g.Scope).Covers(scope.Scope(tag)) {
				r, err := depthRank(g.Depth)
				if err != nil {
					return "", err
				}
				if r > tagRank {
					tagRank = r
				}
			}
		}
		if tagRank == -1 {
			return "summary", nil
		}
		if best == -1 || tagRank < best {
			best = tagRank
		}
	}
	if best == -1 {
		return "summary", nil
	}
	return depthName(best)
}
