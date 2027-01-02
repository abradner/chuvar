-- name: GetFact :one
SELECT f.id, f.content, f.created_at, f.valid_at,
       (SELECT array_agg(fs.scope) FROM fact_scopes fs WHERE fs.fact_id = f.id)::text[] AS scopes
FROM facts f WHERE f.id = $1;

-- name: PermittedFacts :many
-- Which facts a caller may see something of. Search and the duplicate check of a
-- proposal both start here, and rank nothing else (internal/ranker). It is the only
-- thing that decides it, apart from FactVisibleToScopes (staged_diffs.sql), which
-- asks the same about one fact.
--
-- A fact qualifies only if EVERY one of its scope tags is covered by some granted
-- scope (intersection semantics, matches internal/scope.Satisfied): no fact_scopes
-- row may exist that isn't covered by an exact match or a dotted-ancestor prefix
-- match.
--
-- The tags come in a fixed order. Without one it depends on how Postgres runs the
-- query, and that can change with facts that the caller must not notice.
SELECT f.id,
       (SELECT array_agg(fs.scope ORDER BY fs.scope) FROM fact_scopes fs WHERE fs.fact_id = f.id)::text[] AS scopes
FROM facts f
WHERE f.invalid_at IS NULL
  AND EXISTS (SELECT 1 FROM fact_scopes fs WHERE fs.fact_id = f.id)
  AND NOT EXISTS (
      SELECT 1 FROM fact_scopes fs
      WHERE fs.fact_id = f.id
        AND NOT (fs.scope = ANY(@granted_scopes::text[]) OR fs.scope LIKE ANY(@scope_prefixes::text[]))
  );

-- name: GetFactDetails :many
-- What search returns about a fact besides its text and scopes. The ids come from
-- PermittedFacts, on the same snapshot (store.SearchFacts). Without that, a fact that
-- was replaced since then is left out here: the one that replaced it can be outside
-- the caller's grants, and superseded_by would name it.
SELECT f.id, f.created_at, f.valid_at,
       f.source_staged_diff_id, f.superseded_by, f.invalid_at, f.expired_at,
       sd.decided_by, sd.decided_at
FROM facts f
-- LEFT JOIN, not JOIN: source_staged_diff_id is NOT NULL and FK-enforced today,
-- so this always matches, but a provenance projection shouldn't be able to drop
-- an otherwise-visible fact from the result set if that ever changes.
LEFT JOIN staged_diffs sd ON sd.id = f.source_staged_diff_id
WHERE f.id = ANY(@ids::uuid[]) AND f.invalid_at IS NULL;

-- name: ListCurrentFactIDs :many
SELECT id FROM facts
WHERE invalid_at IS NULL AND (sqlc.narg(besides)::uuid IS NULL OR id <> sqlc.narg(besides)::uuid);

-- name: GetSealedFacts :many
-- has_summary and has_embedding tell a sealed copy that is gone from one that never was.
-- They go when the readable columns do, and need something in their place then.
SELECT id, content_enc, summary_enc, embedding_enc,
       COALESCE(summary <> '', false)::boolean AS has_summary, (embedding IS NOT NULL)::boolean AS has_embedding
FROM facts WHERE id = ANY(@ids::uuid[]);

-- name: ListFactsToLoad :many
SELECT id, (invalid_at IS NULL)::boolean AS is_current, content_enc, summary_enc, embedding_enc,
       COALESCE(summary <> '', false)::boolean AS has_summary, (embedding IS NOT NULL)::boolean AS has_embedding
FROM facts
WHERE sqlc.narg(after)::uuid IS NULL OR id > sqlc.narg(after)::uuid
ORDER BY id LIMIT sqlc.arg(lim)::int;
