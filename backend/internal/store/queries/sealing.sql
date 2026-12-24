-- Sealing the rows that are older than the _enc columns, and checking every
-- sealed row against its readable columns (internal/store/seal_older.go). Each
-- list goes through its table once, in id order. The updates set _enc columns
-- only, and only where none is set, so two runs at once do no harm.

-- name: ListUnsealedFacts :many
SELECT id, content, summary, embedding FROM facts
WHERE content_enc IS NULL AND (sqlc.narg(after)::uuid IS NULL OR id > sqlc.narg(after)::uuid)
ORDER BY id LIMIT sqlc.arg(lim)::int;

-- name: SealFactRow :execrows
UPDATE facts SET content_enc = @content_enc, summary_enc = @summary_enc, embedding_enc = @embedding_enc
WHERE id = @id AND content_enc IS NULL AND summary_enc IS NULL AND embedding_enc IS NULL;

-- name: ListFactsToCheck :many
SELECT id, content, content_enc, summary, summary_enc, embedding, embedding_enc FROM facts
WHERE sqlc.narg(after)::uuid IS NULL OR id > sqlc.narg(after)::uuid
ORDER BY id LIMIT sqlc.arg(lim)::int;

-- name: ListUnsealedDiffs :many
SELECT id, content FROM staged_diffs
WHERE content_enc IS NULL AND (sqlc.narg(after)::uuid IS NULL OR id > sqlc.narg(after)::uuid)
ORDER BY id LIMIT sqlc.arg(lim)::int;

-- name: SealDiffRow :execrows
UPDATE staged_diffs SET content_enc = @content_enc WHERE id = @id AND content_enc IS NULL;

-- name: ListDiffsToCheck :many
SELECT id, content, content_enc FROM staged_diffs
WHERE sqlc.narg(after)::uuid IS NULL OR id > sqlc.narg(after)::uuid
ORDER BY id LIMIT sqlc.arg(lim)::int;

-- name: ListUnsealedGrantRequests :many
SELECT id, justification FROM grant_requests
WHERE justification_enc IS NULL AND (sqlc.narg(after)::uuid IS NULL OR id > sqlc.narg(after)::uuid)
ORDER BY id LIMIT sqlc.arg(lim)::int;

-- name: SealGrantRequestRow :execrows
UPDATE grant_requests SET justification_enc = @justification_enc WHERE id = @id AND justification_enc IS NULL;

-- name: ListGrantRequestsToCheck :many
SELECT id, justification, justification_enc FROM grant_requests
WHERE sqlc.narg(after)::uuid IS NULL OR id > sqlc.narg(after)::uuid
ORDER BY id LIMIT sqlc.arg(lim)::int;

-- The rest is for Store.ReplaceKeys, which seals every value again under a new
-- key. It reads all rows that hold a sealed value, whatever else is missing.

-- name: ListSealedFacts :many
SELECT id, content_enc, summary_enc, embedding_enc FROM facts
WHERE (content_enc IS NOT NULL OR summary_enc IS NOT NULL OR embedding_enc IS NOT NULL)
  AND (sqlc.narg(after)::uuid IS NULL OR id > sqlc.narg(after)::uuid)
ORDER BY id LIMIT sqlc.arg(lim)::int;

-- name: ResealFact :exec
UPDATE facts SET content_enc = @content_enc, summary_enc = @summary_enc, embedding_enc = @embedding_enc WHERE id = @id;

-- name: ListSealedDiffs :many
SELECT id, content_enc FROM staged_diffs
WHERE content_enc IS NOT NULL AND (sqlc.narg(after)::uuid IS NULL OR id > sqlc.narg(after)::uuid)
ORDER BY id LIMIT sqlc.arg(lim)::int;

-- name: ResealDiff :exec
UPDATE staged_diffs SET content_enc = @content_enc WHERE id = @id;

-- name: ListSealedGrantRequests :many
SELECT id, justification_enc FROM grant_requests
WHERE justification_enc IS NOT NULL AND (sqlc.narg(after)::uuid IS NULL OR id > sqlc.narg(after)::uuid)
ORDER BY id LIMIT sqlc.arg(lim)::int;

-- name: ResealGrantRequest :exec
UPDATE grant_requests SET justification_enc = @justification_enc WHERE id = @id;
