-- name: ListKEKWrappings :many
SELECT id, kind, label, wrapped_key, created_at, retired_at
FROM kek_wrappings
ORDER BY created_at, id;

-- name: InsertKEKWrapping :one
INSERT INTO kek_wrappings (id, kind, label, wrapped_key)
VALUES ($1, $2, $3, $4)
RETURNING id, kind, label, wrapped_key, created_at, retired_at;

-- name: RetireKEKWrapping :execrows
-- Clears the wrapped key and keeps the row.
UPDATE kek_wrappings SET wrapped_key = NULL, retired_at = now()
WHERE id = $1 AND retired_at IS NULL;
