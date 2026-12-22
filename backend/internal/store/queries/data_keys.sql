-- name: ListDataKeys :many
SELECT purpose, wrapped_key, created_at, rotated_at FROM data_keys ORDER BY purpose;

-- name: GetDataKey :one
SELECT purpose, wrapped_key, created_at, rotated_at FROM data_keys WHERE purpose = $1;

-- name: InsertDataKey :exec
-- No ON CONFLICT: the caller holds the lock on kek_wrappings (see
-- Store.vaultTx), so a conflict means something bypassed it, and overwriting or
-- ignoring the existing key would make whatever it sealed unopenable.
INSERT INTO data_keys (purpose, wrapped_key) VALUES ($1, $2);

-- name: RewrapDataKey :execrows
-- Replaces the wrapping without touching anything sealed under the data key.
-- The data key itself is unchanged, so no data is re-encrypted.
UPDATE data_keys SET wrapped_key = $2, rotated_at = now() WHERE purpose = $1;

-- name: AnySealedSecret :one
SELECT EXISTS (SELECT 1 FROM reviewer_tokens WHERE totp_secret_enc IS NOT NULL);

-- name: AnySealedContent :one
SELECT (EXISTS (SELECT 1 FROM facts WHERE content_enc IS NOT NULL)
    OR EXISTS (SELECT 1 FROM staged_diffs WHERE content_enc IS NOT NULL)
    OR EXISTS (SELECT 1 FROM grant_requests WHERE justification_enc IS NOT NULL))::boolean;
