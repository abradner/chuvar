-- name: InsertAuditLog :exec
INSERT INTO audit_log (event_type, subject, fact_id, grant_id, staged_diff_id, scopes, grant_request_id, detail)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8);

-- name: KeysReplacedWith :one
-- For Store.KeysReplacedWith.
SELECT EXISTS (SELECT 1 FROM audit_log
    WHERE event_type = 'vault_keys_replaced' AND detail->>'custody_key' = sqlc.arg(custody_key)::text);

-- name: FailedFactorAges :many
-- For attempts: how long ago each wrong second factor of this token was, the newest first. apiserver's role can add an entry with any
-- date. One from the future would keep the token waiting until then, or not at all.
SELECT extract(epoch FROM now() - created_at)::float8 AS seconds FROM audit_log
WHERE event_type = 'second_factor_failed' AND created_at > now() - interval '24 hours' AND created_at <= now()
  AND detail->>'token_id' = sqlc.arg(token_id)::text AND detail->>'factor' = sqlc.arg(factor)::text
ORDER BY created_at DESC LIMIT 33;
