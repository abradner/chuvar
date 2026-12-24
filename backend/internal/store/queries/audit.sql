-- name: InsertAuditLog :exec
INSERT INTO audit_log (event_type, subject, fact_id, grant_id, staged_diff_id, scopes, grant_request_id, detail)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8);

-- name: KeysReplacedWith :one
-- For Store.KeysReplacedWith.
SELECT EXISTS (SELECT 1 FROM audit_log
    WHERE event_type = 'vault_keys_replaced' AND detail->>'custody_key' = sqlc.arg(custody_key)::text);
