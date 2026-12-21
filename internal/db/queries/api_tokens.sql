-- name: CreateAPIToken :exec
INSERT INTO api_tokens (id, user_id, token_hash, name, scope, created_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: CountActiveAPITokens :one
-- The tokens of a user that can still be used (the per-user limit).
SELECT COUNT(*)
FROM api_tokens
WHERE user_id = sqlc.arg(user_id) AND expires_at > sqlc.arg(now);

-- name: GetActiveAPIToken :one
-- Returns an unexpired token together with its user. Tokens of deactivated
-- users are never returned, so deactivation takes effect on the next
-- request even before the tokens are deleted.
SELECT t.id, t.user_id, t.scope, t.last_used_at, u.email, u.display_name, u.role
FROM api_tokens t
JOIN users u ON u.id = t.user_id
WHERE t.token_hash = sqlc.arg(token_hash)
  AND t.expires_at > sqlc.arg(now)
  AND u.deactivated_at IS NULL;

-- name: TouchAPIToken :exec
UPDATE api_tokens
SET last_used_at = ?
WHERE id = ?;

-- name: ListActiveAPITokens :many
SELECT id, name, scope, created_at, expires_at, last_used_at
FROM api_tokens
WHERE user_id = sqlc.arg(user_id) AND expires_at > sqlc.arg(now)
ORDER BY created_at DESC, id DESC;

-- name: DeleteAPIToken :execrows
-- Revokes one token of a user; another user's token is a missing one.
DELETE FROM api_tokens
WHERE id = ? AND user_id = ?;

-- name: DeleteUserAPITokens :execrows
DELETE FROM api_tokens
WHERE user_id = ?;

-- name: DeleteAllAPITokens :execrows
-- Every API token of every account (pentmax admin end-sessions -all
-- -tokens).
DELETE FROM api_tokens;

-- name: DeleteExpiredAPITokens :execrows
DELETE FROM api_tokens
WHERE expires_at <= ?;
