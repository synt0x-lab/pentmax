-- name: GetPasswordResetCreatedAt :one
-- When the pending link of an account was made, if there is one; read
-- inside the request's transaction after the account row is locked.
SELECT created_at
FROM password_resets
WHERE user_id = ?;

-- name: PutPasswordReset :exec
-- A new link replaces the pending one of the account.
INSERT INTO password_resets (user_id, token_hash, surface, created_at, expires_at)
VALUES (?, ?, ?, ?, ?)
ON DUPLICATE KEY UPDATE
    token_hash = VALUES(token_hash), surface = VALUES(surface),
    created_at = VALUES(created_at), expires_at = VALUES(expires_at);

-- name: GetPasswordResetByToken :one
-- What a reset needs to check the new password before its transaction:
-- the account's address (the password policy compares the two) and state.
SELECT r.user_id, r.surface, r.expires_at, u.email, u.role, u.deactivated_at,
       CAST(EXISTS (SELECT 1 FROM client_contacts k WHERE k.user_id = u.id) AS UNSIGNED) AS has_contact
FROM password_resets r
JOIN users u ON u.id = r.user_id
WHERE r.token_hash = ?;

-- name: LockPasswordResetByToken :one
-- Locks the reset of a token for its use, which deletes it.
SELECT user_id, surface, expires_at
FROM password_resets
WHERE token_hash = ?
FOR UPDATE;

-- name: DeleteUserPasswordResets :execrows
-- Used up, or the account was deactivated or removed.
DELETE FROM password_resets
WHERE user_id = ?;

-- name: DeleteExpiredPasswordResets :execrows
DELETE FROM password_resets
WHERE expires_at <= ?;
