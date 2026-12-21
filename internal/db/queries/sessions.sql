-- name: CreateSession :exec
INSERT INTO sessions (token_hash, user_id, state, created_at, authenticated_at, mfa_verified_at, last_seen_at, expires_at,
                      client_ip, user_agent)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetActiveSession :one
-- Returns a session that has neither expired (absolute) nor been idle for
-- too long, together with its user. Sessions of deactivated users are never
-- returned, so deactivation takes effect on the next request.
-- has_mfa: the user has a confirmed second factor.
SELECT s.token_hash, s.user_id, s.state, s.created_at, s.authenticated_at, s.mfa_verified_at, s.last_seen_at,
       s.expires_at, u.email, u.display_name, u.role, u.must_change_password,
       CAST((EXISTS (SELECT 1 FROM mfa_totp t WHERE t.user_id = u.id)
          OR EXISTS (SELECT 1 FROM webauthn_credentials w WHERE w.user_id = u.id)) AS UNSIGNED) AS has_mfa
FROM sessions s
JOIN users u ON u.id = s.user_id
WHERE s.token_hash = sqlc.arg(token_hash)
  AND s.expires_at > sqlc.arg(now)
  AND s.last_seen_at > sqlc.arg(idle_cutoff)
  AND u.deactivated_at IS NULL;

-- name: GetSessionForUpdate :one
-- Locks a session for a step of the sign-in or a re-authentication.
SELECT token_hash, user_id, state, authenticated_at, mfa_verified_at
FROM sessions
WHERE token_hash = ?
FOR UPDATE;

-- name: TouchSession :exec
UPDATE sessions
SET last_seen_at = ?
WHERE token_hash = ?;

-- name: SetSessionAuthenticated :execrows
-- Re-authentication: the user proved their identity again with password
-- and second factor.
UPDATE sessions
SET authenticated_at = sqlc.arg(authenticated_at), mfa_verified_at = sqlc.arg(mfa_verified_at)
WHERE token_hash = sqlc.arg(token_hash) AND state = 'full';

-- name: SetSessionMFAVerified :execrows
-- The second factor of a partial session was verified; a further step
-- (password change) is still pending.
UPDATE sessions
SET mfa_verified_at = ?
WHERE token_hash = ? AND state = 'partial';

-- name: DeleteSession :execrows
DELETE FROM sessions
WHERE token_hash = ?;

-- name: DeleteUserSessions :execrows
-- The user index is forced (an optimizer hint: single-table DELETE takes no
-- index hint). Without it, MySQL may scan the primary key when unpurged
-- delete-marked entries inflate the index estimate, and then locks other
-- users' sessions: concurrent password changes deadlocked (same cause
-- as the deadlock of the job claims).
DELETE /*+ INDEX(sessions ix_sessions_user) */ FROM sessions
WHERE user_id = ?;

-- name: DeleteAllSessions :execrows
-- Every session of every account: the operator's emergency stop after a
-- suspected compromise (pentmax admin end-sessions -all).
DELETE FROM sessions;

-- name: DeleteExpiredSessions :execrows
DELETE FROM sessions
WHERE expires_at <= sqlc.arg(now) OR last_seen_at <= sqlc.arg(idle_cutoff);
