-- name: CreateUser :exec
INSERT INTO users (id, email, display_name, role, password_hash, password_changed_at, must_change_password)
VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: GetUserForSignIn :one
-- Locks the account row for the duration of the sign-in transaction, so
-- concurrent attempts against one account are counted one after another.
-- has_contact: the account is linked to a client contact; a
-- portal account without one belongs to no client and cannot sign in.
-- Part of the one statement every sign-in runs.
SELECT u.id, u.email, u.display_name, u.role, u.password_hash, u.must_change_password, u.password_changed_at,
       u.failed_logins, u.locked_until, u.deactivated_at,
       CAST(EXISTS (SELECT 1 FROM client_contacts k WHERE k.user_id = u.id) AS UNSIGNED) AS has_contact,
       CAST((EXISTS (SELECT 1 FROM mfa_totp t WHERE t.user_id = u.id)
          OR EXISTS (SELECT 1 FROM webauthn_credentials w WHERE w.user_id = u.id)) AS UNSIGNED) AS has_mfa
FROM users u
WHERE u.email = ?
FOR UPDATE;

-- name: GetUnknownSignInThrottle :one
-- The throttle state of an address without an account. Read on
-- every sign-in, for existing accounts too, so that both paths run the
-- same statements.
SELECT failed_logins, locked_until
FROM signin_unknown_attempts
WHERE email_mac = ?
FOR UPDATE;

-- name: SetUnknownSignInThrottle :exec
-- Two concurrent first attempts may both insert 1; losing one count for an
-- address without an account is harmless.
INSERT INTO signin_unknown_attempts (email_mac, failed_logins, locked_until, updated_at)
VALUES (sqlc.arg(email_mac), sqlc.arg(failed_logins), sqlc.arg(locked_until), sqlc.arg(updated_at))
ON DUPLICATE KEY UPDATE failed_logins = sqlc.arg(failed_logins),
                        locked_until  = sqlc.arg(locked_until),
                        updated_at    = sqlc.arg(updated_at);

-- name: DeleteStaleUnknownSignInAttempts :execrows
DELETE FROM signin_unknown_attempts
WHERE updated_at < sqlc.arg(cutoff)
  AND (locked_until IS NULL OR locked_until < sqlc.arg(now));

-- name: SetSignInThrottle :exec
UPDATE users
SET failed_logins = ?, locked_until = ?
WHERE id = ?;

-- name: RecordSignInSuccess :exec
UPDATE users
SET failed_logins = 0, locked_until = NULL, last_login_at = ?
WHERE id = ?;

-- name: ResetSignInThrottle :exec
-- A correct password outside sign-in (re-authentication, own password
-- change) ends the failure streak like a successful sign-in.
UPDATE users
SET failed_logins = 0, locked_until = NULL
WHERE id = ?;

-- name: UpdatePasswordHash :exec
-- Replaces the hash of the same password (parameter upgrade on sign-in);
-- not a password change.
UPDATE users
SET password_hash = sqlc.arg(new_hash)
WHERE id = sqlc.arg(id) AND password_hash = sqlc.arg(old_hash);

-- name: SetPassword :exec
-- A password change: new hash, change time, whether the user must choose a
-- new one at the next sign-in, and the lockout is cleared.
UPDATE users
SET password_hash = ?, password_changed_at = ?, must_change_password = ?, failed_logins = 0, locked_until = NULL
WHERE id = ?;

-- name: LockUserThrottle :one
-- Locks the throttle state of a signed-in user before a second-factor
-- attempt is counted, like GetUserForSignIn for passwords.
SELECT failed_logins, locked_until, deactivated_at
FROM users
WHERE id = ?
FOR UPDATE;

-- name: GetUserThrottle :one
-- For tests and administration: the current throttling state of an account.
SELECT failed_logins, locked_until
FROM users
WHERE id = ?;

-- name: ListUsers :many
SELECT u.id, u.email, u.display_name, u.role, u.password_hash IS NOT NULL AS has_password, u.must_change_password,
       u.failed_logins, u.locked_until, u.last_login_at, u.deactivated_at, u.removed_at, u.created_at,
       CAST((EXISTS (SELECT 1 FROM mfa_totp t WHERE t.user_id = u.id)
          OR EXISTS (SELECT 1 FROM webauthn_credentials w WHERE w.user_id = u.id)) AS UNSIGNED) AS has_mfa
FROM users u
ORDER BY u.email
LIMIT ?;

-- name: GetUser :one
SELECT u.id, u.email, u.display_name, u.role, u.password_hash IS NOT NULL AS has_password, u.must_change_password,
       u.failed_logins, u.locked_until, u.last_login_at, u.deactivated_at, u.removed_at, u.created_at,
       CAST((EXISTS (SELECT 1 FROM mfa_totp t WHERE t.user_id = u.id)
          OR EXISTS (SELECT 1 FROM webauthn_credentials w WHERE w.user_id = u.id)) AS UNSIGNED) AS has_mfa
FROM users u
WHERE u.id = ?;

-- name: GetUserIDByEmail :one
SELECT id
FROM users
WHERE email = ?;

-- name: LockUser :one
-- Locks one account for an administrative change.
SELECT id, email, role, deactivated_at, removed_at
FROM users
WHERE id = ?
FOR UPDATE;

-- name: LockActiveAdmins :many
-- Locks every active admin in id order before a change that could remove
-- the last one. Concurrent changes therefore serialize and the count they
-- see is current.
SELECT id
FROM users
WHERE role = 'admin' AND deactivated_at IS NULL
ORDER BY id
FOR UPDATE;

-- name: UpdateUserProfile :exec
UPDATE users
SET display_name = ?, role = ?
WHERE id = ?;

-- name: SetUserDeactivated :exec
UPDATE users
SET deactivated_at = ?
WHERE id = ?;

-- name: UnlockUser :exec
UPDATE users
SET failed_logins = 0, locked_until = NULL
WHERE id = ?;

-- name: AnonymizeUser :exec
-- Removes an account for good: the row stays for the references
-- of audit events and authored content, everything that identifies or
-- authenticates the person is replaced or cleared.
UPDATE users
SET email = sqlc.arg(email), display_name = sqlc.arg(display_name), password_hash = NULL, password_changed_at = NULL,
    must_change_password = 0, failed_logins = 0, locked_until = NULL, last_login_at = NULL,
    deactivated_at = COALESCE(deactivated_at, sqlc.arg(removed_at)), removed_at = sqlc.arg(removed_at)
WHERE id = sqlc.arg(id) AND removed_at IS NULL;

-- name: CountOwnedEngagements :one
-- scope: unscoped: admin-only: account removal checks ownership, returns no engagement data
SELECT COUNT(*) AS n
FROM engagements
WHERE owner_id = ? AND state <> 'purged';

-- name: DeleteUserAssignments :execrows
-- scope: unscoped: admin-only: account removal takes the removed account off every team
DELETE FROM engagement_assignments
WHERE user_id = ?;
