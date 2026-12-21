-- Second factors. Changes to the factors of a user run in a
-- transaction that first locks the user row (LockUser), so that "never
-- remove the last factor" holds under concurrent requests.

-- name: GetTOTP :one
SELECT user_id, key_id, secret_sealed, last_step, created_at, last_used_at
FROM mfa_totp
WHERE user_id = ?;

-- name: UpsertTOTP :exec
-- Confirms a new TOTP authenticator, replacing the previous one. The time
-- step of the confirming code is used up.
INSERT INTO mfa_totp (user_id, key_id, secret_sealed, last_step, created_at, last_used_at)
VALUES (?, ?, ?, ?, ?, NULL)
ON DUPLICATE KEY UPDATE key_id = VALUES(key_id), secret_sealed = VALUES(secret_sealed),
                        last_step = VALUES(last_step), created_at = VALUES(created_at), last_used_at = NULL;

-- name: AdvanceTOTPStep :execrows
-- Accepts a code of time step `step` only if no code of this or a later
-- step was accepted before: one row changed means accepted (replay
-- protection, atomic under concurrent requests).
UPDATE mfa_totp
SET last_step = sqlc.arg(step), last_used_at = sqlc.arg(used_at)
WHERE user_id = sqlc.arg(user_id) AND last_step < sqlc.arg(step);

-- name: DeleteTOTP :execrows
DELETE FROM mfa_totp
WHERE user_id = ?;

-- name: SetTOTPEnrolment :exec
INSERT INTO mfa_totp_enrolments (user_id, key_id, secret_sealed, expires_at)
VALUES (?, ?, ?, ?)
ON DUPLICATE KEY UPDATE key_id = VALUES(key_id), secret_sealed = VALUES(secret_sealed),
                        expires_at = VALUES(expires_at);

-- name: GetTOTPEnrolment :one
SELECT user_id, key_id, secret_sealed, expires_at
FROM mfa_totp_enrolments
WHERE user_id = ?;

-- name: DeleteTOTPEnrolment :execrows
DELETE FROM mfa_totp_enrolments
WHERE user_id = ?;

-- name: DeleteExpiredTOTPEnrolments :execrows
DELETE FROM mfa_totp_enrolments
WHERE expires_at <= ?;

-- name: ListWebAuthnCredentials :many
SELECT id, user_id, credential_id, name, key_id, record_sealed, created_at, last_used_at
FROM webauthn_credentials
WHERE user_id = ?
ORDER BY created_at, id;

-- name: InsertWebAuthnCredential :exec
INSERT INTO webauthn_credentials (id, user_id, credential_id, name, key_id, record_sealed, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: UpdateWebAuthnCredentialUse :execrows
-- Stores the record after a verified assertion (sign counter, flags).
UPDATE webauthn_credentials
SET key_id = ?, record_sealed = ?, last_used_at = ?
WHERE id = ? AND user_id = ?;

-- name: DeleteWebAuthnCredential :execrows
DELETE FROM webauthn_credentials
WHERE id = ? AND user_id = ?;

-- name: DeleteUserWebAuthnCredentials :execrows
DELETE FROM webauthn_credentials
WHERE user_id = ?;

-- name: SetWebAuthnChallenge :exec
-- Starts a ceremony; a session has at most one pending ceremony.
INSERT INTO webauthn_challenges (token_hash, ceremony, data, expires_at)
VALUES (?, ?, ?, ?)
ON DUPLICATE KEY UPDATE ceremony = VALUES(ceremony), data = VALUES(data), expires_at = VALUES(expires_at);

-- name: GetWebAuthnChallengeForUpdate :one
SELECT token_hash, ceremony, data, expires_at
FROM webauthn_challenges
WHERE token_hash = ?
FOR UPDATE;

-- name: DeleteWebAuthnChallenge :execrows
DELETE FROM webauthn_challenges
WHERE token_hash = ?;

-- name: DeleteExpiredWebAuthnChallenges :execrows
DELETE FROM webauthn_challenges
WHERE expires_at <= ?;

-- name: InsertRecoveryCode :exec
INSERT INTO mfa_recovery_codes (user_id, code_hash, created_at)
VALUES (?, ?, ?);

-- name: UseRecoveryCode :execrows
-- One row deleted means the code was valid and is now used up.
DELETE FROM mfa_recovery_codes
WHERE user_id = ? AND code_hash = ?;

-- name: DeleteRecoveryCodes :execrows
DELETE FROM mfa_recovery_codes
WHERE user_id = ?;

-- name: CountRecoveryCodes :one
SELECT COUNT(*)
FROM mfa_recovery_codes
WHERE user_id = ?;

-- name: CountMFAByKey :many
-- Sealed values per key (`pentmax mfa status`).
SELECT key_id, COUNT(*) AS sealed
FROM (SELECT key_id FROM mfa_totp
      UNION ALL SELECT key_id FROM mfa_totp_enrolments
      UNION ALL SELECT key_id FROM webauthn_credentials) AS k
GROUP BY key_id
ORDER BY key_id;

-- name: ListTOTPNotSealedWith :many
SELECT user_id, key_id, secret_sealed
FROM mfa_totp
WHERE key_id <> ?
ORDER BY user_id
LIMIT ?;

-- name: ResealTOTP :execrows
UPDATE mfa_totp
SET key_id = sqlc.arg(new_key_id), secret_sealed = sqlc.arg(secret_sealed)
WHERE user_id = sqlc.arg(user_id) AND key_id = sqlc.arg(old_key_id);

-- name: DeleteTOTPEnrolmentsNotSealedWith :execrows
-- Pending enrolments are short-lived; a rewrap discards them instead.
DELETE FROM mfa_totp_enrolments
WHERE key_id <> ?;

-- name: ListWebAuthnNotSealedWith :many
SELECT id, user_id, key_id, record_sealed
FROM webauthn_credentials
WHERE key_id <> ?
ORDER BY id
LIMIT ?;

-- name: ResealWebAuthnCredential :execrows
UPDATE webauthn_credentials
SET key_id = sqlc.arg(new_key_id), record_sealed = sqlc.arg(record_sealed)
WHERE id = sqlc.arg(id) AND key_id = sqlc.arg(old_key_id);
