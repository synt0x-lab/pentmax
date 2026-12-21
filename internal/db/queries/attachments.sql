-- Encrypted attachments. Reads take the internal query
-- scope over the attachment's engagement. Writes are keyed by an
-- engagement that was first locked through the scope in the same
-- transaction (engagements.sql, LockEngagement). Maintenance queries (blob
-- sweeper, key rotation) run without a request and say so.
--
-- A file belongs to an owner within its engagement: the purpose and, for
-- documents of a testing authorization, the authorization.
-- authorization_id is compared NULL-safe (<=>), so that general files
-- (NULL) and the documents of one authorization never mix.

-- name: ListAttachments :many
SELECT f.id, f.filename, f.content_type, f.size_bytes, f.sha256, f.uploaded_by, u.display_name AS uploader_name, f.created_at
FROM attachments f
JOIN users u ON u.id = f.uploaded_by
WHERE f.engagement_id = sqlc.arg(engagement_id) AND f.purpose = sqlc.arg(purpose)
  AND f.authorization_id <=> sqlc.narg(authorization_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = f.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY f.created_at DESC, f.id DESC
LIMIT ?;

-- name: ListAuthorizationDocuments :many
-- The documents of every authorization of an engagement, for the list of
-- authorizations.
SELECT f.id, f.authorization_id, f.filename, f.content_type, f.size_bytes, f.sha256, f.uploaded_by,
       u.display_name AS uploader_name, f.created_at
FROM attachments f
JOIN users u ON u.id = f.uploaded_by
WHERE f.engagement_id = sqlc.arg(engagement_id) AND f.purpose = 'authorization'
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = f.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY f.created_at DESC, f.id DESC
LIMIT ?;

-- name: GetAttachment :one
SELECT f.id, f.filename, f.content_type, f.size_bytes, f.sha256, f.key_id, f.wrapped_dek,
       f.uploaded_by, u.display_name AS uploader_name, f.created_at
FROM attachments f
JOIN users u ON u.id = f.uploaded_by
WHERE f.id = sqlc.arg(id) AND f.engagement_id = sqlc.arg(engagement_id) AND f.purpose = sqlc.arg(purpose)
  AND f.authorization_id <=> sqlc.narg(authorization_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = f.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: CountAttachments :one
-- scope: locked-by: LockEngagement
SELECT COUNT(*) AS n
FROM attachments
WHERE engagement_id = sqlc.arg(engagement_id) AND purpose = sqlc.arg(purpose)
  AND authorization_id <=> sqlc.narg(authorization_id);

-- name: CreateAttachment :exec
-- scope: locked-by: LockEngagement
INSERT INTO attachments (id, engagement_id, purpose, authorization_id, evidence_id, retest_evidence_id, filename, content_type, size_bytes, sha256, key_id, wrapped_dek, uploaded_by)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetEngagementStorage :one
-- The bytes an engagement stores and the bytes promised to its running
-- uploads.
SELECT CAST((SELECT COALESCE(SUM(f.size_bytes), 0) FROM attachments f WHERE f.engagement_id = e.id) AS UNSIGNED) AS used_bytes,
       CAST((SELECT COALESCE(SUM(r.bytes), 0) FROM upload_reservations r
             WHERE r.engagement_id = e.id AND r.expires_at > sqlc.arg(now)) AS UNSIGNED) AS reserved_bytes
FROM engagements e
WHERE e.id = sqlc.arg(id)
  AND e.state <> 'purged'
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = e.id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: SumEngagementStorage :one
-- scope: locked-by: LockEngagement
-- Stored bytes plus the unexpired reservations of other uploads.
SELECT CAST((SELECT COALESCE(SUM(f.size_bytes), 0) FROM attachments f WHERE f.engagement_id = sqlc.arg(engagement_id))
          + (SELECT COALESCE(SUM(r.bytes), 0) FROM upload_reservations r
             WHERE r.engagement_id = sqlc.arg(engagement_id) AND r.expires_at > sqlc.arg(now)
               AND r.id <> sqlc.arg(exclude_reservation)) AS UNSIGNED) AS total;

-- name: CreateUploadReservation :exec
-- scope: locked-by: LockEngagement
INSERT INTO upload_reservations (id, engagement_id, bytes, expires_at)
VALUES (?, ?, ?, ?);

-- name: UpdateUploadReservation :execrows
-- scope: locked-by: LockEngagement
UPDATE upload_reservations
SET bytes = ?
WHERE id = ? AND engagement_id = ?;

-- name: DeleteUploadReservation :exec
-- scope: locked-by: LockEngagement
DELETE FROM upload_reservations
WHERE id = ?;

-- name: DeleteExpiredUploadReservations :execrows
-- scope: unscoped: maintenance: maintenance loop run by the server, no request
DELETE FROM upload_reservations
WHERE expires_at <= ?;

-- name: LockAttachment :one
-- scope: locked-by: LockEngagement
SELECT id, content_type, size_bytes
FROM attachments
WHERE id = sqlc.arg(id) AND engagement_id = sqlc.arg(engagement_id) AND purpose = sqlc.arg(purpose)
  AND authorization_id <=> sqlc.narg(authorization_id)
FOR UPDATE;

-- name: DeleteAttachment :exec
-- scope: locked-by: LockEngagement
DELETE FROM attachments
WHERE id = ? AND engagement_id = ?;

-- name: ListFindingAttachmentIDs :many
-- scope: locked-by: LockEngagement
-- The files of a finding's evidence (their blobs are removed after the
-- finding's deletion commits).
SELECT f.id
FROM attachments f
JOIN evidence v ON v.id = f.evidence_id
WHERE v.engagement_id = ? AND v.finding_id = ?;

-- name: ListAuthorizationAttachmentIDs :many
-- scope: locked-by: LockEngagement
-- The files that go with a deleted authorization (their blobs are removed
-- after the commit).
SELECT id
FROM attachments
WHERE engagement_id = ? AND authorization_id = ?;

-- name: AttachmentExists :one
-- scope: unscoped: maintenance: orphan blob sweeper run by the server, no request
SELECT COUNT(*) AS n
FROM attachments
WHERE id = ?;

-- name: ListAttachmentsToRewrap :many
-- scope: unscoped: cli: key rotation run by the `pentmax storage rewrap` command, no request
SELECT id, key_id, wrapped_dek
FROM attachments
WHERE key_id <> sqlc.arg(current_key_id)
ORDER BY id
LIMIT ?;

-- name: UpdateAttachmentKey :execrows
-- scope: unscoped: cli: key rotation run by the `pentmax storage rewrap` command, no request
UPDATE attachments
SET key_id = sqlc.arg(new_key_id), wrapped_dek = sqlc.arg(wrapped_dek)
WHERE id = sqlc.arg(id) AND key_id = sqlc.arg(old_key_id);

-- name: CountAttachmentsByKey :many
-- scope: unscoped: cli: key rotation status of the `pentmax storage` command, no request
SELECT key_id, COUNT(*) AS n
FROM attachments
GROUP BY key_id
ORDER BY key_id;

-- name: SumStoredFiles :one
-- scope: unscoped: admin-only: totals of all stored files for the disk status page; a count and a byte sum, no engagement data
SELECT COUNT(*) AS files, CAST(COALESCE(SUM(size_bytes), 0) AS UNSIGNED) AS bytes
FROM attachments;
