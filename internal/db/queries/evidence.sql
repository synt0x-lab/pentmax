-- Evidence of findings. Reads take the internal query
-- scope over the evidence's engagement. Writes are keyed by an
-- engagement that was first locked through the scope in the same
-- transaction (engagements.sql, LockEngagement).
--
-- The file of a piece of evidence is the attachment with purpose
-- evidence; its image rendition, if any, the one with purpose
-- evidence_preview.

-- name: ListEvidence :many
SELECT v.id, v.number, v.position, v.caption, v.preview_status, v.width, v.height, v.version, v.created_at,
       f.filename, f.content_type, f.size_bytes, f.sha256, v.created_by, u.display_name AS uploader_name
FROM evidence v
JOIN attachments f ON f.evidence_id = v.id AND f.purpose = 'evidence'
JOIN users u ON u.id = v.created_by
WHERE v.finding_id = sqlc.arg(finding_id) AND v.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = v.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY v.position, v.number;

-- name: GetEvidence :one
SELECT v.id, v.number, v.position, v.caption, v.preview_status, v.width, v.height, v.version, v.created_at,
       f.filename, f.content_type, f.size_bytes, f.sha256, v.created_by, u.display_name AS uploader_name
FROM evidence v
JOIN attachments f ON f.evidence_id = v.id AND f.purpose = 'evidence'
JOIN users u ON u.id = v.created_by
WHERE v.id = sqlc.arg(id) AND v.finding_id = sqlc.arg(finding_id) AND v.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = v.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: GetEvidenceFile :one
-- The original (purpose evidence) or the rendition (purpose
-- evidence_preview) of a piece of evidence, with its key material.
SELECT f.id, f.filename, f.content_type, f.size_bytes, f.sha256, f.key_id, f.wrapped_dek,
       f.uploaded_by, u.display_name AS uploader_name, f.created_at
FROM attachments f
JOIN evidence v ON v.id = f.evidence_id
JOIN users u ON u.id = f.uploaded_by
WHERE v.id = sqlc.arg(evidence_id) AND v.finding_id = sqlc.arg(finding_id) AND v.engagement_id = sqlc.arg(engagement_id)
  AND f.purpose = sqlc.arg(purpose)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = v.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: CheckFinding :one
SELECT f.id
FROM findings f
WHERE f.id = sqlc.arg(id) AND f.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = f.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: LockFindingEvidence :one
-- scope: locked-by: LockEngagement
-- The finding whose evidence changes, with its Markdown, so that evidence
-- referenced from it is not deleted, and its status: the evidence of a
-- finding in review or final does not change.
SELECT id, evidence_seq, status, docs, docs_version, description, impact, recommendation, refs
FROM findings
WHERE id = ? AND engagement_id = ?
FOR UPDATE;

-- name: NextEvidenceNumber :exec
-- scope: locked-by: LockEngagement
-- Not a change of the finding: updated_at stays.
UPDATE findings
SET evidence_seq = evidence_seq + 1, updated_at = updated_at
WHERE id = ? AND engagement_id = ?;

-- name: CountEvidence :one
-- scope: locked-by: LockEngagement
SELECT COUNT(*) AS n, CAST(COALESCE(MAX(position), 0) AS UNSIGNED) AS max_position
FROM evidence
WHERE finding_id = ? AND engagement_id = ?;

-- name: ListEvidenceNumbers :many
-- scope: locked-by: LockEngagement
SELECT number
FROM evidence
WHERE finding_id = ? AND engagement_id = ?;

-- name: ListEvidenceOrder :many
-- scope: locked-by: LockEngagement
SELECT id
FROM evidence
WHERE finding_id = ? AND engagement_id = ?
ORDER BY position, number
FOR UPDATE;

-- name: CreateEvidence :exec
-- scope: locked-by: LockEngagement
INSERT INTO evidence (id, engagement_id, finding_id, number, position, caption, preview_status, width, height, created_by)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: LockEvidence :one
-- scope: locked-by: LockEngagement
SELECT id, number, caption, version
FROM evidence
WHERE id = ? AND finding_id = ? AND engagement_id = ?
FOR UPDATE;

-- name: UpdateEvidenceCaption :exec
-- scope: locked-by: LockEngagement
UPDATE evidence
SET caption = ?, version = version + 1
WHERE id = ? AND engagement_id = ?;

-- name: UpdateEvidencePosition :exec
-- scope: locked-by: LockEngagement
-- Reordering is not an edit of the evidence: version stays.
UPDATE evidence
SET position = ?
WHERE id = ? AND engagement_id = ?;

-- name: ListEvidenceAttachments :many
-- scope: locked-by: LockEngagement
SELECT id, purpose, content_type, size_bytes
FROM attachments
WHERE evidence_id = ? AND engagement_id = ?;

-- name: DeleteEvidence :exec
-- scope: locked-by: LockEngagement
-- Its attachments are deleted by the foreign key (ON DELETE CASCADE).
DELETE FROM evidence
WHERE id = ? AND engagement_id = ?;
