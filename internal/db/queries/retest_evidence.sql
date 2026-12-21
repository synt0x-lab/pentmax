-- Evidence of retest results, like the evidence of
-- findings (evidence.sql) but owned by a round's finding. Reads take the
-- internal query scope. Writes are keyed by an engagement that was first
-- locked through the scope in the same transaction (LockEngagement).
--
-- The file of a piece of evidence is the attachment with purpose
-- retest_evidence, its image rendition the one with purpose
-- retest_evidence_preview.

-- name: ListRetestEvidence :many
SELECT v.id, v.number, v.caption, v.preview_status, v.width, v.height, v.version, v.created_at,
       f.filename, f.content_type, f.size_bytes, f.sha256, v.created_by, u.display_name AS uploader_name
FROM retest_evidence v
JOIN attachments f ON f.retest_evidence_id = v.id AND f.purpose = 'retest_evidence'
JOIN users u ON u.id = v.created_by
WHERE v.retest_id = sqlc.arg(retest_id) AND v.finding_id = sqlc.arg(finding_id) AND v.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = v.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY v.number;

-- name: GetRetestEvidence :one
SELECT v.id, v.number, v.caption, v.preview_status, v.width, v.height, v.version, v.created_at,
       f.filename, f.content_type, f.size_bytes, f.sha256, v.created_by, u.display_name AS uploader_name
FROM retest_evidence v
JOIN attachments f ON f.retest_evidence_id = v.id AND f.purpose = 'retest_evidence'
JOIN users u ON u.id = v.created_by
WHERE v.id = sqlc.arg(id) AND v.retest_id = sqlc.arg(retest_id) AND v.finding_id = sqlc.arg(finding_id)
  AND v.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = v.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: GetRetestEvidenceFile :one
SELECT f.id, f.filename, f.content_type, f.size_bytes, f.sha256, f.key_id, f.wrapped_dek,
       f.uploaded_by, u.display_name AS uploader_name, f.created_at
FROM attachments f
JOIN retest_evidence v ON v.id = f.retest_evidence_id
JOIN users u ON u.id = f.uploaded_by
WHERE v.id = sqlc.arg(evidence_id) AND v.retest_id = sqlc.arg(retest_id) AND v.finding_id = sqlc.arg(finding_id)
  AND v.engagement_id = sqlc.arg(engagement_id) AND f.purpose = sqlc.arg(purpose)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = v.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: CheckRetestResult :one
-- Whether a round's finding exists within the scope.
SELECT rf.finding_id
FROM retest_findings rf
WHERE rf.retest_id = sqlc.arg(retest_id) AND rf.finding_id = sqlc.arg(finding_id) AND rf.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = rf.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: LockRetestEvidenceRoom :one
-- scope: locked-by: LockEngagement
-- The result whose evidence changes, with its note (evidence it references
-- is not deleted) and the round's state: evidence changes only while the
-- round is in progress.
SELECT rf.evidence_seq, rf.note, r.state
FROM retest_findings rf
JOIN retests r ON r.id = rf.retest_id
WHERE rf.retest_id = ? AND rf.finding_id = ? AND rf.engagement_id = ?
FOR UPDATE;

-- name: NextRetestEvidenceNumber :exec
-- scope: locked-by: LockEngagement
UPDATE retest_findings
SET evidence_seq = evidence_seq + 1
WHERE retest_id = ? AND finding_id = ? AND engagement_id = ?;

-- name: CountRetestEvidence :one
-- scope: locked-by: LockEngagement
SELECT COUNT(*) AS n
FROM retest_evidence
WHERE retest_id = ? AND finding_id = ? AND engagement_id = ?;

-- name: ListRetestEvidenceNumbers :many
-- scope: locked-by: LockEngagement, LockEngagementForChange
SELECT number
FROM retest_evidence
WHERE retest_id = ? AND finding_id = ? AND engagement_id = ?;

-- name: CreateRetestEvidence :exec
-- scope: locked-by: LockEngagement
INSERT INTO retest_evidence (id, engagement_id, retest_id, finding_id, number, caption, preview_status, width, height, created_by)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: LockRetestEvidence :one
-- scope: locked-by: LockEngagement
SELECT id, number, caption, version
FROM retest_evidence
WHERE id = ? AND retest_id = ? AND finding_id = ? AND engagement_id = ?
FOR UPDATE;

-- name: UpdateRetestEvidenceCaption :exec
-- scope: locked-by: LockEngagement
UPDATE retest_evidence
SET caption = ?, version = version + 1
WHERE id = ? AND engagement_id = ?;

-- name: ListRetestEvidenceAttachments :many
-- scope: locked-by: LockEngagement
SELECT id, purpose, content_type, size_bytes
FROM attachments
WHERE retest_evidence_id = ? AND engagement_id = ?;

-- name: DeleteRetestEvidence :exec
-- scope: locked-by: LockEngagement
-- Its attachments are deleted by the foreign key (ON DELETE CASCADE).
DELETE FROM retest_evidence
WHERE id = ? AND engagement_id = ?;
