-- Findings and their affected assets. Reads take the
-- internal query scope over the engagement. Writes are keyed by
-- an engagement that was first locked through the scope in the same
-- transaction (engagements.sql, LockEngagement).

-- name: ListFindings :many
SELECT f.id, f.title, f.severity, f.cvss_vector, f.cvss_tenths, f.severity_source, f.cwe, f.translation_needed,
       f.status, f.approved, f.remediation_status, f.version, f.created_at, f.updated_at,
       (SELECT COUNT(*) FROM finding_assets fa WHERE fa.finding_id = f.id) AS asset_count,
       (SELECT COUNT(*) FROM finding_comments fc WHERE fc.finding_id = f.id) AS comment_count
FROM findings f
WHERE f.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = f.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY f.created_at, f.id
LIMIT ?;

-- name: GetFinding :one
SELECT f.id, f.title, f.severity, f.cvss_vector, f.cvss_tenths, f.severity_source, f.severity_reason, f.cwe,
       f.template_id, f.template_version, f.template_locale, f.translation_needed, f.import_key,
       f.vulnatrix_id, f.vulnatrix_version, f.vulnatrix_note,
       f.status, f.submitted_by, su.display_name AS submitter_name, f.submitted_at,
       f.finalized_by, fu.display_name AS finalizer_name, f.finalized_at, f.approved, f.remediation_status,
       f.description, f.impact, f.recommendation, f.refs,
       f.docs, f.docs_version, f.created_by, cu.display_name AS creator_name,
       f.updated_by, uu.display_name AS updater_name, f.version, f.created_at, f.updated_at
FROM findings f
JOIN users cu ON cu.id = f.created_by
JOIN users uu ON uu.id = f.updated_by
LEFT JOIN users su ON su.id = f.submitted_by
LEFT JOIN users fu ON fu.id = f.finalized_by
WHERE f.id = sqlc.arg(id) AND f.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = f.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: ListFindingAssets :many
SELECT fa.kind, fa.target, fa.ports, fa.target_key, fa.acknowledged
FROM finding_assets fa
WHERE fa.finding_id = sqlc.arg(finding_id) AND fa.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = fa.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY fa.position;

-- name: ListScopeTargets :many
-- The scope an affected asset is checked against.
SELECT s.kind, s.target, s.ports, s.in_scope
FROM scope_items s
WHERE s.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = s.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: LockFinding :one
-- scope: locked-by: LockEngagement
SELECT id, title, severity, cvss_vector, severity_source, severity_reason, cwe, template_locale, translation_needed,
       status, submitted_by, submitted_at, description, impact, recommendation, refs, version
FROM findings
WHERE id = ? AND engagement_id = ?
FOR UPDATE;

-- name: CreateFinding :exec
-- scope: locked-by: LockEngagement
INSERT INTO findings (id, engagement_id, title, severity, cvss_vector, cvss_tenths, severity_source, severity_reason,
                      cwe, template_id, template_version, template_locale, translation_needed, import_key,
                      vulnatrix_id, vulnatrix_version, vulnatrix_note,
                      description, impact, recommendation, refs, docs, docs_version, created_by, updated_by)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: ListFindingImportKeys :many
-- The tool issues an engagement's findings were imported from.
SELECT DISTINCT f.import_key
FROM findings f
WHERE f.engagement_id = sqlc.arg(engagement_id) AND f.import_key <> ''
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = f.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: UpdateFinding :exec
-- scope: locked-by: LockEngagement
UPDATE findings
SET title = ?, severity = ?, cvss_vector = ?, cvss_tenths = ?, severity_source = ?, severity_reason = ?, cwe = ?,
    translation_needed = ?, description = ?, impact = ?, recommendation = ?, refs = ?,
    docs = ?, docs_version = ?, updated_by = ?, version = version + 1
WHERE id = ? AND engagement_id = ?;

-- name: CountFindingPublications :one
-- scope: locked-by: LockEngagement
-- The published report versions that contain a finding.
SELECT COUNT(*) AS n
FROM report_version_findings m
JOIN report_publications p ON p.report_version_id = m.report_version_id AND p.withdrawn_at IS NULL
WHERE m.finding_id = ? AND m.engagement_id = ?;

-- name: DeleteFinding :exec
-- scope: locked-by: LockEngagement
DELETE FROM findings
WHERE id = ? AND engagement_id = ?;

-- name: CountFindingAssets :one
-- scope: locked-by: LockEngagement
SELECT COUNT(*) AS n
FROM finding_assets
WHERE finding_id = ? AND engagement_id = ?;

-- name: DeleteFindingAssets :exec
-- scope: locked-by: LockEngagement
DELETE FROM finding_assets
WHERE finding_id = ? AND engagement_id = ?;

-- name: CreateFindingAsset :exec
-- scope: locked-by: LockEngagement
INSERT INTO finding_assets (id, engagement_id, finding_id, position, kind, target, ports, target_key, acknowledged)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);

-- Status and review.

-- name: SetFindingStatus :exec
-- scope: locked-by: LockEngagement
-- Not a change of the content: updated_at and updated_by stay.
UPDATE findings
SET status = ?, submitted_by = ?, submitted_at = ?, finalized_by = ?, finalized_at = ?, approved = ?,
    version = version + 1, updated_at = updated_at
WHERE id = ? AND engagement_id = ?;

-- name: SetFindingAssetAcknowledged :exec
-- scope: locked-by: LockEngagement
UPDATE finding_assets
SET acknowledged = ?
WHERE finding_id = ? AND engagement_id = ? AND target_key = ?;

-- name: AddFindingEditor :exec
-- scope: locked-by: LockEngagement
-- Records that a user changed the content of a finding. Repeats are no-ops.
INSERT IGNORE INTO finding_editors (finding_id, user_id, engagement_id)
VALUES (?, ?, ?);

-- name: IsFindingEditor :one
-- scope: locked-by: LockEngagement
SELECT COUNT(*) AS n
FROM finding_editors
WHERE finding_id = ? AND engagement_id = ? AND user_id = ?;

-- name: ListFindingEditors :many
SELECT fe.user_id, u.display_name
FROM finding_editors fe
JOIN users u ON u.id = fe.user_id
WHERE fe.finding_id = sqlc.arg(finding_id) AND fe.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = fe.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY fe.first_at, fe.user_id;

-- Comments.

-- name: ListFindingComments :many
SELECT c.id, c.body, c.doc, c.doc_version, c.author_id, u.display_name AS author_name, c.created_at
FROM finding_comments c
JOIN users u ON u.id = c.author_id
WHERE c.finding_id = sqlc.arg(finding_id) AND c.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = c.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY c.created_at, c.id
LIMIT ?;

-- name: CountFindingComments :one
-- scope: locked-by: LockEngagement, GetFinding
SELECT COUNT(*) AS n
FROM finding_comments
WHERE finding_id = ? AND engagement_id = ?;

-- name: CountEngagementComments :one
-- scope: locked-by: LockEngagement
SELECT COUNT(*) AS n
FROM finding_comments
WHERE engagement_id = ?;

-- name: CreateFindingComment :exec
-- scope: locked-by: LockEngagement
INSERT INTO finding_comments (id, engagement_id, finding_id, body, doc, doc_version, author_id, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?);

-- name: LockFindingComment :one
-- scope: locked-by: LockEngagement
SELECT id, author_id
FROM finding_comments
WHERE id = ? AND finding_id = ? AND engagement_id = ?
FOR UPDATE;

-- name: DeleteFindingComment :exec
-- scope: locked-by: LockEngagement
DELETE FROM finding_comments
WHERE id = ? AND engagement_id = ?;

-- name: ListTemplateCopySources :many
-- The translations a copy into a finding may take: the requested locale,
-- en, and the source locale, at most three rows. The library is
-- organization-wide and needs no query scope.
SELECT locale, title, description, impact, recommendation, refs, docs, docs_version
FROM finding_template_translations
WHERE template_id = sqlc.arg(template_id) AND locale IN (sqlc.arg(locale), 'en', sqlc.arg(source_locale));