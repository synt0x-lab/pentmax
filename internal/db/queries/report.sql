-- Report data: what a report shows of an engagement, read
-- in one read-only snapshot. Every query takes the internal query scope.
-- Notes, comments, contacts, the timeline and acknowledgement
-- reasons are never read here: they do not belong in a report.

-- name: GetReportEngagement :one
-- A purged engagement has no content: it is not found.
SELECT e.id, e.name, e.state, e.report_locale, c.name AS client_name, o.display_name AS owner_name
FROM engagements e
JOIN clients c ON c.id = e.client_id
JOIN users o ON o.id = e.owner_id
WHERE e.id = sqlc.arg(id)
  AND e.state <> 'purged'
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = e.id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: ListReportAuthorizations :many
SELECT t.id, t.kind, t.granted_by, t.granted_at, t.valid_from, t.valid_until,
       (SELECT COUNT(*) FROM attachments f
        WHERE f.authorization_id = t.id AND f.engagement_id = t.engagement_id AND f.purpose = 'authorization') AS documents
FROM testing_authorizations t
WHERE t.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = t.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY t.granted_at, t.id;

-- name: ListReportFindings :many
SELECT f.id, f.title, f.severity, f.cvss_vector, f.cvss_tenths, f.severity_source, f.severity_reason, f.cwe,
       f.status, f.approved, f.translation_needed, f.description, f.impact, f.recommendation, f.refs, f.docs,
       f.docs_version, f.created_at
FROM findings f
WHERE f.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = f.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY f.created_at, f.id;

-- name: ListReportFindingAssets :many
SELECT fa.finding_id, fa.kind, fa.target, fa.ports
FROM finding_assets fa
WHERE fa.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = fa.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY fa.finding_id, fa.position;

-- name: ListReportEvidence :many
-- With the type of the rendition, if there is one: reports show
-- only renditions, never an uploaded original.
SELECT v.id, v.finding_id, v.number, v.caption, v.preview_status, v.width, v.height,
       o.filename, p.content_type AS preview_type
FROM evidence v
JOIN attachments o ON o.evidence_id = v.id AND o.purpose = 'evidence'
LEFT JOIN attachments p ON p.evidence_id = v.id AND p.purpose = 'evidence_preview'
WHERE v.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = v.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY v.finding_id, v.position, v.number;

-- Retest report data: one completed round, the report
-- version it refers to, the round's results as the original showed the
-- findings and the renditions of the results' evidence. The findings'
-- current texts, the client's notes and the remediation history stay out.

-- name: GetReportRetest :one
SELECT r.id, r.number, r.state, r.requested_via, r.requested_at, r.started_at, r.closed_at
FROM retests r
WHERE r.id = sqlc.arg(id) AND r.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = r.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: GetReportOriginal :one
SELECT r.id, r.number, r.kind, r.locale, r.generated_at, r.finalized_at, r.pdf_sha256, r.data_sha256,
       t.name AS template_name, tv.number AS template_version_number
FROM report_versions r
JOIN report_template_versions tv ON tv.id = r.template_version_id
JOIN report_templates t ON t.id = tv.template_id
WHERE r.id = sqlc.arg(id) AND r.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = r.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: ListReportRetestResults :many
-- The results of a round with the finding as the original report version
-- showed it (NULL ref: the original does not contain the finding).
SELECT rf.finding_id, m.ref, m.title, m.severity, rf.result, rf.note, rf.doc, rf.doc_version,
       tu.display_name AS tested_by_name, rf.tested_at
FROM retest_findings rf
LEFT JOIN report_version_findings m ON m.report_version_id = sqlc.arg(report_version_id) AND m.finding_id = rf.finding_id
LEFT JOIN users tu ON tu.id = rf.tested_by
WHERE rf.retest_id = sqlc.arg(retest_id) AND rf.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = rf.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY rf.finding_id;

-- name: ListReportRetestEvidence :many
-- Like ListReportEvidence: reports show only renditions.
SELECT v.id, v.finding_id, v.number, v.caption, v.preview_status, v.width, v.height,
       o.filename, p.content_type AS preview_type
FROM retest_evidence v
JOIN attachments o ON o.retest_evidence_id = v.id AND o.purpose = 'retest_evidence'
LEFT JOIN attachments p ON p.retest_evidence_id = v.id AND p.purpose = 'retest_evidence_preview'
WHERE v.retest_id = sqlc.arg(retest_id) AND v.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = v.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY v.finding_id, v.number;

-- SARIF export: a finding with what the export holds of it. The Vulnatrix
-- origin and note, the reason of a severity override, evidence and users are
-- not read.

-- name: MeasureSarifFindings :one
-- The bytes of text and assets an export would read, checked before they are.
SELECT CAST(COALESCE(SUM(LENGTH(f.description) + LENGTH(f.impact) + LENGTH(f.recommendation) + LENGTH(f.refs)
       + (SELECT COALESCE(SUM(LENGTH(fa.target) + LENGTH(fa.ports)), 0) FROM finding_assets fa
          WHERE fa.finding_id = f.id AND fa.engagement_id = f.engagement_id)), 0) AS SIGNED) AS bytes
FROM findings f
WHERE f.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(include_drafts) AS UNSIGNED) = 1 OR f.status = 'final')
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = f.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: ListSarifFindings :many
-- In the order of creation, so that a new finding only adds to the file.
SELECT f.id, f.title, f.severity, f.cvss_vector, f.cvss_tenths, f.cwe, f.status, f.remediation_status,
       f.description, f.impact, f.recommendation, f.refs, f.docs, f.docs_version
FROM findings f
WHERE f.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(include_drafts) AS UNSIGNED) = 1 OR f.status = 'final')
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = f.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY f.created_at, f.id;
