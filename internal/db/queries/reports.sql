-- Report versions and the written management summary.
-- Reads take the internal query scope over the engagement.
-- Writes are keyed by an engagement that was first locked through the scope
-- in the same transaction (engagements.sql, LockEngagement). The render job
-- (report.render) runs without a request: its queries are keyed by the
-- version ID of its payload and say so.

-- name: GetReportSummary :one
SELECT s.engagement_id, s.body, s.doc, s.doc_version, s.version, s.updated_by,
       u.display_name AS updated_by_name, s.updated_at
FROM report_summaries s
JOIN users u ON u.id = s.updated_by
WHERE s.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = s.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: LockReportSummary :one
-- scope: locked-by: LockEngagement
SELECT version
FROM report_summaries
WHERE engagement_id = ?
FOR UPDATE;

-- name: CreateReportSummary :exec
-- scope: locked-by: LockEngagement
INSERT INTO report_summaries (engagement_id, body, doc, doc_version, updated_by)
VALUES (?, ?, ?, ?, ?);

-- name: UpdateReportSummary :exec
-- scope: locked-by: LockEngagement
UPDATE report_summaries
SET body = ?, doc = ?, doc_version = ?, updated_by = ?, version = version + 1
WHERE engagement_id = ?;

-- name: GetReportTemplateVersionForReport :one
-- scope: unscoped: organization-wide: report templates are organization-wide
-- Locked for share: the version cannot be deleted before the report
-- version that references it commits.
SELECT id, template_id, data_schema, kind
FROM report_template_versions
WHERE id = ?
FOR SHARE;

-- name: CountReportVersions :one
-- scope: locked-by: LockEngagement
-- All versions and those whose job has not finished.
SELECT COUNT(*) AS total,
       CAST(COALESCE(SUM(r.status = 'pending' AND j.state IN ('queued', 'running')), 0) AS UNSIGNED) AS unfinished
FROM report_versions r
LEFT JOIN jobs j ON j.id = r.job_id
WHERE r.engagement_id = ?;

-- name: NextReportNumber :exec
-- scope: locked-by: LockEngagement
-- Counts the next report number; updated_at stays, it is not an edit.
UPDATE engagements SET last_report_number = last_report_number + 1, updated_at = updated_at WHERE id = ?;

-- name: GetLastReportNumber :one
-- scope: locked-by: LockEngagement
SELECT last_report_number FROM engagements WHERE id = ?;

-- name: CreateReportVersion :exec
-- scope: locked-by: LockEngagement
INSERT INTO report_versions (id, engagement_id, number, kind, retest_id, original_report_version_id,
                             template_version_id, locale, include_authorizations,
                             final_findings_only, include_cwe, docx, generated_at, requested_by, job_id, diagnostics)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '');

-- name: GetRetestReportRound :one
-- scope: locked-by: LockEngagement
-- The state of the round a retest report is asked for.
SELECT number, state
FROM retests
WHERE id = ? AND engagement_id = ?;

-- name: GetRetestReportOriginal :one
-- scope: locked-by: LockEngagement
-- The report version a retest report refers to. Final versions never
-- change, so a shared lock is enough.
SELECT id, number, kind, finalized_at
FROM report_versions
WHERE id = ? AND engagement_id = ?
FOR SHARE;

-- name: CountRetestFindingsNotInReport :one
-- scope: locked-by: LockEngagement
-- The findings of a round that a report version does not contain.
SELECT COUNT(*) AS n
FROM retest_findings rf
WHERE rf.retest_id = sqlc.arg(retest_id) AND rf.engagement_id = sqlc.arg(engagement_id)
  AND NOT EXISTS (SELECT 1 FROM report_version_findings m
                  WHERE m.report_version_id = sqlc.arg(report_version_id) AND m.finding_id = rf.finding_id);

-- name: ListReportVersions :many
-- With the template and the state of the render job: a pending version
-- whose job is gone or finished failed (abandoned).
SELECT r.id, r.number, r.kind, r.retest_id, rt.number AS retest_number, r.original_report_version_id,
       o.number AS original_number, o.pdf_sha256 AS original_pdf_sha256,
       EXISTS (SELECT 1 FROM report_versions n
               WHERE n.engagement_id = r.engagement_id AND n.kind = 'report' AND n.finalized_at IS NOT NULL
                 AND n.number > o.number) AS original_superseded,
       r.template_version_id, tv.number AS template_version_number, t.name AS template_name,
       r.locale, r.include_authorizations, r.final_findings_only, r.include_cwe, r.docx, r.generated_at,
       r.requested_by, q.display_name AS requested_by_name, r.status, r.attachment_id, r.pdf_sha256, r.pdf_size,
       r.data_sha256, r.docx_sha256, r.docx_size, r.findings, r.findings_not_final, r.translation_needed, r.assets_out_of_scope,
       r.cvss_stale, r.catalog_fallbacks,
       r.error_code, r.diagnostics, r.finalized_by, fu.display_name AS finalized_by_name, r.finalized_at,
       r.approved, r.version, r.created_at, j.state AS job_state, j.error_code AS job_error_code,
       p.published_by, pu.display_name AS published_by_name, p.published_at,
       p.withdrawn_by, wu.display_name AS withdrawn_by_name, p.withdrawn_at
FROM report_versions r
JOIN report_template_versions tv ON tv.id = r.template_version_id
JOIN report_templates t ON t.id = tv.template_id
JOIN users q ON q.id = r.requested_by
LEFT JOIN users fu ON fu.id = r.finalized_by
LEFT JOIN jobs j ON j.id = r.job_id
LEFT JOIN report_publications p ON p.report_version_id = r.id
LEFT JOIN users pu ON pu.id = p.published_by
LEFT JOIN users wu ON wu.id = p.withdrawn_by
LEFT JOIN retests rt ON rt.id = r.retest_id
LEFT JOIN report_versions o ON o.id = r.original_report_version_id
WHERE r.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = r.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY r.number DESC
LIMIT ?;

-- name: GetReportVersion :one
SELECT r.id, r.number, r.kind, r.retest_id, rt.number AS retest_number, r.original_report_version_id,
       o.number AS original_number, o.pdf_sha256 AS original_pdf_sha256,
       EXISTS (SELECT 1 FROM report_versions n
               WHERE n.engagement_id = r.engagement_id AND n.kind = 'report' AND n.finalized_at IS NOT NULL
                 AND n.number > o.number) AS original_superseded,
       r.template_version_id, tv.number AS template_version_number, t.name AS template_name,
       r.locale, r.include_authorizations, r.final_findings_only, r.include_cwe, r.docx, r.generated_at,
       r.requested_by, q.display_name AS requested_by_name, r.status, r.attachment_id, r.pdf_sha256, r.pdf_size,
       r.data_sha256, r.docx_sha256, r.docx_size, r.findings, r.findings_not_final, r.translation_needed, r.assets_out_of_scope,
       r.cvss_stale, r.catalog_fallbacks,
       r.error_code, r.diagnostics, r.finalized_by, fu.display_name AS finalized_by_name, r.finalized_at,
       r.approved, r.version, r.created_at, j.state AS job_state, j.error_code AS job_error_code,
       p.published_by, pu.display_name AS published_by_name, p.published_at,
       p.withdrawn_by, wu.display_name AS withdrawn_by_name, p.withdrawn_at
FROM report_versions r
JOIN report_template_versions tv ON tv.id = r.template_version_id
JOIN report_templates t ON t.id = tv.template_id
JOIN users q ON q.id = r.requested_by
LEFT JOIN users fu ON fu.id = r.finalized_by
LEFT JOIN jobs j ON j.id = r.job_id
LEFT JOIN report_publications p ON p.report_version_id = r.id
LEFT JOIN users pu ON pu.id = p.published_by
LEFT JOIN users wu ON wu.id = p.withdrawn_by
LEFT JOIN retests rt ON rt.id = r.retest_id
LEFT JOIN report_versions o ON o.id = r.original_report_version_id
WHERE r.id = sqlc.arg(id) AND r.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = r.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: LockReportVersion :one
-- scope: locked-by: LockEngagement, LockEngagementForChange
-- original_superseded: a newer final report than the one a retest report
-- refers to exists now. original_published: the original is
-- published and not withdrawn; retest_reports_published: published retest
-- reports refer to this version. Both are read
-- under the engagement lock that publication and withdrawal take.
SELECT r.id, r.number, r.kind, r.status, r.attachment_id, r.docx_attachment_id, r.requested_by, r.findings_not_final, r.translation_needed,
       r.assets_out_of_scope, r.cvss_stale, r.catalog_fallbacks, r.finalized_at, r.version,
       EXISTS (SELECT 1 FROM report_versions n
               WHERE n.engagement_id = r.engagement_id AND n.kind = 'report' AND n.finalized_at IS NOT NULL
                 AND n.number > o.number) AS original_superseded,
       EXISTS (SELECT 1 FROM report_publications op
               WHERE op.report_version_id = r.original_report_version_id AND op.engagement_id = r.engagement_id
                 AND op.withdrawn_at IS NULL) AS original_published,
       (SELECT COUNT(*) FROM report_versions x
        JOIN report_publications xp ON xp.report_version_id = x.id AND xp.engagement_id = x.engagement_id
        WHERE x.engagement_id = r.engagement_id AND x.original_report_version_id = r.id
          AND xp.withdrawn_at IS NULL) AS retest_reports_published
FROM report_versions r
LEFT JOIN report_versions o ON o.id = r.original_report_version_id
WHERE r.id = sqlc.arg(id) AND r.engagement_id = sqlc.arg(engagement_id)
FOR UPDATE OF r;

-- name: FinalizeReportVersion :exec
-- scope: locked-by: LockEngagement
UPDATE report_versions
SET finalized_by = ?, finalized_at = ?, approved = ?, version = version + 1
WHERE id = ? AND engagement_id = ?;

-- name: DeleteReportVersion :exec
-- scope: locked-by: LockEngagement
DELETE FROM report_versions
WHERE id = ? AND engagement_id = ?;

-- name: GetReportVersionForJob :one
-- scope: unscoped: job: render job, keyed by the version ID of its payload
SELECT r.id, r.engagement_id, r.number, r.kind, r.retest_id, r.original_report_version_id,
       r.template_version_id, tv.template_id, tv.kind AS template_kind, r.locale,
       r.include_authorizations, r.final_findings_only, r.include_cwe, r.docx, r.generated_at, r.requested_by, r.status
FROM report_versions r
JOIN report_template_versions tv ON tv.id = r.template_version_id
WHERE r.id = ?;

-- name: LockReportVersionForJob :one
-- scope: unscoped: job: render job, keyed by the version ID of its payload
SELECT status
FROM report_versions
WHERE id = ? AND engagement_id = ?
FOR UPDATE;

-- name: CompleteReportVersion :execrows
-- scope: unscoped: job: render job, keyed by the version ID of its payload
UPDATE report_versions
SET status = 'ready', attachment_id = ?, pdf_sha256 = ?, pdf_size = ?, data_sha256 = ?,
    docx_attachment_id = ?, docx_sha256 = ?, docx_size = ?, findings = ?,
    findings_not_final = ?, translation_needed = ?, assets_out_of_scope = ?, cvss_stale = ?, catalog_fallbacks = ?,
    version = version + 1
WHERE id = ? AND engagement_id = ? AND status = 'pending';

-- name: FailReportVersion :execrows
-- scope: unscoped: job: render job, keyed by the version ID of its payload
UPDATE report_versions
SET status = 'failed', error_code = ?, diagnostics = ?, version = version + 1
WHERE id = ? AND status = 'pending';

-- name: ReportTemplateVersionInUse :one
-- scope: unscoped: admin-only: template administration counts references only
SELECT COUNT(*) AS n
FROM report_versions
WHERE template_version_id = ?;

-- name: CountEngagementReportVersions :one
-- scope: locked-by: LockEngagementForChange
SELECT COUNT(*) AS n
FROM report_versions
WHERE engagement_id = ?;

-- name: PurgeRetestReportVersions :exec
-- scope: locked-by: LockEngagementForChange
-- Before the reports they refer to and before the rounds.
DELETE FROM report_versions
WHERE engagement_id = ? AND kind = 'retest';

-- name: PurgeReportVersions :exec
-- scope: locked-by: LockEngagementForChange
-- Before the files: a version references its PDF and DOCX.
DELETE FROM report_versions
WHERE engagement_id = ?;

-- name: PurgeReportSummary :exec
-- scope: locked-by: LockEngagementForChange
DELETE FROM report_summaries
WHERE engagement_id = ?;

-- Delivery: publications to the portal and the download
-- record of every PDF and DOCX.

-- name: LockReportPublication :one
-- scope: locked-by: LockEngagement, LockEngagementForChange
SELECT report_version_id, withdrawn_at
FROM report_publications
WHERE report_version_id = sqlc.arg(report_version_id) AND engagement_id = sqlc.arg(engagement_id)
FOR UPDATE;

-- name: CreateReportPublication :exec
-- scope: locked-by: LockEngagementForChange
INSERT INTO report_publications (report_version_id, engagement_id, published_by, published_at)
VALUES (?, ?, ?, ?);

-- name: RepublishReport :exec
-- scope: locked-by: LockEngagementForChange
UPDATE report_publications
SET published_by = ?, published_at = ?, withdrawn_by = NULL, withdrawn_at = NULL
WHERE report_version_id = ? AND engagement_id = ?;

-- name: WithdrawReportPublication :exec
-- scope: locked-by: LockEngagement
UPDATE report_publications
SET withdrawn_by = ?, withdrawn_at = ?
WHERE report_version_id = ? AND engagement_id = ? AND withdrawn_at IS NULL;

-- name: GetReportForDownload :one
-- The PDF of a ready version and its file key, for a download within the
-- scope.
SELECT r.number, r.locale, r.attachment_id, r.pdf_sha256, r.pdf_size,
       f.filename, f.content_type, f.size_bytes, f.sha256 AS file_sha256, f.key_id, f.wrapped_dek,
       f.uploaded_by, f.created_at AS file_created_at
FROM report_versions r
JOIN attachments f ON f.id = r.attachment_id AND f.engagement_id = r.engagement_id AND f.purpose = 'report'
WHERE r.id = sqlc.arg(id) AND r.engagement_id = sqlc.arg(engagement_id) AND r.status = 'ready'
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = r.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: CreateReportDownload :exec
-- scope: locked-by: GetReportForDownload, PortalGetReportForDownload, GetReportDOCXForDownload, PortalGetReportDOCXForDownload
INSERT INTO report_downloads (id, engagement_id, report_version_id, user_id, surface, format, sha256, downloaded_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?);

-- name: ListReportDownloads :many
-- The downloads of a version, newest first.
SELECT d.id, d.user_id, u.display_name, d.surface, d.format, d.sha256, d.downloaded_at
FROM report_downloads d
JOIN users u ON u.id = d.user_id
WHERE d.report_version_id = sqlc.arg(report_version_id) AND d.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = d.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY d.downloaded_at DESC, d.id DESC
LIMIT ?;

-- name: CountEngagementReportDownloads :one
-- scope: locked-by: LockEngagementForChange
SELECT COUNT(*) AS n
FROM report_downloads
WHERE engagement_id = ?;

-- name: CountEngagementReportPublications :one
-- scope: locked-by: LockEngagementForChange
SELECT COUNT(*) AS n
FROM report_publications
WHERE engagement_id = ?;

-- name: PurgeReportDownloads :exec
-- scope: locked-by: LockEngagementForChange
DELETE FROM report_downloads
WHERE engagement_id = ?;

-- name: PurgeReportPublications :exec
-- scope: locked-by: LockEngagementForChange
DELETE FROM report_publications
WHERE engagement_id = ?;

-- name: PortalListPublishedReports :many
-- The published final versions of an engagement of the portal user's
-- client, newest first.
SELECT r.id, r.number, r.kind, rt.number AS retest_number, o.number AS original_number,
       o.pdf_sha256 AS original_pdf_sha256, r.locale, r.pdf_sha256, r.pdf_size, r.docx_sha256, r.docx_size,
       r.generated_at, p.published_at
FROM report_versions r
JOIN report_publications p ON p.report_version_id = r.id AND p.withdrawn_at IS NULL
JOIN engagements e ON e.id = r.engagement_id
LEFT JOIN retests rt ON rt.id = r.retest_id
LEFT JOIN report_versions o ON o.id = r.original_report_version_id
WHERE r.engagement_id = sqlc.arg(engagement_id)
  AND e.client_id = sqlc.arg(portal_client_id)
  AND e.state NOT IN ('draft', 'purged')
  AND r.finalized_at IS NOT NULL AND r.status = 'ready'
ORDER BY r.number DESC
LIMIT ?;

-- name: PortalGetReportForDownload :one
-- A published final version of an engagement of the portal user's client,
-- with its PDF's file key.
SELECT r.number, r.locale, r.attachment_id, r.pdf_sha256, r.pdf_size,
       f.filename, f.content_type, f.size_bytes, f.sha256 AS file_sha256, f.key_id, f.wrapped_dek,
       f.uploaded_by, f.created_at AS file_created_at
FROM report_versions r
JOIN report_publications p ON p.report_version_id = r.id AND p.withdrawn_at IS NULL
JOIN engagements e ON e.id = r.engagement_id
JOIN attachments f ON f.id = r.attachment_id AND f.engagement_id = r.engagement_id AND f.purpose = 'report'
WHERE r.id = sqlc.arg(id) AND r.engagement_id = sqlc.arg(engagement_id)
  AND e.client_id = sqlc.arg(portal_client_id)
  AND e.state NOT IN ('draft', 'purged')
  AND r.finalized_at IS NOT NULL AND r.status = 'ready';

-- name: PortalListReportDownloads :many
-- The portal downloads of an engagement of the portal user's client (its
-- own organization's people), newest first.
SELECT d.report_version_id, u.display_name, d.format, d.downloaded_at
FROM report_downloads d
JOIN users u ON u.id = d.user_id
JOIN engagements e ON e.id = d.engagement_id
WHERE d.engagement_id = sqlc.arg(engagement_id)
  AND e.client_id = sqlc.arg(portal_client_id)
  AND e.state NOT IN ('draft', 'purged')
  AND d.surface = 'portal'
ORDER BY d.downloaded_at DESC, d.id DESC
LIMIT ?;

-- name: GetReportDOCXForDownload :one
-- The DOCX of a ready version and its file key, for a download within the
-- scope.
SELECT r.number, r.locale, r.docx_attachment_id, r.docx_sha256, r.docx_size,
       f.filename, f.content_type, f.size_bytes, f.sha256 AS file_sha256, f.key_id, f.wrapped_dek,
       f.uploaded_by, f.created_at AS file_created_at
FROM report_versions r
JOIN attachments f ON f.id = r.docx_attachment_id AND f.engagement_id = r.engagement_id AND f.purpose = 'report_docx'
WHERE r.id = sqlc.arg(id) AND r.engagement_id = sqlc.arg(engagement_id) AND r.status = 'ready'
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = r.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: PortalGetReportDOCXForDownload :one
-- The DOCX of a published final version of an engagement of the portal
-- user's client, with its file key.
SELECT r.number, r.locale, r.docx_attachment_id, r.docx_sha256, r.docx_size,
       f.filename, f.content_type, f.size_bytes, f.sha256 AS file_sha256, f.key_id, f.wrapped_dek,
       f.uploaded_by, f.created_at AS file_created_at
FROM report_versions r
JOIN report_publications p ON p.report_version_id = r.id AND p.withdrawn_at IS NULL
JOIN engagements e ON e.id = r.engagement_id
JOIN attachments f ON f.id = r.docx_attachment_id AND f.engagement_id = r.engagement_id AND f.purpose = 'report_docx'
WHERE r.id = sqlc.arg(id) AND r.engagement_id = sqlc.arg(engagement_id)
  AND e.client_id = sqlc.arg(portal_client_id)
  AND e.state NOT IN ('draft', 'purged')
  AND r.finalized_at IS NOT NULL AND r.status = 'ready';