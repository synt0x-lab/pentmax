-- Report templates. Organization-wide and admin-only, not
-- engagement-bound, so no query scope.

-- name: CreateReportTemplate :exec
INSERT INTO report_templates (id, name, builtin)
VALUES (?, ?, ?);

-- name: GetReportTemplateByName :one
SELECT id, name, builtin
FROM report_templates
WHERE name = ?;

-- name: LockReportTemplate :one
-- Serializes the numbering of a template's versions.
SELECT id, name, builtin
FROM report_templates
WHERE id = ?
FOR UPDATE;

-- name: NextReportTemplateVersionNumber :one
SELECT CAST(COALESCE(MAX(number), 0) + 1 AS UNSIGNED) AS next_number
FROM report_template_versions
WHERE template_id = ?;

-- name: FindReportTemplateVersionBySHA256 :one
SELECT id, number
FROM report_template_versions
WHERE template_id = ? AND sha256 = ?;

-- name: CreateReportTemplateVersion :exec
INSERT INTO report_template_versions (
    id, template_id, number, title, description, sha256, size, files, locales, data_schema, kind, warnings, builtin, uploaded_by
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: ListReportTemplateVersions :many
SELECT v.id, v.template_id, t.name, v.number, v.title, v.description, v.sha256, v.size, v.files, v.locales,
       v.data_schema, v.kind, v.warnings, v.builtin, v.uploaded_by, COALESCE(u.display_name, '') AS uploader_name, v.created_at
FROM report_template_versions v
JOIN report_templates t ON t.id = v.template_id
LEFT JOIN users u ON u.id = v.uploaded_by
ORDER BY t.name, v.number DESC;

-- name: GetReportTemplateVersion :one
SELECT v.id, v.template_id, t.name, v.number, v.title, v.description, v.sha256, v.size, v.files, v.locales,
       v.data_schema, v.kind, v.warnings, v.builtin, v.uploaded_by, COALESCE(u.display_name, '') AS uploader_name, v.created_at
FROM report_template_versions v
JOIN report_templates t ON t.id = v.template_id
LEFT JOIN users u ON u.id = v.uploaded_by
WHERE v.id = ? AND v.template_id = ?;

-- name: ReportTemplateVersionExists :one
SELECT COUNT(*)
FROM report_template_versions
WHERE id = ?;

-- name: DeleteReportTemplateVersion :execrows
DELETE FROM report_template_versions
WHERE id = ? AND template_id = ?;

-- name: CountReportTemplateVersions :one
SELECT COUNT(*)
FROM report_template_versions
WHERE template_id = ?;

-- name: DeleteReportTemplate :exec
DELETE FROM report_templates
WHERE id = ?;
