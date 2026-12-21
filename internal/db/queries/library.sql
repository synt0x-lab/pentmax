-- The finding library. The library is organization-wide:
-- its tables are not engagement-bound and take no query scope. Every
-- internal user may read and extend it; the route policies decide who may
-- delete. Writes lock the template row first (LockTemplate), so a template
-- and its translations change together and in one order.

-- name: ListTemplates :many
-- One row per template with its title in en, or in the source locale when
-- it has no en translation, and the locales of its translations,
-- comma-separated in ascending order.
SELECT t.id, t.source_locale, t.severity, t.cvss_vector, t.cvss_tenths, t.severity_source, t.version,
       t.created_at, t.updated_at,
       COALESCE(en.title, src.title) AS title,
       (SELECT GROUP_CONCAT(tr.locale ORDER BY tr.locale SEPARATOR ',')
        FROM finding_template_translations tr WHERE tr.template_id = t.id) AS locales
FROM finding_templates t
JOIN finding_template_translations src ON src.template_id = t.id AND src.locale = t.source_locale
LEFT JOIN finding_template_translations en ON en.template_id = t.id AND en.locale = 'en'
ORDER BY COALESCE(en.title, src.title), t.id
LIMIT ?;

-- name: GetTemplate :one
SELECT t.id, t.source_locale, t.severity, t.cvss_vector, t.cvss_tenths, t.severity_source, t.severity_reason,
       t.created_by, cu.display_name AS creator_name, t.updated_by, uu.display_name AS updater_name,
       t.version, t.created_at, t.updated_at
FROM finding_templates t
JOIN users cu ON cu.id = t.created_by
JOIN users uu ON uu.id = t.updated_by
WHERE t.id = ?;

-- name: ListTemplateTranslations :many
SELECT tr.locale, tr.title, tr.description, tr.impact, tr.recommendation, tr.refs, tr.docs, tr.docs_version,
       tr.updated_by, u.display_name AS updater_name, tr.updated_at
FROM finding_template_translations tr
JOIN users u ON u.id = tr.updated_by
WHERE tr.template_id = ?
ORDER BY tr.locale;

-- name: LockTemplate :one
SELECT id, source_locale, severity, cvss_vector, severity_source, severity_reason, version
FROM finding_templates
WHERE id = ?
FOR UPDATE;

-- name: ShareTemplate :one
-- Read lock for copying a template into a finding: changes of the template
-- or its translations wait until the copy commits, so the copy matches the
-- recorded version.
SELECT id, source_locale, severity, cvss_vector, cvss_tenths, severity_source, severity_reason, version
FROM finding_templates
WHERE id = ?
FOR SHARE;

-- name: CountTemplates :one
SELECT COUNT(*) AS n FROM finding_templates;

-- name: CreateTemplate :exec
INSERT INTO finding_templates (id, source_locale, severity, cvss_vector, cvss_tenths, severity_source, severity_reason,
                               created_by, updated_by)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: UpdateTemplate :exec
UPDATE finding_templates
SET severity = ?, cvss_vector = ?, cvss_tenths = ?, severity_source = ?, severity_reason = ?,
    updated_by = ?, version = version + 1
WHERE id = ?;

-- name: TouchTemplate :exec
-- A translation changed: the template gets a new version.
UPDATE finding_templates
SET updated_by = ?, version = version + 1
WHERE id = ?;

-- name: DeleteTemplate :exec
DELETE FROM finding_templates WHERE id = ?;

-- name: GetTemplateTranslation :one
SELECT locale, title, description, impact, recommendation, refs, docs, docs_version
FROM finding_template_translations
WHERE template_id = ? AND locale = ?;

-- name: CreateTemplateTranslation :exec
INSERT INTO finding_template_translations (template_id, locale, title, description, impact, recommendation, refs,
                                           docs, docs_version, updated_by)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: UpdateTemplateTranslation :exec
UPDATE finding_template_translations
SET title = ?, description = ?, impact = ?, recommendation = ?, refs = ?, docs = ?, docs_version = ?, updated_by = ?
WHERE template_id = ? AND locale = ?;

-- name: DeleteTemplateTranslation :exec
DELETE FROM finding_template_translations
WHERE template_id = ? AND locale = ?;

-- name: CountTemplateTranslations :one
SELECT COUNT(*) AS n FROM finding_template_translations WHERE template_id = ?;
