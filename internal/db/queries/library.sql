-- The finding library. The library is organization-wide:
-- its tables are not engagement-bound and take no query scope. Every
-- internal user may read and extend it; the route policies decide who may
-- delete. Writes lock the template row first (LockTemplate), so a template
-- and its translations change together and in one order.

-- name: ListTemplates :many
-- One row per template with its title in en, or in the source locale when
-- it has no en translation, and the locales of its translations,
-- comma-separated in ascending order.
SELECT t.id, t.source_locale, t.severity, t.cvss_vector, t.cvss_tenths, t.severity_source, t.cwe, t.version,
       t.vulnatrix_id, t.retired_since <> '' AS retired, t.created_at, t.updated_at,
       COALESCE(en.title, src.title) AS title,
       (SELECT GROUP_CONCAT(tr.locale ORDER BY tr.locale SEPARATOR ',')
        FROM finding_template_translations tr WHERE tr.template_id = t.id) AS locales
FROM finding_templates t
JOIN finding_template_translations src ON src.template_id = t.id AND src.locale = t.source_locale
LEFT JOIN finding_template_translations en ON en.template_id = t.id AND en.locale = 'en'
ORDER BY COALESCE(en.title, src.title), t.id
LIMIT ?;

-- name: GetTemplate :one
SELECT t.id, t.source_locale, t.severity, t.cvss_vector, t.cvss_tenths, t.severity_source, t.severity_reason, t.cwe,
       t.vulnatrix_id, t.vulnatrix_version, t.vulnatrix_note, t.vulnatrix_hash,
       t.retired_since, t.retired_reason, t.retired_replaced_by,
       t.created_by, cu.display_name AS creator_name, t.updated_by, uu.display_name AS updater_name,
       t.version, t.created_at, t.updated_at
FROM finding_templates t
JOIN users cu ON cu.id = t.created_by
JOIN users uu ON uu.id = t.updated_by
WHERE t.id = ?;

-- name: ListTemplateTranslations :many
SELECT tr.locale, tr.title, tr.description, tr.impact, tr.recommendation, tr.refs, tr.docs, tr.docs_version,
       tr.source_changed, tr.updated_by, u.display_name AS updater_name, tr.updated_at
FROM finding_template_translations tr
JOIN users u ON u.id = tr.updated_by
WHERE tr.template_id = ?
ORDER BY tr.locale;

-- name: LockTemplate :one
SELECT id, source_locale, severity, cvss_vector, severity_source, severity_reason, cwe, version
FROM finding_templates
WHERE id = ?
FOR UPDATE;

-- name: ShareTemplate :one
-- Read lock for copying a template into a finding: changes of the template
-- or its translations wait until the copy commits, so the copy matches the
-- recorded version.
SELECT id, source_locale, severity, cvss_vector, cvss_tenths, severity_source, severity_reason, cwe,
       vulnatrix_id, vulnatrix_version, vulnatrix_note, version
FROM finding_templates
WHERE id = ?
FOR SHARE;

-- name: CountTemplates :one
SELECT COUNT(*) AS n FROM finding_templates;

-- name: CreateTemplate :exec
INSERT INTO finding_templates (id, source_locale, severity, cvss_vector, cvss_tenths, severity_source, severity_reason,
                               cwe, created_by, updated_by)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: UpdateTemplate :exec
UPDATE finding_templates
SET severity = ?, cvss_vector = ?, cvss_tenths = ?, severity_source = ?, severity_reason = ?, cwe = ?,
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
SELECT locale, title, description, impact, recommendation, refs, docs, docs_version, source_changed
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

-- name: ClearTranslationSourceChanged :exec
-- Not a change of the text: updated_at stays.
UPDATE finding_template_translations
SET source_changed = FALSE, updated_at = updated_at
WHERE template_id = ? AND locale = ?;

-- Templates imported from Vulnatrix.

-- name: ListVulnatrixTemplates :many
-- The imported templates with their en text (every import writes one, and it
-- is the source translation, so it cannot be deleted).
SELECT t.id, t.version, t.cwe, t.severity, t.vulnatrix_id, t.vulnatrix_version, t.vulnatrix_note, t.vulnatrix_hash,
       t.retired_since, t.retired_reason, t.retired_replaced_by,
       tr.title, tr.description, tr.impact, tr.recommendation, tr.refs
FROM finding_templates t
JOIN finding_template_translations tr ON tr.template_id = t.id AND tr.locale = 'en'
WHERE t.vulnatrix_id IS NOT NULL
ORDER BY t.id;

-- name: LockVulnatrixTemplates :many
-- ListVulnatrixTemplates for an import: its decisions are checked against
-- these rows and nothing may change them until it commits.
SELECT t.id, t.version, t.cwe, t.severity, t.vulnatrix_id, t.vulnatrix_version, t.vulnatrix_note, t.vulnatrix_hash,
       t.retired_since, t.retired_reason, t.retired_replaced_by,
       tr.title, tr.description, tr.impact, tr.recommendation, tr.refs
FROM finding_templates t
JOIN finding_template_translations tr ON tr.template_id = t.id AND tr.locale = 'en'
WHERE t.vulnatrix_id IS NOT NULL
ORDER BY t.id
FOR UPDATE;

-- name: SetTemplateVulnatrix :exec
-- The import brought a template in line with a release: a new version. A
-- release that has the finding again takes the mark of a withdrawn one away.
UPDATE finding_templates
SET cwe = ?, vulnatrix_version = ?, vulnatrix_note = ?, vulnatrix_hash = ?,
    retired_since = '', retired_reason = '', retired_replaced_by = '', updated_by = ?, version = version + 1
WHERE id = ?;

-- name: RetireVulnatrixTemplate :exec
-- A release withdrew the finding: the template is marked and stays as it is.
UPDATE finding_templates
SET vulnatrix_version = ?, retired_since = ?, retired_reason = ?, retired_replaced_by = ?,
    updated_by = ?, version = version + 1
WHERE id = ?;

-- name: CreateVulnatrixTemplate :exec
INSERT INTO finding_templates (id, source_locale, severity, severity_source, cwe, vulnatrix_id, vulnatrix_version,
                               vulnatrix_note, vulnatrix_hash, created_by, updated_by)
VALUES (?, 'en', ?, 'manual', ?, ?, ?, ?, ?, ?, ?);

-- name: ConfirmTemplateVulnatrix :exec
-- A newer release has the same content: only the release moves on. Not a
-- change of the template, so its version and updated_at stay.
UPDATE finding_templates
SET vulnatrix_version = ?, vulnatrix_hash = ?, updated_at = updated_at
WHERE id = ?;

-- name: MarkTranslationsSourceChanged :exec
-- Not a change of the translations: updated_at stays.
UPDATE finding_template_translations
SET source_changed = TRUE, updated_at = updated_at
WHERE template_id = ? AND locale <> 'en';
