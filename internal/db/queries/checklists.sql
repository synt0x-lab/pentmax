-- Checklists. Templates are organization-wide like the
-- finding library and take no query scope. Runs, items and their finding
-- links are engagement-bound: reads take the internal query scope,
-- writes are keyed by an engagement that was first locked
-- through the scope in the same transaction (engagements.sql,
-- LockEngagement).

-- name: ListChecklistTemplates :many
SELECT t.id, t.builtin_key, t.name, t.description, t.item_count, t.version, t.source_name, t.source_version,
       t.source_url, t.license, t.license_url, t.created_at, t.updated_at
FROM checklist_templates t
ORDER BY t.name, t.id
LIMIT ?;

-- name: GetChecklistTemplate :one
-- Built-in templates have no creator or updater.
SELECT t.id, t.builtin_key, t.name, t.description, t.content, t.item_count, t.created_by,
       cu.display_name AS creator_name, t.updated_by, uu.display_name AS updater_name, t.version, t.source_name,
       t.source_version, t.source_url, t.license, t.license_url, t.created_at, t.updated_at
FROM checklist_templates t
LEFT JOIN users cu ON cu.id = t.created_by
LEFT JOIN users uu ON uu.id = t.updated_by
WHERE t.id = ?;

-- name: LockChecklistTemplate :one
SELECT id, builtin_key, item_count, version
FROM checklist_templates
WHERE id = ?
FOR UPDATE;

-- name: ShareChecklistTemplate :one
-- Read lock for copying a template into a run: a change of the template
-- waits until the copy commits, so the run matches the recorded version.
SELECT id, version
FROM checklist_templates
WHERE id = ?
FOR SHARE;

-- name: CountChecklistTemplates :one
-- Built-in templates do not count against the cap.
SELECT COUNT(*) AS n FROM checklist_templates WHERE builtin_key IS NULL;

-- name: CreateChecklistTemplate :exec
INSERT INTO checklist_templates (id, name, description, content, item_count, created_by, updated_by)
VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: UpdateChecklistTemplate :exec
-- Never a built-in template: the service refuses those first.
UPDATE checklist_templates
SET name = ?, description = ?, content = ?, item_count = ?, updated_by = ?, version = version + 1
WHERE id = ? AND builtin_key IS NULL;

-- name: DeleteChecklistTemplate :exec
-- Runs keep their items, their reference is cleared (ON DELETE SET NULL).
-- Never a built-in template: the service refuses those first.
DELETE FROM checklist_templates WHERE id = ? AND builtin_key IS NULL;

-- name: GetBuiltinChecklistTemplate :one
SELECT id, content_sha256
FROM checklist_templates
WHERE builtin_key = ?;

-- name: CreateBuiltinChecklistTemplate :exec
INSERT INTO checklist_templates (id, builtin_key, name, description, content, item_count, source_name, source_version,
                                 source_url, license, license_url, content_sha256)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: UpdateBuiltinChecklistTemplate :exec
-- A release with other content for a built-in template, locked and
-- compared by the caller: checklists made from it keep their items.
UPDATE checklist_templates
SET name = ?, description = ?, content = ?, item_count = ?, source_name = ?, source_version = ?, source_url = ?,
    license = ?, license_url = ?, content_sha256 = ?, version = version + 1
WHERE id = ? AND builtin_key IS NOT NULL;

-- name: ListChecklistRuns :many
SELECT r.id, r.name, r.template_id, r.template_version, r.created_by, u.display_name AS creator_name, r.created_at,
       CAST(COUNT(i.id) AS SIGNED) AS total,
       CAST(COALESCE(SUM(i.status = 'open'), 0) AS SIGNED) AS open_items,
       CAST(COALESCE(SUM(i.status = 'passed'), 0) AS SIGNED) AS passed_items,
       CAST(COALESCE(SUM(i.status = 'finding'), 0) AS SIGNED) AS finding_items,
       CAST(COALESCE(SUM(i.status = 'not_applicable'), 0) AS SIGNED) AS not_applicable_items
FROM checklist_runs r
JOIN users u ON u.id = r.created_by
LEFT JOIN checklist_items i ON i.run_id = r.id
WHERE r.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = r.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
GROUP BY r.id, r.name, r.template_id, r.template_version, r.created_by, u.display_name, r.created_at
ORDER BY r.created_at, r.id;

-- name: GetChecklistRun :one
SELECT r.id, r.name, r.template_id, r.template_version, r.created_by, u.display_name AS creator_name, r.created_at
FROM checklist_runs r
JOIN users u ON u.id = r.created_by
WHERE r.id = sqlc.arg(id) AND r.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = r.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: ListChecklistItems :many
SELECT i.id, i.position, i.section, i.title, i.ref, i.guidance, i.guidance_doc, i.doc_version, i.status, i.note,
       i.updated_by, u.display_name AS updater_name, i.updated_at, i.version
FROM checklist_items i
LEFT JOIN users u ON u.id = i.updated_by
WHERE i.run_id = sqlc.arg(run_id) AND i.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = i.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY i.position;

-- name: ListChecklistItemFindings :many
SELECT l.item_id, f.id, f.title, f.severity
FROM checklist_item_findings l
JOIN checklist_items i ON i.id = l.item_id
JOIN findings f ON f.id = l.finding_id
WHERE i.run_id = sqlc.arg(run_id) AND l.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = l.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY f.title, f.id;

-- name: CountChecklistRuns :one
-- scope: locked-by: LockEngagement, LockEngagementForChange
SELECT COUNT(*) AS n
FROM checklist_runs
WHERE engagement_id = ?;

-- name: CreateChecklistRun :exec
-- scope: locked-by: LockEngagement
INSERT INTO checklist_runs (id, engagement_id, name, template_id, template_version, created_by)
VALUES (?, ?, ?, ?, ?, ?);

-- name: CreateChecklistItem :exec
-- scope: locked-by: LockEngagement
INSERT INTO checklist_items (id, engagement_id, run_id, position, section, title, ref, guidance, guidance_doc,
                             doc_version, note)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '');

-- name: DeleteChecklistRun :execrows
-- scope: locked-by: LockEngagement
-- Items and links are deleted by the foreign keys (ON DELETE CASCADE).
DELETE FROM checklist_runs
WHERE id = ? AND engagement_id = ?;

-- name: CountChecklistRunItems :one
-- scope: locked-by: LockEngagement
SELECT COUNT(*) AS n
FROM checklist_items
WHERE run_id = ? AND engagement_id = ?;

-- name: LockChecklistItem :one
-- scope: locked-by: LockEngagement
SELECT id, status, note, version
FROM checklist_items
WHERE id = ? AND run_id = ? AND engagement_id = ?
FOR UPDATE;

-- name: UpdateChecklistItem :exec
-- scope: locked-by: LockEngagement
UPDATE checklist_items
SET status = ?, note = ?, updated_by = ?, updated_at = ?, version = version + 1
WHERE id = ? AND engagement_id = ?;

-- name: ListChecklistItemFindingIDs :many
-- scope: locked-by: LockEngagement
SELECT finding_id
FROM checklist_item_findings
WHERE item_id = ? AND engagement_id = ?
ORDER BY finding_id;

-- name: DeleteChecklistItemFindings :exec
-- scope: locked-by: LockEngagement
DELETE FROM checklist_item_findings
WHERE item_id = ? AND engagement_id = ?;

-- name: AddChecklistItemFinding :exec
-- scope: locked-by: LockEngagement
INSERT INTO checklist_item_findings (item_id, finding_id, engagement_id)
VALUES (?, ?, ?);

-- name: CountEngagementFindings :one
-- scope: locked-by: LockEngagement
-- How many of the given findings belong to the engagement.
SELECT COUNT(*) AS n
FROM findings
WHERE engagement_id = sqlc.arg(engagement_id) AND id IN (sqlc.slice(ids));

-- name: PurgeChecklistRuns :exec
-- scope: locked-by: LockEngagementForChange
DELETE FROM checklist_runs
WHERE engagement_id = ?;
