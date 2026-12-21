-- Engagements and assignments. Every read takes the
-- internal query scope: admins reach all engagements, pentesters
-- the ones they are assigned to. Writes are admin-only routes and are keyed
-- by an engagement that was first locked through the scope in the same
-- transaction.

-- name: ListEngagements :many
-- A purged engagement (tombstone) keeps a snapshot of its client's name;
-- its client may be gone.
SELECT e.id, e.name, e.report_locale, e.state, e.state_changed_at, e.version, e.created_at, e.updated_at,
       e.client_id, c.name AS client_name, e.client_name AS client_name_snapshot,
       e.owner_id, o.display_name AS owner_name
FROM engagements e
LEFT JOIN clients c ON c.id = e.client_id
JOIN users o ON o.id = e.owner_id
WHERE (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = e.id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY e.name, e.id
LIMIT ?;

-- name: CountOpenFindings :many
-- The open findings (neither resolved nor risk-accepted) of the engagements
-- within the scope, by severity: the engagement list's summary.
SELECT f.engagement_id, f.severity, COUNT(*) AS n
FROM findings f
WHERE f.remediation_status NOT IN ('resolved', 'risk_accepted')
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = f.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
GROUP BY f.engagement_id, f.severity;

-- name: GetEngagement :one
SELECT e.id, e.name, e.description, e.report_locale, e.state, e.state_changed_at, e.version, e.created_at, e.updated_at,
       e.client_id, c.name AS client_name, e.client_name AS client_name_snapshot,
       e.owner_id, o.display_name AS owner_name,
       e.purged_at, e.purged_by, p.display_name AS purger_name, e.purge_report
FROM engagements e
LEFT JOIN clients c ON c.id = e.client_id
JOIN users o ON o.id = e.owner_id
LEFT JOIN users p ON p.id = e.purged_by
WHERE e.id = sqlc.arg(id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = e.id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: LockEngagement :one
-- Locks an engagement for a change of its content (scope, files, rules of
-- engagement). A purged engagement has no content: it is not found. The
-- caller refuses a closed or cancelled one (lifecycle.Frozen) unless the
-- change is allowed after closure. The report locale picks the translation
-- of a finding copied from the library.
SELECT e.id, e.report_locale, e.state, e.version
FROM engagements e
WHERE e.id = sqlc.arg(id)
  AND e.state <> 'purged'
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = e.id AND a.user_id = sqlc.arg(scope_user_id)))
FOR UPDATE;

-- name: LockEngagementForChange :one
-- Locks an engagement for a change of the engagement itself, whatever its
-- state; the caller compares the version and refuses tombstones.
SELECT e.id, e.name, e.description, e.report_locale, e.owner_id, e.state, e.state_changed_at, e.client_id, e.version
FROM engagements e
WHERE e.id = sqlc.arg(id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = e.id AND a.user_id = sqlc.arg(scope_user_id)))
FOR UPDATE;

-- name: ListAssignments :many
SELECT a.user_id, u.email, u.display_name, u.role, u.deactivated_at, a.created_at
FROM engagement_assignments a
JOIN users u ON u.id = a.user_id
WHERE a.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments s
                  WHERE s.engagement_id = a.engagement_id AND s.user_id = sqlc.arg(scope_user_id)))
ORDER BY u.display_name, u.id;

-- name: CreateEngagement :exec
-- scope: unscoped: admin-only: inserts a new engagement, the client is locked in the same transaction
INSERT INTO engagements (id, client_id, name, description, report_locale, owner_id)
VALUES (?, ?, ?, ?, ?, ?);

-- name: UpdateEngagement :exec
-- scope: locked-by: LockEngagementForChange
UPDATE engagements
SET name = ?, description = ?, report_locale = ?, owner_id = ?, version = version + 1
WHERE id = ?;

-- name: DeleteEngagement :exec
-- scope: locked-by: LockEngagementForChange
-- Assignments are deleted by the foreign key (ON DELETE CASCADE).
DELETE FROM engagements
WHERE id = ?;

-- name: CountAssignments :one
-- scope: locked-by: LockEngagementForChange
SELECT COUNT(*) AS n
FROM engagement_assignments
WHERE engagement_id = ?;

-- name: AddAssignment :execrows
-- scope: locked-by: LockEngagementForChange, GetEngagement
-- On creation, the new engagement is read back through the caller's scope.
-- Idempotent: 0 rows when the user is already assigned.
INSERT IGNORE INTO engagement_assignments (engagement_id, user_id)
VALUES (?, ?);

-- name: RemoveAssignment :execrows
-- scope: locked-by: LockEngagementForChange
DELETE FROM engagement_assignments
WHERE engagement_id = ? AND user_id = ?;

-- name: GetAssignee :one
-- A user to be assigned or made owner; locked so that a concurrent
-- deactivation is ordered before or after the assignment.
SELECT id, role, deactivated_at
FROM users
WHERE id = ?
FOR SHARE;
