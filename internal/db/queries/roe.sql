-- Rules of engagement: testing authorizations, testing
-- windows and emergency contacts. Reads take the internal query scope
-- over the record's engagement. Writes are keyed by an
-- engagement that was first locked through the scope in the same
-- transaction (engagements.sql, LockEngagement).

-- name: ListTestingAuthorizations :many
SELECT t.id, t.kind, t.granted_by, t.granted_at, t.valid_from, t.valid_until, t.notes,
       t.recorded_by, u.display_name AS recorder_name, t.version, t.created_at, t.updated_at
FROM testing_authorizations t
JOIN users u ON u.id = t.recorded_by
WHERE t.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = t.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY t.granted_at DESC, t.id DESC
LIMIT ?;

-- name: GetTestingAuthorization :one
SELECT t.id, t.kind, t.granted_by, t.granted_at, t.valid_from, t.valid_until, t.notes,
       t.recorded_by, u.display_name AS recorder_name, t.version, t.created_at, t.updated_at
FROM testing_authorizations t
JOIN users u ON u.id = t.recorded_by
WHERE t.id = sqlc.arg(id) AND t.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = t.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: CheckTestingAuthorization :one
-- Whether an authorization exists within the scope (before an upload
-- streams a document for it).
SELECT t.id
FROM testing_authorizations t
WHERE t.id = sqlc.arg(id) AND t.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = t.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: LockTestingAuthorization :one
-- scope: locked-by: LockEngagement
SELECT id, kind, granted_by, granted_at, valid_from, valid_until, notes, version
FROM testing_authorizations
WHERE id = ? AND engagement_id = ?
FOR UPDATE;

-- name: CountTestingAuthorizations :one
-- scope: locked-by: LockEngagement
SELECT COUNT(*) AS n
FROM testing_authorizations
WHERE engagement_id = ?;

-- name: CreateTestingAuthorization :exec
-- scope: locked-by: LockEngagement
INSERT INTO testing_authorizations (id, engagement_id, kind, granted_by, granted_at, valid_from, valid_until, notes, recorded_by)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: UpdateTestingAuthorization :exec
-- scope: locked-by: LockEngagement
UPDATE testing_authorizations
SET kind = ?, granted_by = ?, granted_at = ?, valid_from = ?, valid_until = ?, notes = ?, version = version + 1
WHERE id = ? AND engagement_id = ?;

-- name: DeleteTestingAuthorization :exec
-- scope: locked-by: LockEngagement
-- Its documents are deleted by the foreign key (ON DELETE CASCADE).
DELETE FROM testing_authorizations
WHERE id = ? AND engagement_id = ?;

-- name: CountRulesOfEngagement :one
-- scope: locked-by: LockEngagementForChange
-- For the record of a deleted engagement.
SELECT
    (SELECT COUNT(*) FROM testing_authorizations t WHERE t.engagement_id = sqlc.arg(engagement_id)) AS authorizations,
    (SELECT COUNT(*) FROM testing_windows w WHERE w.engagement_id = sqlc.arg(engagement_id)) AS windows,
    (SELECT COUNT(*) FROM emergency_contacts c WHERE c.engagement_id = sqlc.arg(engagement_id)) AS contacts;

-- name: ListTestingWindows :many
SELECT w.id, w.starts_at, w.ends_at, w.notes, w.version, w.created_at, w.updated_at
FROM testing_windows w
WHERE w.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = w.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY w.starts_at, w.ends_at, w.id
LIMIT ?;

-- name: GetTestingWindow :one
SELECT w.id, w.starts_at, w.ends_at, w.notes, w.version, w.created_at, w.updated_at
FROM testing_windows w
WHERE w.id = sqlc.arg(id) AND w.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = w.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: LockTestingWindow :one
-- scope: locked-by: LockEngagement
SELECT id, starts_at, ends_at, notes, version
FROM testing_windows
WHERE id = ? AND engagement_id = ?
FOR UPDATE;

-- name: CountTestingWindows :one
-- scope: locked-by: LockEngagement
SELECT COUNT(*) AS n
FROM testing_windows
WHERE engagement_id = ?;

-- name: CreateTestingWindow :exec
-- scope: locked-by: LockEngagement
INSERT INTO testing_windows (id, engagement_id, starts_at, ends_at, notes)
VALUES (?, ?, ?, ?, ?);

-- name: UpdateTestingWindow :exec
-- scope: locked-by: LockEngagement
UPDATE testing_windows
SET starts_at = ?, ends_at = ?, notes = ?, version = version + 1
WHERE id = ? AND engagement_id = ?;

-- name: DeleteTestingWindow :exec
-- scope: locked-by: LockEngagement
DELETE FROM testing_windows
WHERE id = ? AND engagement_id = ?;

-- name: ListEmergencyContacts :many
SELECT c.id, c.name, c.role, c.phone, c.email, c.notes, c.version, c.created_at, c.updated_at
FROM emergency_contacts c
WHERE c.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = c.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY c.name, c.id
LIMIT ?;

-- name: GetEmergencyContact :one
SELECT c.id, c.name, c.role, c.phone, c.email, c.notes, c.version, c.created_at, c.updated_at
FROM emergency_contacts c
WHERE c.id = sqlc.arg(id) AND c.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = c.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: LockEmergencyContact :one
-- scope: locked-by: LockEngagement
SELECT id, name, role, phone, email, notes, version
FROM emergency_contacts
WHERE id = ? AND engagement_id = ?
FOR UPDATE;

-- name: CountEmergencyContacts :one
-- scope: locked-by: LockEngagement
SELECT COUNT(*) AS n
FROM emergency_contacts
WHERE engagement_id = ?;

-- name: CreateEmergencyContact :exec
-- scope: locked-by: LockEngagement
INSERT INTO emergency_contacts (id, engagement_id, name, role, phone, email, notes)
VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: UpdateEmergencyContact :exec
-- scope: locked-by: LockEngagement
UPDATE emergency_contacts
SET name = ?, role = ?, phone = ?, email = ?, notes = ?, version = version + 1
WHERE id = ? AND engagement_id = ?;

-- name: DeleteEmergencyContact :exec
-- scope: locked-by: LockEngagement
DELETE FROM emergency_contacts
WHERE id = ? AND engagement_id = ?;
