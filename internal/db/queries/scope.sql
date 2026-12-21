-- Scope items. Reads take the internal query scope
-- over the item's engagement. Writes are keyed by an engagement
-- that was first locked through the scope in the same transaction
-- (engagements.sql, LockEngagement).

-- name: CheckEngagement :one
-- Whether an engagement exists within the scope (a list of its scope items
-- must tell an empty scope from a foreign engagement). A purged engagement
-- has no content: it is not found.
SELECT e.id
FROM engagements e
WHERE e.id = sqlc.arg(id)
  AND e.state <> 'purged'
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = e.id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: ListScopeItems :many
SELECT s.id, s.kind, s.target, s.ports, s.in_scope, s.notes, s.version, s.created_at, s.updated_at
FROM scope_items s
WHERE s.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = s.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY s.in_scope DESC, s.kind, s.target, s.ports, s.id
LIMIT ?;

-- name: GetScopeItem :one
SELECT s.id, s.kind, s.target, s.ports, s.in_scope, s.notes, s.version, s.created_at, s.updated_at
FROM scope_items s
WHERE s.id = sqlc.arg(id) AND s.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = s.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: LockScopeItem :one
-- scope: locked-by: LockEngagement
SELECT id, kind, target, ports, in_scope, notes, version
FROM scope_items
WHERE id = ? AND engagement_id = ?
FOR UPDATE;

-- name: CountScopeItems :one
-- scope: locked-by: LockEngagement, LockEngagementForChange
SELECT COUNT(*) AS n
FROM scope_items
WHERE engagement_id = ?;

-- name: CreateScopeItem :exec
-- scope: locked-by: LockEngagement
INSERT INTO scope_items (id, engagement_id, kind, target, ports, in_scope, notes, target_key)
VALUES (?, ?, ?, ?, ?, ?, ?, ?);

-- name: UpdateScopeItem :exec
-- scope: locked-by: LockEngagement
UPDATE scope_items
SET kind = ?, target = ?, ports = ?, in_scope = ?, notes = ?, target_key = ?, version = version + 1
WHERE id = ? AND engagement_id = ?;

-- name: DeleteScopeItem :exec
-- scope: locked-by: LockEngagement
DELETE FROM scope_items
WHERE id = ? AND engagement_id = ?;
