-- Tool imports. Reads take the internal query
-- scope over the engagement. Writes are keyed by an engagement
-- that was first locked through the scope in the same transaction
-- (engagements.sql, LockEngagement).

-- name: ListToolImports :many
SELECT t.id, t.tool, t.filename, t.finding_count, t.host_count, t.created_by, u.display_name AS creator_name,
       t.created_at, t.expires_at
FROM tool_imports t
JOIN users u ON u.id = t.created_by
WHERE t.engagement_id = sqlc.arg(engagement_id) AND t.expires_at > sqlc.arg(now)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = t.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY t.created_at, t.id;

-- name: GetToolImport :one
SELECT t.id, t.tool, t.filename, t.finding_count, t.host_count, t.content, t.created_by,
       u.display_name AS creator_name, t.created_at, t.expires_at
FROM tool_imports t
JOIN users u ON u.id = t.created_by
WHERE t.id = sqlc.arg(id) AND t.engagement_id = sqlc.arg(engagement_id) AND t.expires_at > sqlc.arg(now)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = t.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: CountToolImports :one
-- scope: locked-by: LockEngagement, LockEngagementForChange
SELECT COUNT(*) AS n
FROM tool_imports
WHERE engagement_id = ?;

-- name: CreateToolImport :exec
-- scope: locked-by: LockEngagement
INSERT INTO tool_imports (id, engagement_id, tool, filename, finding_count, host_count, content, created_by,
                          created_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: LockToolImport :one
-- scope: locked-by: LockEngagement
SELECT id, tool, content, expires_at
FROM tool_imports
WHERE id = ? AND engagement_id = ?
FOR UPDATE;

-- name: DeleteToolImport :exec
-- scope: locked-by: LockEngagement
DELETE FROM tool_imports
WHERE id = ? AND engagement_id = ?;

-- name: PurgeToolImports :exec
-- scope: locked-by: LockEngagementForChange
DELETE FROM tool_imports
WHERE engagement_id = ?;

-- name: DeleteExpiredToolImports :execrows
-- scope: unscoped: maintenance: the maintenance loop deletes expired imports of every engagement
DELETE FROM tool_imports
WHERE expires_at <= ?
LIMIT 100;
