-- Search. Each kind is one full-text query in boolean
-- mode over the full-text indexes (ft_*). The query text is built by
-- package search from the user's words, never passed through. Reads of
-- engagement data take the internal query scope. Results are
-- ordered by their last change, not by relevance: the relevance of a row
-- depends on the whole table, including engagements the reader cannot see.

-- name: SearchEngagements :many
SELECT e.id, e.name, e.description, e.state, c.name AS client_name, e.updated_at
FROM engagements e
LEFT JOIN clients c ON c.id = e.client_id
WHERE MATCH (e.name, e.description) AGAINST (sqlc.arg(query) IN BOOLEAN MODE)
  AND e.state <> 'purged'
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = e.id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY e.updated_at DESC, e.id
LIMIT ?;

-- name: SearchFindings :many
SELECT f.id, f.engagement_id, e.name AS engagement_name, f.title, f.severity, f.status,
       f.description, f.impact, f.recommendation, f.refs, f.updated_at
FROM findings f
JOIN engagements e ON e.id = f.engagement_id
WHERE MATCH (f.title, f.description, f.impact, f.recommendation, f.refs) AGAINST (sqlc.arg(query) IN BOOLEAN MODE)
  AND e.state <> 'purged'
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = f.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY f.updated_at DESC, f.id
LIMIT ?;

-- name: SearchTemplates :many
-- The finding library is organization-wide.
SELECT tr.template_id, tr.locale, tr.title, tr.description, tr.impact, tr.recommendation, tr.refs, t.severity,
       tr.updated_at
FROM finding_template_translations tr
JOIN finding_templates t ON t.id = tr.template_id
WHERE MATCH (tr.title, tr.description, tr.impact, tr.recommendation, tr.refs) AGAINST (sqlc.arg(query) IN BOOLEAN MODE)
ORDER BY tr.updated_at DESC, tr.template_id, tr.locale
LIMIT ?;

-- name: SearchClients :many
-- Names only, never notes. Pentesters find the clients of the engagements
-- they are assigned to, like ListClients.
SELECT c.id, c.name, c.updated_at
FROM clients c
WHERE MATCH (c.name) AGAINST (sqlc.arg(query) IN BOOLEAN MODE)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagements e
                  JOIN engagement_assignments a ON a.engagement_id = e.id
                  WHERE e.client_id = c.id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY c.updated_at DESC, c.id
LIMIT ?;
