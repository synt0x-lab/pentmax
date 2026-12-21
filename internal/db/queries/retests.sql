-- Retests: rounds of retesting published findings, their
-- findings with the team's results, requested by the client in the portal
-- or by the team. Reads take the internal or the portal query scope. Writes
-- follow a lock of the engagement through the caller's scope in the same
-- transaction.

-- name: ListRetests :many
SELECT r.id, r.number, r.state, r.note, r.requested_by, ru.display_name AS requested_by_name, r.requested_via,
       r.requested_at, r.started_by, su.display_name AS started_by_name, r.started_at, r.closed_by,
       cu.display_name AS closed_by_name, r.closed_at, r.close_reason, r.version,
       (SELECT COUNT(*) FROM retest_findings rf WHERE rf.retest_id = r.id) AS finding_count,
       (SELECT COUNT(*) FROM retest_findings rf WHERE rf.retest_id = r.id AND rf.result IS NOT NULL) AS result_count
FROM retests r
JOIN users ru ON ru.id = r.requested_by
LEFT JOIN users su ON su.id = r.started_by
LEFT JOIN users cu ON cu.id = r.closed_by
JOIN engagements e ON e.id = r.engagement_id
WHERE r.engagement_id = sqlc.arg(engagement_id)
  AND e.state <> 'purged'
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = r.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY r.number DESC
LIMIT ?;

-- name: GetRetest :one
SELECT r.id, r.number, r.state, r.note, r.requested_by, ru.display_name AS requested_by_name, r.requested_via,
       r.requested_at, r.started_by, su.display_name AS started_by_name, r.started_at, r.closed_by,
       cu.display_name AS closed_by_name, r.closed_at, r.close_reason, r.version,
       (SELECT COUNT(*) FROM retest_findings rf WHERE rf.retest_id = r.id) AS finding_count,
       (SELECT COUNT(*) FROM retest_findings rf WHERE rf.retest_id = r.id AND rf.result IS NOT NULL) AS result_count
FROM retests r
JOIN users ru ON ru.id = r.requested_by
LEFT JOIN users su ON su.id = r.started_by
LEFT JOIN users cu ON cu.id = r.closed_by
JOIN engagements e ON e.id = r.engagement_id
WHERE r.id = sqlc.arg(id) AND r.engagement_id = sqlc.arg(engagement_id)
  AND e.state <> 'purged'
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = r.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: ListRetestFindings :many
-- The findings of a round with their live title and severity, the
-- reference of the newest version that contains them, the current
-- remediation status, the result and the number of evidence pieces.
SELECT rf.finding_id, f.title, f.severity, f.remediation_status,
       CAST(COALESCE((SELECT m.ref
                      FROM report_version_findings m
                      JOIN report_versions v ON v.id = m.report_version_id
                      WHERE m.finding_id = rf.finding_id
                      ORDER BY v.number DESC
                      LIMIT 1), 0) AS UNSIGNED) AS ref,
       rf.prev_status, rf.result, rf.note, rf.doc, rf.doc_version, rf.tested_by, tu.display_name AS tested_by_name,
       rf.tested_at, rf.version,
       (SELECT COUNT(*) FROM retest_evidence x WHERE x.retest_id = rf.retest_id AND x.finding_id = rf.finding_id) AS evidence_count
FROM retest_findings rf
JOIN findings f ON f.id = rf.finding_id AND f.engagement_id = rf.engagement_id
LEFT JOIN users tu ON tu.id = rf.tested_by
WHERE rf.retest_id = sqlc.arg(retest_id) AND rf.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = rf.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY ref, f.title;

-- name: ListPublishedFindings :many
-- The findings of an engagement that a published, not withdrawn report
-- version contains, with the reference of the newest such version: what a
-- round may cover.
SELECT f.id, f.title, f.severity, f.remediation_status,
       CAST(COALESCE((SELECT m.ref
                      FROM report_version_findings m
                      JOIN report_versions v ON v.id = m.report_version_id
                      JOIN report_publications p ON p.report_version_id = v.id AND p.withdrawn_at IS NULL
                      WHERE m.finding_id = f.id
                      ORDER BY v.number DESC
                      LIMIT 1), 0) AS UNSIGNED) AS ref
FROM findings f
JOIN engagements e ON e.id = f.engagement_id
WHERE f.engagement_id = sqlc.arg(engagement_id)
  AND e.state <> 'purged'
  AND EXISTS (SELECT 1
              FROM report_version_findings m
              JOIN report_publications p ON p.report_version_id = m.report_version_id AND p.withdrawn_at IS NULL
              WHERE m.finding_id = f.id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = f.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY ref, f.title
LIMIT ?;

-- name: LockRetest :one
-- scope: locked-by: LockEngagementForChange, PortalLockEngagement
SELECT id, number, state, requested_via, version
FROM retests
WHERE id = ? AND engagement_id = ?
FOR UPDATE;

-- name: CountOpenRetests :one
-- scope: locked-by: LockEngagementForChange, PortalLockEngagement
-- Requested or in progress: at most one per engagement.
SELECT COUNT(*) AS n
FROM retests
WHERE engagement_id = ? AND state IN ('requested', 'in_progress');

-- name: CountRetestsInProgress :one
-- scope: locked-by: LockEngagementForChange
-- A round in progress keeps the engagement in retest.
SELECT COUNT(*) AS n
FROM retests
WHERE engagement_id = ? AND state = 'in_progress';

-- name: CountRetests :one
-- scope: locked-by: LockEngagementForChange, PortalLockEngagement
SELECT COUNT(*) AS n
FROM retests
WHERE engagement_id = ?;

-- name: NextRetestNumber :exec
-- scope: locked-by: LockEngagementForChange, PortalLockEngagement
-- Counts the next retest number; updated_at stays, it is not an edit.
UPDATE engagements SET last_retest_number = last_retest_number + 1, updated_at = updated_at WHERE id = ?;

-- name: GetLastRetestNumber :one
-- scope: locked-by: LockEngagementForChange, PortalLockEngagement
SELECT last_retest_number FROM engagements WHERE id = ?;

-- name: CreateRetest :exec
-- scope: locked-by: LockEngagementForChange, PortalLockEngagement
INSERT INTO retests (id, engagement_id, number, state, note, requested_by, requested_via, requested_at, close_reason)
VALUES (?, ?, ?, 'requested', ?, ?, ?, ?, '');

-- name: AddRetestFinding :exec
-- scope: locked-by: LockEngagementForChange, PortalLockEngagement
INSERT INTO retest_findings (retest_id, finding_id, engagement_id, note, doc)
VALUES (?, ?, ?, '', CAST('null' AS JSON));

-- name: DeleteRetestFindings :exec
-- scope: locked-by: LockEngagementForChange
DELETE FROM retest_findings
WHERE retest_id = ? AND engagement_id = ?;

-- name: UpdateRetestRequest :exec
-- scope: locked-by: LockEngagementForChange
UPDATE retests
SET note = ?, version = version + 1
WHERE id = ? AND engagement_id = ?;

-- name: StartRetest :exec
-- scope: locked-by: LockEngagementForChange
UPDATE retests
SET state = 'in_progress', started_by = ?, started_at = ?, version = version + 1
WHERE id = ? AND engagement_id = ?;

-- name: CloseRetest :exec
-- scope: locked-by: LockEngagementForChange, PortalLockEngagement
UPDATE retests
SET state = ?, closed_by = ?, closed_at = ?, close_reason = ?, version = version + 1
WHERE id = ? AND engagement_id = ?;

-- name: LockRetestFindings :many
-- scope: locked-by: LockEngagementForChange
-- The findings of a round with their remediation, for starting, completing
-- or cancelling it. Publications change under the engagement's lock.
SELECT rf.finding_id, rf.prev_status, rf.result, f.remediation_status,
       EXISTS (SELECT 1
               FROM report_version_findings m
               JOIN report_publications p ON p.report_version_id = m.report_version_id AND p.withdrawn_at IS NULL
               WHERE m.finding_id = f.id) AS published
FROM retest_findings rf
JOIN findings f ON f.id = rf.finding_id AND f.engagement_id = rf.engagement_id
WHERE rf.retest_id = ? AND rf.engagement_id = ?
ORDER BY rf.finding_id
FOR UPDATE;

-- name: SetRetestPrevStatus :exec
-- scope: locked-by: LockEngagementForChange
UPDATE retest_findings
SET prev_status = ?
WHERE retest_id = ? AND finding_id = ? AND engagement_id = ?;

-- name: LockRetestResult :one
-- scope: locked-by: LockEngagementForChange
SELECT rf.result, rf.note, rf.version, r.state
FROM retest_findings rf
JOIN retests r ON r.id = rf.retest_id
WHERE rf.retest_id = ? AND rf.finding_id = ? AND rf.engagement_id = ?
FOR UPDATE;

-- name: SetRetestResult :exec
-- scope: locked-by: LockEngagementForChange
UPDATE retest_findings
SET result = ?, note = ?, doc = ?, doc_version = ?, tested_by = ?, tested_at = ?, version = version + 1
WHERE retest_id = ? AND finding_id = ? AND engagement_id = ?;

-- name: PurgeRetests :exec
-- scope: locked-by: LockEngagementForChange
-- Their findings, the evidence of the results and its files' rows go with
-- them (ON DELETE CASCADE); the blobs are removed after the commit.
DELETE FROM retests
WHERE engagement_id = ?;

-- name: PortalListRetests :many
-- The rounds of an engagement of the portal user's client.
SELECT r.id, r.number, r.state, r.note, ru.display_name AS requested_by_name, r.requested_via, r.requested_at,
       r.started_at, r.closed_at, r.close_reason, r.version
FROM retests r
JOIN users ru ON ru.id = r.requested_by
JOIN engagements e ON e.id = r.engagement_id
WHERE r.engagement_id = sqlc.arg(engagement_id)
  AND e.client_id = sqlc.arg(portal_client_id)
  AND e.state NOT IN ('draft', 'purged')
ORDER BY r.number DESC
LIMIT ?;

-- name: PortalListRetestFindings :many
-- The findings of the rounds of an engagement of the portal user's
-- client with their results. The caller names them from the published
-- findings (PortalListPublishedFindings), leaves out a finding that no
-- published version contains any more and shows the results of completed
-- rounds only.
SELECT rf.retest_id, rf.finding_id, rf.result
FROM retest_findings rf
JOIN engagements e ON e.id = rf.engagement_id
WHERE rf.engagement_id = sqlc.arg(engagement_id)
  AND e.client_id = sqlc.arg(portal_client_id)
  AND e.state NOT IN ('draft', 'purged')
LIMIT ?;
