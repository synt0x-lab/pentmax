-- Remediation status: the remediation status of findings
-- that a published report version contains, changed by the client in the
-- portal and by the team, with the history of every change.

-- name: GetFindingRemediation :one
-- A finding's remediation within the scope, whether a published version
-- contains it and the engagement's state.
SELECT f.id, f.remediation_status, f.remediation_version, e.state AS engagement_state,
       EXISTS (SELECT 1
               FROM report_version_findings m
               JOIN report_publications p ON p.report_version_id = m.report_version_id AND p.withdrawn_at IS NULL
               WHERE m.finding_id = f.id) AS published
FROM findings f
JOIN engagements e ON e.id = f.engagement_id
WHERE f.id = sqlc.arg(id) AND f.engagement_id = sqlc.arg(engagement_id)
  AND e.state <> 'purged'
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = f.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: ListRemediationEvents :many
SELECT ev.id, ev.from_status, ev.to_status, ev.note, ev.actor_id, u.display_name AS actor_name, ev.surface, ev.created_at
FROM finding_remediation_events ev
JOIN users u ON u.id = ev.actor_id
WHERE ev.finding_id = sqlc.arg(finding_id) AND ev.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = ev.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY ev.created_at, ev.id
LIMIT ?;

-- name: LockFindingRemediation :one
-- scope: locked-by: LockEngagementForChange, PortalLockEngagement
-- Publications change under the engagement's lock too, so published holds
-- until the commit.
SELECT f.remediation_status, f.remediation_version,
       EXISTS (SELECT 1
               FROM report_version_findings m
               JOIN report_publications p ON p.report_version_id = m.report_version_id AND p.withdrawn_at IS NULL
               WHERE m.finding_id = f.id) AS published
FROM findings f
WHERE f.id = ? AND f.engagement_id = ?
FOR UPDATE;

-- name: SetFindingRemediation :exec
-- scope: locked-by: LockEngagementForChange, PortalLockEngagement
-- Not a change of the content: version, updated_at and updated_by stay.
UPDATE findings
SET remediation_status = ?, remediation_version = remediation_version + 1, updated_at = updated_at
WHERE id = ? AND engagement_id = ?;

-- name: CountRemediationEvents :one
-- scope: locked-by: LockEngagementForChange, PortalLockEngagement
SELECT COUNT(*) AS n
FROM finding_remediation_events
WHERE finding_id = ? AND engagement_id = ?;

-- name: CountEngagementRemediationEvents :one
-- scope: locked-by: LockEngagementForChange, PortalLockEngagement
SELECT COUNT(*) AS n
FROM finding_remediation_events
WHERE engagement_id = ?;

-- name: CreateRemediationEvent :exec
-- scope: locked-by: LockEngagementForChange, PortalLockEngagement
INSERT INTO finding_remediation_events (id, engagement_id, finding_id, from_status, to_status, note, actor_id, surface,
                                        created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: PurgeRemediationEvents :exec
-- scope: locked-by: LockEngagementForChange
DELETE FROM finding_remediation_events
WHERE engagement_id = ?;

-- name: PurgeReportVersionFindings :exec
-- scope: locked-by: LockEngagementForChange
DELETE FROM report_version_findings
WHERE engagement_id = ?;

-- name: CreateReportVersionFinding :exec
-- scope: unscoped: job: render job, records the findings of the version it stores
INSERT INTO report_version_findings (report_version_id, finding_id, engagement_id, ref, title, severity)
VALUES (?, ?, ?, ?, ?, ?);

-- name: PortalListPublishedFindings :many
-- The findings of the published final versions of an engagement of the
-- portal user's client, as each version shows them, newest version first:
-- the caller keeps the first row of every finding.
SELECT m.finding_id, m.ref, m.title, m.severity, r.number AS report_number, f.remediation_status,
       f.remediation_version
FROM report_version_findings m
JOIN report_versions r ON r.id = m.report_version_id AND r.engagement_id = m.engagement_id
JOIN report_publications p ON p.report_version_id = r.id AND p.withdrawn_at IS NULL
JOIN findings f ON f.id = m.finding_id AND f.engagement_id = m.engagement_id
JOIN engagements e ON e.id = m.engagement_id
WHERE m.engagement_id = sqlc.arg(engagement_id)
  AND e.client_id = sqlc.arg(portal_client_id)
  AND e.state NOT IN ('draft', 'purged')
  AND r.finalized_at IS NOT NULL AND r.status = 'ready'
ORDER BY r.number DESC, m.ref
LIMIT ?;

-- name: PortalGetPublishedFinding :one
-- A finding of a published final version of an engagement of the portal
-- user's client, as the newest such version shows it.
SELECT m.finding_id, m.ref, m.title, m.severity, r.number AS report_number, f.remediation_status,
       f.remediation_version, e.state AS engagement_state
FROM report_version_findings m
JOIN report_versions r ON r.id = m.report_version_id AND r.engagement_id = m.engagement_id
JOIN report_publications p ON p.report_version_id = r.id AND p.withdrawn_at IS NULL
JOIN findings f ON f.id = m.finding_id AND f.engagement_id = m.engagement_id
JOIN engagements e ON e.id = m.engagement_id
WHERE m.finding_id = sqlc.arg(finding_id) AND m.engagement_id = sqlc.arg(engagement_id)
  AND e.client_id = sqlc.arg(portal_client_id)
  AND e.state NOT IN ('draft', 'purged')
  AND r.finalized_at IS NOT NULL AND r.status = 'ready'
ORDER BY r.number DESC
LIMIT 1;

-- name: PortalListRemediationEvents :many
-- The remediation history of a finding of an engagement of the portal
-- user's client. The caller checks first that the finding is published.
SELECT ev.id, ev.from_status, ev.to_status, ev.note, u.display_name AS actor_name, ev.surface, ev.created_at
FROM finding_remediation_events ev
JOIN users u ON u.id = ev.actor_id
JOIN engagements e ON e.id = ev.engagement_id
WHERE ev.finding_id = sqlc.arg(finding_id) AND ev.engagement_id = sqlc.arg(engagement_id)
  AND e.client_id = sqlc.arg(portal_client_id)
  AND e.state NOT IN ('draft', 'purged')
ORDER BY ev.created_at, ev.id
LIMIT ?;
