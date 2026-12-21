-- Engagement lifecycle: state transitions, the timeline
-- and the purge. Reads take the internal query scope over the
-- engagement. Writes are keyed by an engagement that was first locked
-- through the scope in the same transaction (engagements.sql,
-- LockEngagementForChange).

-- name: GetLifecycleFacts :one
-- scope: locked-by: LockEngagementForChange
-- What the preconditions of a transition look at, read under the
-- engagement's lock: every change of these records locks it too.
SELECT
    (SELECT COUNT(*) FROM scope_items s
      WHERE s.engagement_id = sqlc.arg(engagement_id) AND s.in_scope) AS in_scope_items,
    (SELECT COUNT(*) FROM testing_windows w
      WHERE w.engagement_id = sqlc.arg(engagement_id)) AS windows,
    (SELECT COUNT(*) FROM testing_windows w
      WHERE w.engagement_id = sqlc.arg(engagement_id)
        AND w.starts_at <= sqlc.arg(at) AND w.ends_at > sqlc.arg(at)) AS windows_now,
    (SELECT COUNT(*) FROM testing_authorizations t
      WHERE t.engagement_id = sqlc.arg(engagement_id)) AS authorizations,
    (SELECT COUNT(*) FROM testing_authorizations t
      WHERE t.engagement_id = sqlc.arg(engagement_id)
        AND (t.valid_from IS NULL OR t.valid_from <= sqlc.arg(valid_at))
        AND (t.valid_until IS NULL OR t.valid_until > sqlc.arg(valid_at))) AS authorizations_now,
    (SELECT COUNT(*) FROM emergency_contacts c
      WHERE c.engagement_id = sqlc.arg(engagement_id)) AS contacts,
    (SELECT COUNT(*) FROM findings f
      WHERE f.engagement_id = sqlc.arg(engagement_id) AND f.status <> 'final') AS open_findings,
    (SELECT COUNT(*) FROM report_versions r
      WHERE r.engagement_id = sqlc.arg(engagement_id) AND r.kind = 'report' AND r.finalized_at IS NOT NULL) AS final_reports,
    (SELECT COUNT(*) FROM report_publications p
      JOIN report_versions r ON r.id = p.report_version_id AND r.kind = 'report'
      WHERE p.engagement_id = sqlc.arg(engagement_id) AND p.withdrawn_at IS NULL) AS published_reports,
    (SELECT COUNT(*) FROM retests rq
      WHERE rq.engagement_id = sqlc.arg(engagement_id) AND rq.state = 'requested') AS requested_retests,
    (SELECT COUNT(*) FROM findings fr
      WHERE fr.engagement_id = sqlc.arg(engagement_id) AND fr.remediation_status = 'fix_reported') AS fix_reported_findings;

-- name: LockRequestedRetests :many
-- scope: locked-by: LockEngagementForChange
-- The requested rounds that a closure declines.
SELECT id, number
FROM retests
WHERE engagement_id = sqlc.arg(engagement_id) AND state = 'requested'
ORDER BY number
FOR UPDATE;

-- name: SetEngagementState :exec
-- scope: locked-by: LockEngagementForChange
UPDATE engagements
SET state = ?, state_changed_at = ?, version = version + 1
WHERE id = ?;

-- name: CreateTimelineEvent :exec
-- scope: locked-by: LockEngagement, LockEngagementForChange, PortalLockEngagement
INSERT INTO engagement_timeline (id, engagement_id, kind, from_state, to_state, finding_id, report_version_id, retest_id, warnings, reason, actor_id, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: ListTimeline :many
SELECT t.id, t.kind, t.from_state, t.to_state, t.finding_id, f.title AS finding_title,
       t.report_version_id, r.number AS report_number, t.retest_id, rt.number AS retest_number,
       t.warnings, t.reason, t.actor_id, u.display_name AS actor_name, t.created_at
FROM engagement_timeline t
JOIN users u ON u.id = t.actor_id
LEFT JOIN findings f ON f.id = t.finding_id
LEFT JOIN report_versions r ON r.id = t.report_version_id
LEFT JOIN retests rt ON rt.id = t.retest_id
WHERE t.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = t.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY t.created_at DESC, t.id DESC
LIMIT ?;

-- Purge: everything but the engagement row goes; the row becomes a
-- tombstone. Authorization documents go with their authorizations, so the
-- attachment IDs are collected first (their blobs are removed after the
-- commit).

-- name: ListEngagementAttachmentIDs :many
-- scope: locked-by: LockEngagementForChange
SELECT id
FROM attachments
WHERE engagement_id = ?;

-- name: CountTimelineEvents :one
-- scope: locked-by: LockEngagementForChange
SELECT COUNT(*) AS n
FROM engagement_timeline
WHERE engagement_id = ?;

-- name: PurgeAttachments :exec
-- scope: locked-by: LockEngagementForChange
DELETE FROM attachments
WHERE engagement_id = ?;

-- name: PurgeTestingAuthorizations :exec
-- scope: locked-by: LockEngagementForChange
DELETE FROM testing_authorizations
WHERE engagement_id = ?;

-- name: PurgeTestingWindows :exec
-- scope: locked-by: LockEngagementForChange
DELETE FROM testing_windows
WHERE engagement_id = ?;

-- name: PurgeEmergencyContacts :exec
-- scope: locked-by: LockEngagementForChange
DELETE FROM emergency_contacts
WHERE engagement_id = ?;

-- name: CountFindings :one
-- scope: locked-by: LockEngagement, LockEngagementForChange
SELECT COUNT(*) AS n
FROM findings
WHERE engagement_id = ?;

-- name: PurgeFindings :exec
-- scope: locked-by: LockEngagementForChange
-- Their assets cascade.
DELETE FROM findings
WHERE engagement_id = ?;

-- name: PurgeScopeItems :exec
-- scope: locked-by: LockEngagementForChange
DELETE FROM scope_items
WHERE engagement_id = ?;

-- name: PurgeTimeline :exec
-- scope: locked-by: LockEngagementForChange
DELETE FROM engagement_timeline
WHERE engagement_id = ?;

-- name: PurgeAssignments :exec
-- scope: locked-by: LockEngagementForChange
-- The team loses sight of the tombstone; admins keep it.
DELETE FROM engagement_assignments
WHERE engagement_id = ?;

-- name: TombstoneEngagement :exec
-- scope: locked-by: LockEngagementForChange
-- Keeps the name, the owner and the client (with a snapshot of its name);
-- clears the description. purged_by is NULL for the retention purge.
UPDATE engagements e
SET e.client_name = CAST(COALESCE((SELECT c.name FROM clients c WHERE c.id = e.client_id), '') AS CHAR(200)),
    e.description = '', e.state = 'purged', e.state_changed_at = sqlc.arg(at),
    e.purged_at = sqlc.arg(at), e.purged_by = sqlc.arg(purged_by), e.purge_report = sqlc.arg(purge_report),
    e.version = e.version + 1
WHERE e.id = sqlc.arg(id);

-- name: SetPurgeReport :exec
-- scope: unscoped: maintenance: completes a tombstone's purge report with the outcome of the file removal after the commit
-- The tombstone itself does not change (no new version).
UPDATE engagements
SET purge_report = sqlc.arg(purge_report)
WHERE id = sqlc.arg(id) AND state = 'purged';

-- name: ListPurgeCandidates :many
-- scope: unscoped: maintenance: closed and cancelled engagements by the end of their retention, for the retention loop, `pentmax retention plan` and the admin-only retention page
-- Everything closed or cancelled at or before horizon; the caller tells
-- due from upcoming by the cutoff.
SELECT e.id, e.name, e.state, e.state_changed_at,
       COALESCE(c.name, '') AS client_name, o.display_name AS owner_name
FROM engagements e
LEFT JOIN clients c ON c.id = e.client_id
JOIN users o ON o.id = e.owner_id
WHERE e.state IN ('closed', 'cancelled')
  AND e.state_changed_at <= sqlc.arg(horizon)
ORDER BY e.state_changed_at, e.id
LIMIT ?;

-- name: ListTombstones :many
-- scope: unscoped: admin-only: the recent purges with their reports for the retention page; names of tombstones only, no engagement content remains
SELECT e.id, e.name, e.client_name, e.purged_at, e.purged_by, p.display_name AS purger_name, e.purge_report
FROM engagements e
LEFT JOIN users p ON p.id = e.purged_by
WHERE e.state = 'purged'
ORDER BY e.purged_at DESC, e.id
LIMIT ?;
