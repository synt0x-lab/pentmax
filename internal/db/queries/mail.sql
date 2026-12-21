-- name: ListEngagementTeamRecipients :many
-- The engagement's team for a notification: active internal
-- accounts assigned to it. Addresses are read when the mail is sent.
-- Runs in the transaction of a client's vault change.
-- scope: locked-by: PortalLockEngagement, PortalLockVaultEntry
SELECT u.id
FROM engagement_assignments a
JOIN users u ON u.id = a.user_id
WHERE a.engagement_id = ?
  AND u.deactivated_at IS NULL
  AND u.role <> 'client'
ORDER BY u.id;

-- name: ListEngagementPortalRecipients :many
-- The portal users of the engagement's client for a notification:
-- active accounts linked to one of its contacts. Runs in the
-- transaction of a publication.
-- scope: locked-by: LockEngagementForChange
SELECT u.id
FROM engagements e
JOIN client_contacts k ON k.client_id = e.client_id
JOIN users u ON u.id = k.user_id
WHERE e.id = ?
  AND u.deactivated_at IS NULL
  AND u.role = 'client'
ORDER BY u.id;

-- name: GetMailRecipient :one
-- The address of a notification's recipient when it is sent, and whether
-- the account can still receive it.
SELECT email, role, deactivated_at, removed_at
FROM users
WHERE id = ?;
