-- Portal invitations, portal access and the portal's own reads. Portal reads take the portal query scope: the client of the
-- signed-in portal user, resolved from its contact link on every request
-- (policy.PortalScope). Their names start with Portal; the scoping test
-- requires the predicate `= sqlc.arg(portal_client_id)` in them.

-- name: LockContactForPortal :one
-- Locks a contact for an invitation, its acceptance or the revocation of
-- its portal access.
SELECT id, client_id, name, email, user_id, version
FROM client_contacts
WHERE id = ?
FOR UPDATE;

-- name: PutPortalInvitation :exec
-- A new invitation replaces the previous one of the contact.
INSERT INTO portal_invitations (contact_id, token_hash, email, created_by, created_at, expires_at)
VALUES (sqlc.arg(contact_id), sqlc.arg(token_hash), sqlc.arg(email), sqlc.arg(created_by), sqlc.arg(created_at),
        sqlc.arg(expires_at))
ON DUPLICATE KEY UPDATE token_hash = sqlc.arg(token_hash),
                        email      = sqlc.arg(email),
                        created_by = sqlc.arg(created_by),
                        created_at = sqlc.arg(created_at),
                        expires_at = sqlc.arg(expires_at);

-- name: DeletePortalInvitation :execrows
DELETE FROM portal_invitations
WHERE contact_id = ?;

-- name: GetPortalInvitation :one
-- The invitation of a token with its contact, for showing who it is for.
SELECT i.contact_id, i.email, i.expires_at, k.name, k.email AS contact_email, k.user_id
FROM portal_invitations i
JOIN client_contacts k ON k.id = i.contact_id
WHERE i.token_hash = ?;

-- name: LockPortalInvitation :one
-- The invitation of a token, locked for its acceptance.
SELECT contact_id, email, expires_at
FROM portal_invitations
WHERE token_hash = ?
FOR UPDATE;

-- name: DeleteExpiredPortalInvitations :execrows
DELETE FROM portal_invitations
WHERE expires_at <= ?;

-- name: LinkContactUser :execrows
-- The only statement that links a contact to a portal account.
UPDATE client_contacts
SET user_id = sqlc.arg(user_id), version = version + 1
WHERE id = sqlc.arg(id) AND user_id IS NULL;

-- name: UnlinkContactUser :execrows
UPDATE client_contacts
SET user_id = NULL, version = version + 1
WHERE id = sqlc.arg(id) AND user_id = sqlc.arg(user_id);

-- name: GetPortalClient :one
-- The client of an active portal account, through its contact link: the
-- portal query scope.
SELECT k.client_id
FROM client_contacts k
JOIN users u ON u.id = k.user_id
WHERE k.user_id = ? AND u.role = 'client' AND u.deactivated_at IS NULL;

-- name: PortalListEngagements :many
-- The engagements of the portal user's client. Drafts are internal
-- preparation, tombstones have no content.
SELECT e.id, e.name, e.state, e.state_changed_at
FROM engagements e
WHERE e.client_id = sqlc.arg(portal_client_id)
  AND e.state NOT IN ('draft', 'purged')
ORDER BY e.name, e.id
LIMIT ?;

-- name: PortalGetEngagement :one
SELECT e.id, e.name, e.state, e.state_changed_at
FROM engagements e
WHERE e.id = sqlc.arg(id)
  AND e.client_id = sqlc.arg(portal_client_id)
  AND e.state NOT IN ('draft', 'purged');
