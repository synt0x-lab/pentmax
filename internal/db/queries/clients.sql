-- Clients and contacts. Changes are admin-only. Reads are
-- scoped: admins see every client, pentesters the clients of the
-- engagements they are assigned to. The predicate is the internal query
-- scope, reaching the assignments through the engagements of
-- the client.

-- name: ListClients :many
SELECT c.id, c.name, c.version, c.created_at, c.updated_at,
       (SELECT COUNT(*) FROM client_contacts k WHERE k.client_id = c.id) AS contact_count
FROM clients c
WHERE (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagements e
                  JOIN engagement_assignments a ON a.engagement_id = e.id
                  WHERE e.client_id = c.id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY c.name, c.id
LIMIT ?;

-- name: GetClient :one
SELECT c.id, c.name, c.notes, c.version, c.created_at, c.updated_at
FROM clients c
WHERE c.id = sqlc.arg(id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagements e
                  JOIN engagement_assignments a ON a.engagement_id = e.id
                  WHERE e.client_id = c.id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: CountClientEngagements :one
-- scope: unscoped: admin-only: existence check for deleting a client, returns no engagement data
-- Tombstones do not count: they keep a snapshot of the name.
SELECT COUNT(*) AS n
FROM engagements
WHERE client_id = ? AND state <> 'purged';

-- name: LockClient :one
-- Locks a client for a change; the caller compares the version.
SELECT id, version
FROM clients
WHERE id = ?
FOR UPDATE;

-- name: CreateClient :exec
INSERT INTO clients (id, name, notes)
VALUES (?, ?, ?);

-- name: UpdateClient :exec
UPDATE clients
SET name = ?, notes = ?, version = version + 1
WHERE id = ?;

-- name: DeleteClient :exec
-- Contacts are deleted by the foreign key (ON DELETE CASCADE).
DELETE FROM clients
WHERE id = ?;

-- name: LockClientPortalContacts :one
-- Contacts of a client that have a portal account, locked, so that no link
-- appears while the client is being deleted.
SELECT COUNT(*) AS n
FROM client_contacts
WHERE client_id = ? AND user_id IS NOT NULL
FOR UPDATE;

-- name: ListContacts :many
-- invitation_expires_at: a pending portal invitation.
SELECT k.id, k.client_id, k.name, k.title, k.email, k.phone, k.notes, k.user_id, k.version, k.created_at, k.updated_at,
       i.expires_at AS invitation_expires_at
FROM client_contacts k
LEFT JOIN portal_invitations i ON i.contact_id = k.id
WHERE k.client_id = ?
ORDER BY k.name, k.id;

-- name: GetContact :one
SELECT k.id, k.client_id, k.name, k.title, k.email, k.phone, k.notes, k.user_id, k.version, k.created_at, k.updated_at,
       i.expires_at AS invitation_expires_at
FROM client_contacts k
LEFT JOIN portal_invitations i ON i.contact_id = k.id
WHERE k.id = sqlc.arg(id) AND k.client_id = sqlc.arg(client_id);

-- name: LockContact :one
-- Locks a contact of a client for a change.
SELECT id, email, user_id, version
FROM client_contacts
WHERE id = ? AND client_id = ?
FOR UPDATE;

-- name: CreateContact :exec
-- Contacts are created without a portal account; links come with
-- invitations.
INSERT INTO client_contacts (id, client_id, name, title, email, phone, notes)
VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: UpdateContact :exec
UPDATE client_contacts
SET name = ?, title = ?, email = ?, phone = ?, notes = ?, version = version + 1
WHERE id = ? AND client_id = ?;

-- name: DeleteContact :exec
DELETE FROM client_contacts
WHERE id = ? AND client_id = ?;
