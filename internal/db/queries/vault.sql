-- Credential vault. Lists and reads return descriptions
-- only: the sealed secret and the wrapped data key are read by
-- ReadVaultSecret alone, for a reveal or a rewrap.

-- name: ListVaultEntries :many
SELECT v.id, v.label, v.kind, v.username, v.target, v.notes, v.expires_at, v.secret_set_at, v.shredded_at,
       v.shred_reason, v.created_via, v.created_by, cu.display_name AS created_by_name, v.created_at,
       v.updated_by, uu.display_name AS updated_by_name, v.updated_at, v.last_revealed_by,
       ru.display_name AS last_revealed_by_name, v.last_revealed_at, v.version
FROM vault_entries v
JOIN users cu ON cu.id = v.created_by
JOIN users uu ON uu.id = v.updated_by
LEFT JOIN users ru ON ru.id = v.last_revealed_by
WHERE v.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = v.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY v.created_at, v.id
LIMIT ?;

-- name: GetVaultEntry :one
SELECT v.id, v.label, v.kind, v.username, v.target, v.notes, v.expires_at, v.secret_set_at, v.shredded_at,
       v.shred_reason, v.created_via, v.created_by, cu.display_name AS created_by_name, v.created_at,
       v.updated_by, uu.display_name AS updated_by_name, v.updated_at, v.last_revealed_by,
       ru.display_name AS last_revealed_by_name, v.last_revealed_at, v.version
FROM vault_entries v
JOIN users cu ON cu.id = v.created_by
JOIN users uu ON uu.id = v.updated_by
LEFT JOIN users ru ON ru.id = v.last_revealed_by
WHERE v.id = sqlc.arg(id) AND v.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = v.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: LockVaultEntry :one
-- scope: locked-by: LockEngagementForChange
SELECT id, created_via, shredded_at, version
FROM vault_entries
WHERE id = ? AND engagement_id = ?
FOR UPDATE;

-- name: CountVaultEntries :one
-- scope: locked-by: LockEngagementForChange, PortalLockEngagement
SELECT COUNT(*) AS n
FROM vault_entries
WHERE engagement_id = ?;

-- name: CreateVaultEntry :exec
-- scope: locked-by: LockEngagementForChange, PortalLockEngagement
INSERT INTO vault_entries (id, engagement_id, label, kind, username, target, notes, expires_at, secret_sealed,
                           wrapped_key, key_id, secret_set_at, created_via, created_by, created_at, updated_by,
                           updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: UpdateVaultEntry :exec
-- scope: locked-by: LockEngagementForChange, PortalLockVaultEntry
UPDATE vault_entries
SET label = ?, kind = ?, username = ?, target = ?, notes = ?, expires_at = ?, updated_by = ?, updated_at = ?,
    version = version + 1
WHERE id = ? AND engagement_id = ?;

-- name: SetVaultSecret :exec
-- scope: locked-by: LockEngagementForChange, PortalLockVaultEntry
-- A new secret also brings a shredded entry back.
UPDATE vault_entries
SET secret_sealed = ?, wrapped_key = ?, key_id = ?, secret_set_at = ?, shredded_at = NULL, shred_reason = NULL
WHERE id = ? AND engagement_id = ?;

-- name: ReadVaultSecret :one
-- scope: locked-by: LockEngagementForChange
SELECT secret_sealed, wrapped_key, key_id
FROM vault_entries
WHERE id = ? AND engagement_id = ? AND shredded_at IS NULL;

-- name: MarkVaultRevealed :exec
-- scope: locked-by: LockEngagementForChange
-- Not a change of the entry: the version stays.
UPDATE vault_entries
SET last_revealed_by = ?, last_revealed_at = ?
WHERE id = ? AND engagement_id = ?;

-- name: DeleteVaultEntry :exec
-- scope: locked-by: LockEngagementForChange, PortalLockVaultEntry
DELETE FROM vault_entries
WHERE id = ? AND engagement_id = ?;

-- name: ShredEngagementVault :execrows
-- scope: locked-by: LockEngagementForChange
UPDATE vault_entries
SET secret_sealed = NULL, wrapped_key = NULL, key_id = NULL, secret_set_at = NULL, shredded_at = ?, shred_reason = 'engagement_closed',
    version = version + 1
WHERE engagement_id = ? AND shredded_at IS NULL;

-- name: PurgeVaultEntries :exec
-- scope: locked-by: LockEngagementForChange
DELETE FROM vault_entries
WHERE engagement_id = ?;

-- name: ListExpiredVaultEntries :many
-- scope: unscoped: maintenance: the maintenance loop shreds expired secrets of every engagement
SELECT id, engagement_id
FROM vault_entries
WHERE expires_at <= ? AND shredded_at IS NULL
ORDER BY expires_at, id
LIMIT ?;

-- name: ShredExpiredVaultEntry :execrows
-- scope: unscoped: maintenance: the maintenance loop shreds expired secrets of every engagement
UPDATE vault_entries
SET secret_sealed = NULL, wrapped_key = NULL, key_id = NULL, secret_set_at = NULL, shredded_at = sqlc.arg(at), shred_reason = 'expired',
    version = version + 1
WHERE id = sqlc.arg(id) AND shredded_at IS NULL AND expires_at <= sqlc.arg(at);

-- name: CountVaultByKey :many
-- scope: unscoped: cli: key management counts the secrets of every engagement
SELECT key_id, COUNT(*) AS sealed
FROM vault_entries
WHERE key_id IS NOT NULL
GROUP BY key_id
ORDER BY key_id;

-- name: ListVaultKeysAfter :many
-- scope: unscoped: cli: key management rewraps the data keys of every engagement
SELECT id, engagement_id, wrapped_key, key_id
FROM vault_entries
WHERE key_id IS NOT NULL AND key_id <> sqlc.arg(current_key_id) AND id > UNHEX(sqlc.arg(after_hex))
ORDER BY id
LIMIT ?;

-- name: RewrapVaultKey :execrows
-- scope: unscoped: cli: key management rewraps the data keys of every engagement
UPDATE vault_entries
SET wrapped_key = sqlc.arg(wrapped_key), key_id = sqlc.arg(key_id)
WHERE id = sqlc.arg(id) AND key_id = sqlc.arg(old_key_id) AND wrapped_key = sqlc.arg(old_wrapped_key);

-- name: PortalLockEngagement :one
-- Locks an engagement of the portal user's client for a change of its
-- vault, which orders it with the engagement's transitions.
SELECT e.id, e.state
FROM engagements e
WHERE e.id = sqlc.arg(id)
  AND e.client_id = sqlc.arg(portal_client_id)
  AND e.state NOT IN ('draft', 'purged')
FOR UPDATE;

-- name: PortalListVaultEntries :many
SELECT v.id, v.label, v.kind, v.username, v.target, v.notes, v.expires_at, v.secret_set_at, v.shredded_at,
       v.shred_reason, v.created_via, v.created_at, v.updated_at, v.version
FROM vault_entries v
JOIN engagements e ON e.id = v.engagement_id
WHERE v.engagement_id = sqlc.arg(engagement_id)
  AND e.client_id = sqlc.arg(portal_client_id)
  AND e.state NOT IN ('draft', 'purged')
ORDER BY v.created_at, v.id
LIMIT ?;

-- name: PortalLockVaultEntry :one
-- Locks an entry and its engagement for the client's change.
SELECT v.id, v.created_via, v.version, e.state AS engagement_state
FROM vault_entries v
JOIN engagements e ON e.id = v.engagement_id
WHERE v.id = sqlc.arg(id) AND v.engagement_id = sqlc.arg(engagement_id)
  AND e.client_id = sqlc.arg(portal_client_id)
  AND e.state NOT IN ('draft', 'purged')
FOR UPDATE;
