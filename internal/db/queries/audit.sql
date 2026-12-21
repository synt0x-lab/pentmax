-- Audit log. audit_events is append-only: there are no UPDATE or
-- DELETE queries for it, and triggers refuse them.

-- name: LockAuditChainHead :one
-- Serializes appends: every writer locks the single head row, then appends
-- after it. Taken last in a transaction (after all domain row locks), so
-- that lock order is consistent and the lock is held briefly.
SELECT seq, hash
FROM audit_chain_head
WHERE id = 1
FOR UPDATE;

-- name: InsertAuditEvent :exec
INSERT INTO audit_events (seq, occurred_at, action, outcome, source, actor_id, target_id,
                          client_ip, request_id, details, key_id, prev_hash, hash)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: SetAuditChainHead :exec
UPDATE audit_chain_head
SET seq = ?, hash = ?
WHERE id = 1;

-- name: GetAuditChainHead :one
SELECT seq, hash
FROM audit_chain_head
WHERE id = 1;

-- name: GetLastAuditSeq :one
-- The highest stored position; verification compares it with the head to
-- find rows inserted outside the writer.
SELECT seq
FROM audit_events
ORDER BY seq DESC
LIMIT 1;

-- name: ListAuditEventsAfter :many
-- Pages through the chain in order for verification and export. The user
-- references are read as hex text, not as id.NullID: a tampered value that
-- is not a valid identifier must be reported as tampering at its position,
-- not fail the whole read. NULL becomes '' (IFNULL inside HEX keeps the
-- generated type a plain string; COALESCE or CAST around it yield interface{}).
SELECT seq, occurred_at, action, outcome, source,
       HEX(IFNULL(actor_id, '')) AS actor_hex,
       HEX(IFNULL(target_id, '')) AS target_hex,
       client_ip, request_id, details, key_id, prev_hash, hash
FROM audit_events
WHERE seq > ?
ORDER BY seq
LIMIT ?;
