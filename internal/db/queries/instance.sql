-- name: GetInstance :one
SELECT id, created_at
FROM instance
WHERE singleton = 1;

-- name: CreateInstance :exec
-- Inserts the installation identity unless it already exists (concurrent
-- first starts are safe: the singleton key turns the second insert into a
-- no-op).
INSERT INTO instance (id)
VALUES (?)
ON DUPLICATE KEY UPDATE id = id;
