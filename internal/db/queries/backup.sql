-- name: CreateBackupRun :exec
-- scope: unscoped: cli: `pentmax backup create` records a finished backup; counts, sizes and a digest, no engagement data
INSERT INTO backup_runs (
    id, snapshot_at, finished_at, schema_version, archive_bytes, archive_sha256,
    tables, row_count, files, file_bytes, missing_files
) VALUES (
    sqlc.arg(id), sqlc.arg(snapshot_at), sqlc.arg(finished_at), sqlc.arg(schema_version),
    sqlc.arg(archive_bytes), sqlc.arg(archive_sha256), sqlc.arg(tables), sqlc.arg(row_count),
    sqlc.arg(files), sqlc.arg(file_bytes), sqlc.arg(missing_files)
);

-- name: GetLatestBackupRun :one
-- scope: unscoped: admin-only: the newest finished backup for the admin status and the overdue warning; no engagement data
SELECT id, snapshot_at, finished_at, schema_version, archive_bytes, archive_sha256,
       tables, row_count, files, file_bytes, missing_files
FROM backup_runs
ORDER BY finished_at DESC, id DESC
LIMIT 1;
