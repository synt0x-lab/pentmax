-- The background job queue. Not engagement-bound, so no
-- query scope: jobs are created by services after their own checks and run
-- by the server, never addressed by a request.

-- name: EnqueueJob :exec
INSERT INTO jobs (id, kind, payload, max_attempts, run_after)
VALUES (?, ?, ?, ?, ?);

-- name: NextExpiredJob :one
-- A running job whose worker stopped renewing its lease (crash, restart).
-- The index is forced, like in NextQueuedJob.
SELECT id, kind, payload, attempts, max_attempts
FROM jobs FORCE INDEX (ix_jobs_lease)
WHERE state = 'running' AND kind = ? AND lease_until < ?
ORDER BY lease_until, id
LIMIT 1
FOR UPDATE SKIP LOCKED;

-- name: NextQueuedJob :one
-- The index is forced: with a full scan and a
-- sort, FOR UPDATE SKIP LOCKED locks every due row before LIMIT 1 picks one,
-- and the other workers find nothing until the claim commits. The optimizer
-- chooses that plan when delete-marked index entries of recently finished
-- jobs, not yet purged, make the range look like the whole table.
SELECT id, kind, payload, attempts, max_attempts
FROM jobs FORCE INDEX (ix_jobs_queued)
WHERE state = 'queued' AND kind = ? AND run_after <= ?
ORDER BY run_after, id
LIMIT 1
FOR UPDATE SKIP LOCKED;

-- name: StartJob :exec
UPDATE jobs
SET state = 'running', attempts = attempts + 1, lease_until = ?, worker = ?
WHERE id = ?;

-- name: AbandonJob :exec
-- A job whose last attempt's worker vanished.
UPDATE jobs
SET state = 'failed', lease_until = NULL, error_code = 'abandoned', finished_at = ?
WHERE id = ?;

-- name: RenewJobLease :execrows
UPDATE jobs
SET lease_until = ?
WHERE id = ? AND state = 'running' AND worker = ? AND attempts = ?;

-- name: SucceedJob :execrows
UPDATE jobs
SET state = 'succeeded', lease_until = NULL, result = ?, error_code = '', finished_at = ?
WHERE id = ? AND state = 'running' AND worker = ? AND attempts = ?;

-- name: FailJob :execrows
UPDATE jobs
SET state = 'failed', lease_until = NULL, error_code = ?, finished_at = ?
WHERE id = ? AND state = 'running' AND worker = ? AND attempts = ?;

-- name: RetryJob :execrows
-- Back to the queue after a temporary failure, or after a shutdown
-- (then without counting the attempt).
UPDATE jobs
SET state = 'queued', lease_until = NULL, error_code = sqlc.arg(error_code), run_after = sqlc.arg(run_after),
    attempts = attempts - sqlc.arg(give_back)
WHERE id = sqlc.arg(id) AND state = 'running' AND worker = sqlc.arg(worker) AND attempts = sqlc.arg(attempt);

-- name: DeleteFinishedJobs :execrows
DELETE FROM jobs
WHERE finished_at IS NOT NULL AND finished_at < ?
LIMIT 1000;
