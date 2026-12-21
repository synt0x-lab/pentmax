-- The background job queue and the record of finished backups.

-- +goose Up
-- The background job queue: render, purge and import jobs.
--
-- A job. The payload holds references (IDs, versions), never client
-- content: the table is not engagement-bound and outlives purges until
-- finished jobs are deleted after jobs.retention. The result and the error
-- code follow the same rule.
CREATE TABLE jobs (
    id           BINARY(16)        NOT NULL,
    kind         VARCHAR(64)       NOT NULL,
    payload      JSON              NOT NULL,
    -- queued: waiting for run_after, running: claimed by worker until
    -- lease_until, succeeded and failed are final.
    state        VARCHAR(16)       NOT NULL DEFAULT 'queued',
    -- Incremented by every claim, it also fences a worker whose lease ran
    -- out and was taken over: its updates name the attempt they belong to.
    attempts     SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    max_attempts SMALLINT UNSIGNED NOT NULL,
    run_after    DATETIME(6)       NOT NULL,
    lease_until  DATETIME(6)       NULL,
    worker       VARCHAR(64)       NOT NULL DEFAULT '',
    -- The code of the last failure (e.g. a render error code), no message.
    error_code   VARCHAR(64)       NOT NULL DEFAULT '',
    result       JSON              NULL,
    created_at   DATETIME(6)       NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at   DATETIME(6)       NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    finished_at  DATETIME(6)       NULL,
    PRIMARY KEY (id),
    KEY ix_jobs_queued (state, kind, run_after),
    KEY ix_jobs_lease (state, lease_until),
    KEY ix_jobs_finished (finished_at),
    CONSTRAINT ck_jobs_kind CHECK (kind REGEXP '^[a-z][a-z0-9_.]{0,63}$'),
    CONSTRAINT ck_jobs_state CHECK (state IN ('queued', 'running', 'succeeded', 'failed')),
    CONSTRAINT ck_jobs_attempts CHECK (max_attempts BETWEEN 1 AND 100 AND attempts <= max_attempts),
    CONSTRAINT ck_jobs_lease CHECK ((state = 'running') = (lease_until IS NOT NULL)),
    CONSTRAINT ck_jobs_finished CHECK ((state IN ('succeeded', 'failed')) = (finished_at IS NOT NULL))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- Every backup that `pentmax backup create` finishes leaves a row, so that
-- admins see when the last one was made and the server warns when backups
-- stop. Counts, sizes and digests only: the archive itself never touches
-- the database, and its location is the operator's.
CREATE TABLE backup_runs (
    id             BINARY(16)      NOT NULL,
    -- The time of the consistent snapshot the archive holds, and when the
    -- archive was complete.
    snapshot_at    DATETIME(6)     NOT NULL,
    finished_at    DATETIME(6)     NOT NULL,
    schema_version BIGINT UNSIGNED NOT NULL,
    -- Size and SHA-256 of the encrypted archive as written.
    archive_bytes  BIGINT UNSIGNED NOT NULL,
    archive_sha256 BINARY(32)      NOT NULL,
    tables         INT UNSIGNED    NOT NULL,
    row_count      BIGINT UNSIGNED NOT NULL,
    files          INT UNSIGNED    NOT NULL,
    file_bytes     BIGINT UNSIGNED NOT NULL,
    -- Files whose rows the snapshot holds but whose blobs were gone when
    -- they were copied (deleted since the snapshot, or lost).
    missing_files  INT UNSIGNED    NOT NULL,
    PRIMARY KEY (id),
    KEY ix_backup_runs_finished (finished_at),
    CONSTRAINT ck_backup_runs_sha256 CHECK (LENGTH(archive_sha256) = 32),
    CONSTRAINT ck_backup_runs_times CHECK (finished_at >= snapshot_at)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- +goose Down
DROP TABLE backup_runs;
DROP TABLE jobs;
