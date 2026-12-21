-- The installation.

-- +goose Up
-- Identity of this Pentmax installation: a single row created on the first
-- start of `pentmax serve`. Logged at startup so that log streams of several
-- installations can be told apart.
CREATE TABLE instance (
    id         BINARY(16)       NOT NULL,
    singleton  TINYINT UNSIGNED NOT NULL DEFAULT 1,
    created_at DATETIME(6)      NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_instance_singleton (singleton),
    CONSTRAINT ck_instance_singleton CHECK (singleton = 1)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- +goose Down
DROP TABLE instance;
