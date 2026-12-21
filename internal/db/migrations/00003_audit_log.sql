-- Tamper-evident audit log.

-- +goose Up
-- Tamper-evident audit log. The triggers that make it append-only are
-- created by a Go migration (go_migrations.go: sqlc cannot parse CREATE
-- TRIGGER).
CREATE TABLE audit_events (
    -- Gap-free position in the hash chain, assigned under the lock of
    -- audit_chain_head. A missing number is evidence of deletion.
    seq         BIGINT UNSIGNED NOT NULL,
    occurred_at DATETIME(6)     NOT NULL,
    -- Dotted event name, e.g. auth.sign_in.
    action      VARCHAR(64)     NOT NULL,
    outcome     VARCHAR(16)     NOT NULL,
    -- http | cli
    source      VARCHAR(16)     NOT NULL,
    -- No foreign keys: the record must outlive the user it names.
    actor_id    BINARY(16)      NULL,
    target_id   BINARY(16)      NULL,
    client_ip   VARCHAR(45)     NOT NULL,
    request_id  VARCHAR(64)     NOT NULL,
    -- Canonical JSON object of string values exactly as hashed (sorted keys).
    -- Text, not the JSON type: MySQL re-serializes JSON values, which would
    -- change the hashed bytes.
    details     TEXT            NOT NULL COLLATE utf8mb4_bin,
    -- Fingerprint of the HMAC key that signed this event.
    key_id      CHAR(16)        NOT NULL,
    prev_hash   BINARY(32)      NOT NULL,
    hash        BINARY(32)      NOT NULL,
    PRIMARY KEY (seq),
    KEY ix_audit_events_occurred (occurred_at),
    KEY ix_audit_events_actor (actor_id),
    KEY ix_audit_events_target (target_id),
    CONSTRAINT ck_audit_events_outcome CHECK (outcome IN ('success', 'failure', 'denied')),
    CONSTRAINT ck_audit_events_seq CHECK (seq > 0),
    -- job: events the render job writes on its own (the PDF it stored, on
    -- behalf of the user who asked for the version). token: requests
    -- authenticated by an API token, with the token's ID in the details.
    CONSTRAINT ck_audit_events_source CHECK (source IN ('http', 'cli', 'job', 'token'))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- The end of the chain. Every append locks this single row (FOR UPDATE), so
-- concurrent writers form one chain instead of forks. It is a convenience
-- for writers; `pentmax audit verify` cross-checks it against the events.
CREATE TABLE audit_chain_head (
    id   TINYINT UNSIGNED NOT NULL,
    seq  BIGINT UNSIGNED  NOT NULL,
    hash BINARY(32)       NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT ck_audit_chain_head_single CHECK (id = 1)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- Genesis: the first event's prev_hash is 32 zero bytes.
INSERT INTO audit_chain_head (id, seq, hash) VALUES (1, 0, UNHEX(REPEAT('00', 32)));

-- +goose Down
DROP TABLE audit_chain_head;
DROP TABLE audit_events;
