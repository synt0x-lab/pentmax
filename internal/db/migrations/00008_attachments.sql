-- Encrypted files of an engagement: authorization documents, evidence,
-- retest evidence and rendered reports.

-- +goose Up
-- Encrypted file attachments. A row holds the metadata of
-- one blob in the storage backend and the key material to decrypt it; the
-- blob itself is named after the row's ID. Attachments are engagement-bound:
-- every request-driven query takes the internal query scope.
CREATE TABLE attachments (
    id                 BINARY(16)      NOT NULL,
    engagement_id      BINARY(16)      NOT NULL,
    -- What the file belongs to: a general engagement file, an authorization
    -- document, evidence or its preview, retest evidence or its rendition,
    -- or the PDF or DOCX of a report version (reachable only through the
    -- version).
    purpose            VARCHAR(32)     NOT NULL,
    -- Documents of an authorization are attachments with their own purpose.
    -- They go with the authorization (CASCADE). MySQL forbids CHECK constraints
    -- on columns with referential actions, so "authorization_id is set exactly
    -- for purpose authorization" is enforced by the application.
    authorization_id   BINARY(16)      NULL,
    -- The files of evidence go with it (CASCADE). As with authorization_id,
    -- "evidence_id is set exactly for the evidence purposes" is enforced by the
    -- application: MySQL forbids CHECK constraints on columns with referential
    -- actions. One original and at most one preview per evidence.
    evidence_id        BINARY(16)      NULL,
    -- The files of retest evidence: the original and at most one rendition.
    retest_evidence_id BINARY(16)      NULL,
    -- The sanitized original name, metadata only: it never becomes part of
    -- a path or object name.
    filename           VARCHAR(255)    NOT NULL,
    -- Media type detected by the server from the content, never taken from
    -- the client.
    content_type       VARCHAR(100)    NOT NULL,
    size_bytes         BIGINT UNSIGNED NOT NULL,
    -- SHA-256 of the plaintext, shown to users to compare copies.
    sha256             BINARY(32)      NOT NULL,
    -- Fingerprint of the key-encryption key and the wrapped data key
    -- (nonce, encrypted key, tag).
    key_id             CHAR(16)        NOT NULL,
    wrapped_dek        VARBINARY(60)   NOT NULL,
    uploaded_by        BINARY(16)      NOT NULL,
    created_at         DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    KEY ix_attachments_engagement (engagement_id, purpose, created_at),
    KEY ix_attachments_key (key_id),
    KEY ix_attachments_authorization (authorization_id, created_at),
    UNIQUE KEY uq_attachments_evidence (evidence_id, purpose),
    UNIQUE KEY uq_attachments_retest_evidence (retest_evidence_id, purpose),
    CONSTRAINT fk_attachments_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT fk_attachments_uploader FOREIGN KEY (uploaded_by) REFERENCES users (id),
    CONSTRAINT ck_attachments_filename CHECK (filename <> ''),
    CONSTRAINT ck_attachments_wrapped_dek CHECK (LENGTH(wrapped_dek) = 60),
    CONSTRAINT ck_attachments_sha256 CHECK (LENGTH(sha256) = 32),
    -- Lower-case hex, so that the case-insensitive collation compares IDs
    -- exactly.
    CONSTRAINT ck_attachments_key_id CHECK (REGEXP_LIKE(key_id, '^[0-9a-f]{16}$', 'c')),
    CONSTRAINT fk_attachments_authorization FOREIGN KEY (authorization_id) REFERENCES testing_authorizations (id) ON DELETE CASCADE,
    CONSTRAINT fk_attachments_evidence FOREIGN KEY (evidence_id) REFERENCES evidence (id) ON DELETE CASCADE,
    CONSTRAINT fk_attachments_retest_evidence FOREIGN KEY (retest_evidence_id) REFERENCES retest_evidence (id) ON DELETE CASCADE,
    CONSTRAINT ck_attachments_purpose CHECK (purpose IN ('engagement_file', 'authorization', 'evidence', 'evidence_preview', 'report',
        'retest_evidence', 'retest_evidence_preview', 'report_docx'))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- +goose Down
DROP TABLE attachments;
