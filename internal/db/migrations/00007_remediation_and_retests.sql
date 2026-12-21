-- Remediation and retests: the history of remediation status changes,
-- rounds of retesting published findings, their per-finding results and
-- the evidence of each result.

-- +goose Up
-- Every change of a finding's remediation status, with the note of the
-- client or the team (plain text). The client and the team both see the
-- history. surface is where the change was made. Deleted with the finding,
-- the engagement and by the purge.
CREATE TABLE finding_remediation_events (
    id            BINARY(16)                  NOT NULL,
    engagement_id BINARY(16)                  NOT NULL,
    finding_id    BINARY(16)                  NOT NULL,
    from_status   VARCHAR(16)                 NOT NULL,
    to_status     VARCHAR(16)                 NOT NULL,
    note          TEXT                        NOT NULL,
    actor_id      BINARY(16)                  NOT NULL,
    surface       ENUM ('internal', 'portal') NOT NULL,
    created_at    DATETIME(6)                 NOT NULL,
    PRIMARY KEY (id),
    KEY ix_finding_remediation_events_finding (finding_id, created_at),
    KEY ix_finding_remediation_events_engagement (engagement_id),
    CONSTRAINT fk_finding_remediation_events_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT fk_finding_remediation_events_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE CASCADE,
    CONSTRAINT fk_finding_remediation_events_actor FOREIGN KEY (actor_id) REFERENCES users (id),
    CONSTRAINT ck_finding_remediation_events_from CHECK (from_status IN ('open', 'fix_reported', 'retest_pending',
        'resolved', 'not_resolved', 'risk_accepted')),
    CONSTRAINT ck_finding_remediation_events_to CHECK (to_status IN ('open', 'fix_reported', 'retest_pending',
        'resolved', 'not_resolved', 'risk_accepted'))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- A retest round. requested: asked for, by the client in the portal or by
-- the team. in_progress: started by the team, its findings are
-- retest_pending. completed, declined and cancelled are final. At most one
-- round per engagement is requested or in progress (enforced by the
-- service under the engagement's lock). note is the request's plain-text
-- note, close_reason the plain-text reason of a decline or cancellation.
CREATE TABLE retests (
    id            BINARY(16)                                                              NOT NULL,
    engagement_id BINARY(16)                                                              NOT NULL,
    number        INT UNSIGNED                                                            NOT NULL,
    state         ENUM ('requested', 'in_progress', 'completed', 'declined', 'cancelled') NOT NULL,
    note          TEXT                                                                    NOT NULL,
    requested_by  BINARY(16)                                                              NOT NULL,
    requested_via ENUM ('internal', 'portal')                                             NOT NULL,
    requested_at  DATETIME(6)                                                             NOT NULL,
    started_by    BINARY(16)                                                              NULL,
    started_at    DATETIME(6)                                                             NULL,
    closed_by     BINARY(16)                                                              NULL,
    closed_at     DATETIME(6)                                                             NULL,
    close_reason  TEXT                                                                    NOT NULL,
    version       INT UNSIGNED                                                            NOT NULL DEFAULT 1,
    PRIMARY KEY (id),
    UNIQUE KEY uq_retests_number (engagement_id, number),
    KEY ix_retests_state (engagement_id, state),
    CONSTRAINT fk_retests_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT fk_retests_requested_by FOREIGN KEY (requested_by) REFERENCES users (id),
    CONSTRAINT fk_retests_started_by FOREIGN KEY (started_by) REFERENCES users (id),
    CONSTRAINT fk_retests_closed_by FOREIGN KEY (closed_by) REFERENCES users (id),
    CONSTRAINT ck_retests_number CHECK (number >= 1),
    CONSTRAINT ck_retests_started CHECK ((started_at IS NULL) = (started_by IS NULL)),
    CONSTRAINT ck_retests_closed CHECK ((closed_at IS NULL) = (closed_by IS NULL)),
    CONSTRAINT ck_retests_closed_state CHECK ((closed_at IS NULL) = (state IN ('requested', 'in_progress')))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- A finding of a round: the retest scope. prev_status is the remediation
-- status before the round started (restored by a cancellation and by the
-- result not_tested). result and note (Markdown, with its document tree) are
-- the team's. evidence_seq numbers the result's evidence, never reused.
CREATE TABLE retest_findings (
    retest_id     BINARY(16)        NOT NULL,
    finding_id    BINARY(16)        NOT NULL,
    engagement_id BINARY(16)        NOT NULL,
    prev_status   VARCHAR(16)       NULL,
    result        VARCHAR(16)       NULL,
    note          MEDIUMTEXT        NOT NULL,
    doc           JSON              NOT NULL,
    doc_version   SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    evidence_seq  INT UNSIGNED      NOT NULL DEFAULT 0,
    tested_by     BINARY(16)        NULL,
    tested_at     DATETIME(6)       NULL,
    version       INT UNSIGNED      NOT NULL DEFAULT 1,
    PRIMARY KEY (retest_id, finding_id),
    KEY ix_retest_findings_finding (finding_id),
    KEY ix_retest_findings_engagement (engagement_id),
    CONSTRAINT fk_retest_findings_retest FOREIGN KEY (retest_id) REFERENCES retests (id) ON DELETE CASCADE,
    CONSTRAINT fk_retest_findings_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE CASCADE,
    CONSTRAINT fk_retest_findings_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT fk_retest_findings_tested_by FOREIGN KEY (tested_by) REFERENCES users (id),
    CONSTRAINT ck_retest_findings_result CHECK (result IS NULL OR result IN ('resolved', 'not_resolved', 'not_tested')),
    CONSTRAINT ck_retest_findings_tested CHECK ((result IS NULL) = (tested_at IS NULL) AND (tested_at IS NULL) = (tested_by IS NULL))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- Evidence of a result, like the evidence of a finding but kept
-- apart: it belongs to the retest, never to the finding or its report.
CREATE TABLE retest_evidence (
    id             BINARY(16)   NOT NULL,
    engagement_id  BINARY(16)   NOT NULL,
    retest_id      BINARY(16)   NOT NULL,
    finding_id     BINARY(16)   NOT NULL,
    number         INT UNSIGNED NOT NULL,
    caption        VARCHAR(500) NOT NULL DEFAULT '',
    preview_status VARCHAR(16)  NOT NULL,
    width          INT UNSIGNED NULL,
    height         INT UNSIGNED NULL,
    created_by     BINARY(16)   NOT NULL,
    version        INT UNSIGNED NOT NULL DEFAULT 1,
    created_at     DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_retest_evidence_number (retest_id, finding_id, number),
    KEY ix_retest_evidence_engagement (engagement_id),
    CONSTRAINT fk_retest_evidence_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT fk_retest_evidence_result FOREIGN KEY (retest_id, finding_id) REFERENCES retest_findings (retest_id, finding_id) ON DELETE CASCADE,
    CONSTRAINT fk_retest_evidence_created_by FOREIGN KEY (created_by) REFERENCES users (id),
    CONSTRAINT ck_retest_evidence_number CHECK (number > 0),
    CONSTRAINT ck_retest_evidence_preview CHECK (preview_status IN ('available', 'not_image', 'too_large', 'unreadable')),
    CONSTRAINT ck_retest_evidence_dimensions CHECK ((preview_status = 'available') = (width IS NOT NULL AND height IS NOT NULL))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- +goose Down
DROP TABLE retest_evidence;
DROP TABLE retest_findings;
DROP TABLE retests;
DROP TABLE finding_remediation_events;
