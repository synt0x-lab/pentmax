-- The engagement timeline. It comes after the tables its events refer to
-- (findings, report versions, retest rounds).

-- +goose Up
-- What happened to an engagement, for the people working on it: every
-- transition with the warnings that were acknowledged and the reason given.
-- The reason is plain text here. The audit log holds only an HMAC of it, so
-- the log carries no prose and still proves the reason was not changed
-- later. Deleted with the engagement and by the purge.
CREATE TABLE engagement_timeline (
    id                BINARY(16)    NOT NULL,
    engagement_id     BINARY(16)    NOT NULL,
    -- transition: a change of state (with from_state and to_state).
    -- finding_scope, finding_final, finding_reopen: an acknowledged scope
    -- warning of a finding, a finalization that acknowledged warnings, and
    -- every reopening of a final finding with its reason.
    -- report_final, report_published, report_withdrawn: the finalization of
    -- a report version with the warnings it acknowledged, its publication
    -- to the portal and a withdrawal with its reason.
    -- retest_*: the events of a retest round.
    kind              VARCHAR(32)   NOT NULL,
    -- Set exactly for transitions.
    from_state        VARCHAR(16)   NULL,
    to_state          VARCHAR(16)   NULL,
    -- The finding of a finding_* event, cleared when the finding is deleted.
    finding_id        BINARY(16)    NULL,
    -- The report version of a report_* event.
    report_version_id BINARY(16)    NULL,
    -- The round of a retest_* event.
    retest_id         BINARY(16)    NULL,
    -- Acknowledged warning codes, comma-separated and sorted, empty when
    -- none were raised.
    warnings          VARCHAR(1000) NOT NULL,
    reason            TEXT          NOT NULL,
    actor_id          BINARY(16)    NOT NULL,
    created_at        DATETIME(6)   NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    KEY ix_engagement_timeline_engagement (engagement_id, created_at),
    CONSTRAINT fk_engagement_timeline_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT fk_engagement_timeline_actor FOREIGN KEY (actor_id) REFERENCES users (id),
    -- Acknowledging warnings requires a reason.
    CONSTRAINT ck_engagement_timeline_reason CHECK (warnings = '' OR reason <> ''),
    CONSTRAINT fk_engagement_timeline_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE SET NULL,
    CONSTRAINT ck_engagement_timeline_states CHECK ((kind = 'transition') = (from_state IS NOT NULL AND to_state IS NOT NULL)),
    CONSTRAINT fk_engagement_timeline_report_version FOREIGN KEY (report_version_id) REFERENCES report_versions (id),
    CONSTRAINT fk_engagement_timeline_retest FOREIGN KEY (retest_id) REFERENCES retests (id),
    CONSTRAINT ck_engagement_timeline_kind CHECK (kind IN ('transition', 'finding_scope', 'finding_final',
        'finding_reopen', 'report_final', 'report_published', 'report_withdrawn', 'retest_requested', 'retest_started',
        'retest_declined', 'retest_cancelled', 'retest_completed'))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- +goose Down
DROP TABLE engagement_timeline;
