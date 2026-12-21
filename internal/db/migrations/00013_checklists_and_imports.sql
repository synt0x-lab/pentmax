-- Tool imports and checklists.

-- +goose Up
-- Tool import: a Burp, Nessus or Nmap file is read into proposed findings
-- and scope suggestions, kept here until the team applies or discards them,
-- or they expire. The uploaded file itself is never stored, only what
-- pentmax made of it.
CREATE TABLE tool_imports (
    id            BINARY(16)                      NOT NULL,
    engagement_id BINARY(16)                      NOT NULL,
    tool          ENUM ('burp', 'nessus', 'nmap') NOT NULL,
    -- The uploaded file's name, for the team's list. Not audited.
    filename      VARCHAR(255)                    NOT NULL,
    -- Counts for the list, so it does not read the content.
    finding_count SMALLINT UNSIGNED               NOT NULL,
    host_count    SMALLINT UNSIGNED               NOT NULL,
    -- The proposals as JSON (toolimport.Result), written once.
    content       MEDIUMTEXT                      NOT NULL,
    created_by    BINARY(16)                      NOT NULL,
    created_at    DATETIME(6)                     NOT NULL,
    -- After this time the maintenance loop deletes the row.
    expires_at    DATETIME(6)                     NOT NULL,
    PRIMARY KEY (id),
    KEY ix_tool_imports_engagement (engagement_id, created_at),
    KEY ix_tool_imports_expiry (expires_at),
    CONSTRAINT fk_tool_imports_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT fk_tool_imports_creator FOREIGN KEY (created_by) REFERENCES users (id),
    CONSTRAINT ck_tool_imports_expiry CHECK (expires_at > created_at),
    CONSTRAINT ck_tool_imports_filename CHECK (filename <> '')
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- A checklist template is organization-wide, like the finding library. Its
-- sections and items are kept as one JSON document (checklist.Content),
-- because a template is always edited and copied as a whole. A run copies
-- the items of a template into an engagement, one row per item, so that
-- the team can work on items one by one and a later change of the template
-- does not change a running checklist.
--
-- Built-in templates are installed at every start: a row with a
-- builtin_key belongs to the release, nobody created it, and it cannot be
-- changed or deleted through the API. Its source columns name where the
-- content comes from and under which license; content_sha256 lets a start
-- skip an unchanged template.
CREATE TABLE checklist_templates (
    id             BINARY(16)        NOT NULL,
    builtin_key    VARCHAR(64)       NULL,
    name           VARCHAR(200)      NOT NULL,
    -- Plain text, at most 2,000 characters (enforced by the application).
    description    TEXT              NOT NULL,
    -- The sections and items as JSON, validated by the application.
    content        MEDIUMTEXT        NOT NULL,
    item_count     SMALLINT UNSIGNED NOT NULL,
    -- NULL exactly for a built-in template, which nobody created.
    created_by     BINARY(16)        NULL,
    updated_by     BINARY(16)        NULL,
    -- Optimistic concurrency. A run records the version it copied.
    version        INT UNSIGNED      NOT NULL DEFAULT 1,
    created_at     DATETIME(6)       NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at     DATETIME(6)       NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    source_name    VARCHAR(200)      NOT NULL DEFAULT '',
    source_version VARCHAR(100)      NOT NULL DEFAULT '',
    source_url     VARCHAR(500)      NOT NULL DEFAULT '',
    license        VARCHAR(100)      NOT NULL DEFAULT '',
    license_url    VARCHAR(500)      NOT NULL DEFAULT '',
    content_sha256 BINARY(32)        NULL,
    PRIMARY KEY (id),
    KEY ix_checklist_templates_name (name),
    UNIQUE KEY uq_checklist_templates_builtin (builtin_key),
    CONSTRAINT fk_checklist_templates_created_by FOREIGN KEY (created_by) REFERENCES users (id),
    CONSTRAINT fk_checklist_templates_updated_by FOREIGN KEY (updated_by) REFERENCES users (id),
    CONSTRAINT ck_checklist_templates_name CHECK (name <> ''),
    CONSTRAINT ck_checklist_templates_builtin CHECK (
        (builtin_key IS NULL AND created_by IS NOT NULL AND updated_by IS NOT NULL AND content_sha256 IS NULL)
        OR (builtin_key IS NOT NULL AND builtin_key <> '' AND created_by IS NULL AND updated_by IS NULL
            AND content_sha256 IS NOT NULL AND LENGTH(content_sha256) = 32))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

CREATE TABLE checklist_runs (
    id               BINARY(16)   NOT NULL,
    engagement_id    BINARY(16)   NOT NULL,
    name             VARCHAR(200) NOT NULL,
    -- Where the items came from. Cleared when the template is deleted, the
    -- run keeps its items.
    template_id      BINARY(16)   NULL,
    template_version INT UNSIGNED NOT NULL,
    created_by       BINARY(16)   NOT NULL,
    created_at       DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    KEY ix_checklist_runs_engagement (engagement_id, created_at),
    CONSTRAINT fk_checklist_runs_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT fk_checklist_runs_template FOREIGN KEY (template_id) REFERENCES checklist_templates (id) ON DELETE SET NULL,
    CONSTRAINT fk_checklist_runs_creator FOREIGN KEY (created_by) REFERENCES users (id),
    CONSTRAINT ck_checklist_runs_name CHECK (name <> '')
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

CREATE TABLE checklist_items (
    id            BINARY(16)                                           NOT NULL,
    engagement_id BINARY(16)                                           NOT NULL,
    run_id        BINARY(16)                                           NOT NULL,
    -- The order of the items in the run, from 0.
    position      SMALLINT UNSIGNED                                    NOT NULL,
    section       VARCHAR(200)                                         NOT NULL,
    title         VARCHAR(300)                                         NOT NULL,
    -- A reference code of the methodology, for example WSTG-INPV-01.
    ref           VARCHAR(64)                                          NOT NULL DEFAULT '',
    -- Markdown source and its document tree, copied from the
    -- template when the run was made.
    guidance      TEXT                                                 NOT NULL,
    guidance_doc  JSON                                                 NOT NULL,
    doc_version   SMALLINT UNSIGNED                                    NOT NULL,
    status        ENUM ('open', 'passed', 'finding', 'not_applicable') NOT NULL DEFAULT 'open',
    -- Plain text, at most 2,000 characters (enforced by the application).
    note          TEXT                                                 NOT NULL,
    -- Who changed the status or note last, and when. NULL until then.
    updated_by    BINARY(16)                                           NULL,
    updated_at    DATETIME(6)                                          NULL,
    -- Optimistic concurrency per item.
    version       INT UNSIGNED                                         NOT NULL DEFAULT 1,
    PRIMARY KEY (id),
    UNIQUE KEY uq_checklist_items_position (run_id, position),
    KEY ix_checklist_items_engagement (engagement_id),
    CONSTRAINT fk_checklist_items_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT fk_checklist_items_run FOREIGN KEY (run_id) REFERENCES checklist_runs (id) ON DELETE CASCADE,
    CONSTRAINT fk_checklist_items_updated_by FOREIGN KEY (updated_by) REFERENCES users (id),
    CONSTRAINT ck_checklist_items_title CHECK (title <> '')
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- The findings an item with status finding points to, all of the same
-- engagement. Deleting a finding removes its links.
CREATE TABLE checklist_item_findings (
    item_id       BINARY(16) NOT NULL,
    finding_id    BINARY(16) NOT NULL,
    engagement_id BINARY(16) NOT NULL,
    PRIMARY KEY (item_id, finding_id),
    KEY ix_checklist_item_findings_finding (finding_id),
    KEY ix_checklist_item_findings_engagement (engagement_id),
    CONSTRAINT fk_checklist_item_findings_item FOREIGN KEY (item_id) REFERENCES checklist_items (id) ON DELETE CASCADE,
    CONSTRAINT fk_checklist_item_findings_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE CASCADE,
    CONSTRAINT fk_checklist_item_findings_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- +goose Down
DROP TABLE checklist_item_findings;
DROP TABLE checklist_items;
DROP TABLE checklist_runs;
DROP TABLE checklist_templates;
DROP TABLE tool_imports;
