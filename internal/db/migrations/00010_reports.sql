-- Reports: templates, the management summary, the immutable report versions
-- with the findings each contains, their publication to the portal and
-- every download.

-- +goose Up
-- Report templates. The files of a version live in
-- reports.templates_path, one canonical tar archive per version named by
-- the version ID; the database holds what describes them and the SHA-256
-- every read checks.
--
-- A template: the name of its manifest, its identity across versions.
-- Built-in templates ship with pentmax and are installed at startup.
CREATE TABLE report_templates (
    id         BINARY(16)  NOT NULL,
    name       VARCHAR(63) NOT NULL,
    builtin    BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_report_templates_name (name),
    CONSTRAINT ck_report_templates_name CHECK (name REGEXP '^[a-z0-9][a-z0-9-]{1,62}$')
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- An immutable version: every upload is a new one, numbered per template
-- from 1. Title and description come from its manifest. Locales lists its
-- catalogs (comma-separated, en first); warnings are the catalog warnings
-- of the upload check as a JSON array. uploaded_by is NULL for built-in
-- versions. A report version that used a version will reference it
-- and keep it from being deleted.
CREATE TABLE report_template_versions (
    id          BINARY(16)        NOT NULL,
    template_id BINARY(16)        NOT NULL,
    number      INT UNSIGNED      NOT NULL,
    title       VARCHAR(100)      NOT NULL,
    description TEXT              NOT NULL,
    sha256      BINARY(32)        NOT NULL,
    size        BIGINT UNSIGNED   NOT NULL,
    files       INT UNSIGNED      NOT NULL,
    locales     VARCHAR(512)      NOT NULL,
    data_schema SMALLINT UNSIGNED NOT NULL,
    kind        VARCHAR(16)       NOT NULL DEFAULT 'report',
    warnings    JSON              NOT NULL,
    builtin     BOOLEAN           NOT NULL DEFAULT FALSE,
    uploaded_by BINARY(16)        NULL,
    created_at  DATETIME(6)       NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_report_template_versions_number (template_id, number),
    UNIQUE KEY uq_report_template_versions_sha256 (template_id, sha256),
    CONSTRAINT fk_report_template_versions_template FOREIGN KEY (template_id) REFERENCES report_templates (id) ON DELETE RESTRICT,
    CONSTRAINT fk_report_template_versions_uploader FOREIGN KEY (uploaded_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT ck_report_template_versions_number CHECK (number >= 1),
    CONSTRAINT ck_report_template_versions_uploader CHECK (builtin OR uploaded_by IS NOT NULL),
    CONSTRAINT ck_report_template_versions_kind CHECK (kind IN ('report', 'retest'))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- The management summary a tester writes for the engagement's reports:
-- Markdown, stored with its document tree like a finding's fields.
-- One row per engagement, created by the first save. Every
-- report version copies it into its data when it is rendered.
CREATE TABLE report_summaries (
    engagement_id BINARY(16)        NOT NULL,
    body          TEXT              NOT NULL,
    doc           JSON              NOT NULL,
    doc_version   SMALLINT UNSIGNED NOT NULL,
    updated_by    BINARY(16)        NOT NULL,
    version       INT UNSIGNED      NOT NULL DEFAULT 1,
    updated_at    DATETIME(6)       NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (engagement_id),
    CONSTRAINT fk_report_summaries_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT fk_report_summaries_updated_by FOREIGN KEY (updated_by) REFERENCES users (id)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- A report version: numbered per engagement from 1, rendered by a job
-- (report.render) with one template version in the engagement's report
-- locale. What it was made from (template version, locale, options,
-- generated_at) never changes. status is pending until the job stores the
-- PDF (ready) or gives up with an error code (failed). A pending version
-- whose job failed without saying so (abandoned) is failed too: the query
-- reads the job. The PDF is an attachment of purpose report, so it counts
-- toward the storage quota, and its SHA-256 and that of data.json are kept
-- for reproduction. The counts are what the render job found, so a version
-- has them exactly when it is ready (NULL while pending and when failed);
-- they give the warnings a finalization raises.
-- A finalized version cannot be deleted. Only the purge removes it.
CREATE TABLE report_versions (
    id                         BINARY(16)      NOT NULL,
    engagement_id              BINARY(16)      NOT NULL,
    number                     INT UNSIGNED    NOT NULL,
    -- Both references are RESTRICT: a round is never deleted, and the original
    -- is final, so only the purge removes either. The purge deletes the retest
    -- reports before the reports they refer to and before the rounds.
    kind                       VARCHAR(16)     NOT NULL DEFAULT 'report',
    retest_id                  BINARY(16)      NULL,
    original_report_version_id BINARY(16)      NULL,
    template_version_id        BINARY(16)      NOT NULL,
    locale                     VARCHAR(35)     NOT NULL,
    include_authorizations     BOOLEAN         NOT NULL,
    final_findings_only        BOOLEAN         NOT NULL,
    -- docx: whether the version was asked for with a DOCX. A ready version
    -- asked for with one has it, a version without never does. The trigger
    -- tr_report_versions_final (go_migrations.go) keeps a final version, with
    -- its DOCX, unchanged.
    docx                       BOOLEAN         NOT NULL DEFAULT FALSE,
    generated_at               DATETIME        NOT NULL,
    requested_by               BINARY(16)      NOT NULL,
    job_id                     BINARY(16)      NOT NULL,
    status                     VARCHAR(16)     NOT NULL DEFAULT 'pending',
    attachment_id              BINARY(16)      NULL,
    pdf_sha256                 BINARY(32)      NULL,
    pdf_size                   BIGINT UNSIGNED NULL,
    data_sha256                BINARY(32)      NULL,
    docx_attachment_id         BINARY(16)      NULL,
    docx_sha256                BINARY(32)      NULL,
    docx_size                  BIGINT UNSIGNED NULL,
    findings                   INT UNSIGNED    NULL,
    findings_not_final         INT UNSIGNED    NULL,
    translation_needed         INT UNSIGNED    NULL,
    assets_out_of_scope        INT UNSIGNED    NULL,
    cvss_stale                 INT UNSIGNED    NULL,
    catalog_fallbacks          INT UNSIGNED    NULL,
    error_code                 VARCHAR(64)     NOT NULL DEFAULT '',
    diagnostics                TEXT            NOT NULL,
    finalized_by               BINARY(16)      NULL,
    finalized_at               DATETIME(6)     NULL,
    approved                   BOOLEAN         NOT NULL DEFAULT FALSE,
    version                    INT UNSIGNED    NOT NULL DEFAULT 1,
    created_at                 DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_report_versions_number (engagement_id, number),
    UNIQUE KEY uq_report_versions_attachment (attachment_id),
    KEY ix_report_versions_template_version (template_version_id),
    KEY ix_report_versions_job (job_id),
    KEY ix_report_versions_retest (retest_id),
    KEY ix_report_versions_original (original_report_version_id),
    UNIQUE KEY uq_report_versions_docx_attachment (docx_attachment_id),
    CONSTRAINT fk_report_versions_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT fk_report_versions_template_version FOREIGN KEY (template_version_id) REFERENCES report_template_versions (id) ON DELETE RESTRICT,
    CONSTRAINT fk_report_versions_requested_by FOREIGN KEY (requested_by) REFERENCES users (id),
    CONSTRAINT fk_report_versions_attachment FOREIGN KEY (attachment_id) REFERENCES attachments (id),
    CONSTRAINT fk_report_versions_finalized_by FOREIGN KEY (finalized_by) REFERENCES users (id),
    CONSTRAINT ck_report_versions_number CHECK (number >= 1),
    CONSTRAINT ck_report_versions_status CHECK (status IN ('pending', 'ready', 'failed')),
    CONSTRAINT ck_report_versions_ready CHECK ((status = 'ready') = (attachment_id IS NOT NULL AND pdf_sha256 IS NOT NULL
        AND pdf_size IS NOT NULL AND data_sha256 IS NOT NULL)),
    CONSTRAINT ck_report_versions_counts CHECK ((status = 'ready') = (findings IS NOT NULL AND findings_not_final IS NOT NULL
        AND translation_needed IS NOT NULL AND assets_out_of_scope IS NOT NULL AND cvss_stale IS NOT NULL
        AND catalog_fallbacks IS NOT NULL)),
    CONSTRAINT ck_report_versions_failed CHECK ((status = 'failed') = (error_code <> '')),
    CONSTRAINT ck_report_versions_final CHECK (finalized_at IS NULL OR status = 'ready'),
    CONSTRAINT ck_report_versions_approved CHECK (NOT approved OR finalized_at IS NOT NULL),
    CONSTRAINT fk_report_versions_retest FOREIGN KEY (retest_id) REFERENCES retests (id),
    CONSTRAINT fk_report_versions_original FOREIGN KEY (original_report_version_id) REFERENCES report_versions (id),
    CONSTRAINT ck_report_versions_kind CHECK (
        (kind = 'report' AND retest_id IS NULL AND original_report_version_id IS NULL)
        OR (kind = 'retest' AND retest_id IS NOT NULL AND original_report_version_id IS NOT NULL)),
    CONSTRAINT fk_report_versions_docx_attachment FOREIGN KEY (docx_attachment_id) REFERENCES attachments (id),
    CONSTRAINT ck_report_versions_docx CHECK (
        (docx_attachment_id IS NULL) = (docx_sha256 IS NULL)
        AND (docx_attachment_id IS NULL) = (docx_size IS NULL)
        AND (docx_attachment_id IS NOT NULL) = (docx AND status = 'ready'))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- The findings a report version contains, written by the render job in the
-- transaction that stores the PDF. A finding is published while a version
-- that contains it is published and not withdrawn. ref, title and severity
-- are the finding as the version shows it: the portal shows this snapshot,
-- never the live finding, whose later edits were not delivered. The row
-- goes with the finding (a draft finding can be deleted while no published
-- version contains it) and with the version.
CREATE TABLE report_version_findings (
    report_version_id BINARY(16)        NOT NULL,
    finding_id        BINARY(16)        NOT NULL,
    engagement_id     BINARY(16)        NOT NULL,
    ref               SMALLINT UNSIGNED NOT NULL,
    title             VARCHAR(300)      NOT NULL,
    severity          VARCHAR(16)       NOT NULL,
    PRIMARY KEY (report_version_id, finding_id),
    KEY ix_report_version_findings_finding (finding_id),
    KEY ix_report_version_findings_engagement (engagement_id),
    CONSTRAINT fk_report_version_findings_version FOREIGN KEY (report_version_id) REFERENCES report_versions (id) ON DELETE CASCADE,
    CONSTRAINT fk_report_version_findings_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE CASCADE,
    CONSTRAINT fk_report_version_findings_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT ck_report_version_findings_ref CHECK (ref >= 1),
    CONSTRAINT ck_report_version_findings_severity CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical'))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- The publication of a final report version to the client's portal. One
-- row per version: publishing again after a withdrawal replaces the stamps
-- (the timeline and the audit log keep the history). A version is visible
-- on the portal while withdrawn_at is NULL. The version must be final,
-- which the service checks under the engagement's lock (a final version
-- never changes, go_migrations.go).
CREATE TABLE report_publications (
    report_version_id BINARY(16)  NOT NULL,
    engagement_id     BINARY(16)  NOT NULL,
    published_by      BINARY(16)  NOT NULL,
    published_at      DATETIME(6) NOT NULL,
    withdrawn_by      BINARY(16)  NULL,
    withdrawn_at      DATETIME(6) NULL,
    PRIMARY KEY (report_version_id),
    KEY ix_report_publications_engagement (engagement_id, published_at),
    CONSTRAINT fk_report_publications_version FOREIGN KEY (report_version_id) REFERENCES report_versions (id) ON DELETE CASCADE,
    CONSTRAINT fk_report_publications_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT fk_report_publications_publisher FOREIGN KEY (published_by) REFERENCES users (id),
    CONSTRAINT fk_report_publications_withdrawer FOREIGN KEY (withdrawn_by) REFERENCES users (id),
    CONSTRAINT ck_report_publications_withdrawn CHECK ((withdrawn_at IS NULL) = (withdrawn_by IS NULL))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- Every download of a report PDF, from either surface: who, when, through
-- which API and the SHA-256 of the PDF that was served. The row is written
-- with the report.download audit event before the first byte is sent, so
-- no download goes unrecorded. No IP address (the audit event has it).
CREATE TABLE report_downloads (
    id                BINARY(16)                  NOT NULL,
    engagement_id     BINARY(16)                  NOT NULL,
    report_version_id BINARY(16)                  NOT NULL,
    user_id           BINARY(16)                  NOT NULL,
    surface           ENUM ('internal', 'portal') NOT NULL,
    -- format: which document was downloaded. sha256 is the digest of that
    -- document.
    format            ENUM ('pdf', 'docx')        NOT NULL DEFAULT 'pdf',
    sha256            BINARY(32)                  NOT NULL,
    downloaded_at     DATETIME(6)                 NOT NULL,
    PRIMARY KEY (id),
    KEY ix_report_downloads_version (report_version_id, downloaded_at),
    KEY ix_report_downloads_engagement (engagement_id),
    CONSTRAINT fk_report_downloads_version FOREIGN KEY (report_version_id) REFERENCES report_versions (id) ON DELETE CASCADE,
    CONSTRAINT fk_report_downloads_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT fk_report_downloads_user FOREIGN KEY (user_id) REFERENCES users (id)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- +goose Down
DROP TABLE report_downloads;
DROP TABLE report_publications;
DROP TABLE report_version_findings;
DROP TABLE report_versions;
DROP TABLE report_summaries;
DROP TABLE report_template_versions;
DROP TABLE report_templates;
