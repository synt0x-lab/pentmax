-- The finding library, findings with their assets, editors and comments,
-- their evidence and the per-engagement storage quota.

-- +goose Up
-- A template: the language-neutral part. Severity, CVSS vector and the
-- override reason follow the rules of findings. The library is
-- organization-wide, not bound to an engagement.
CREATE TABLE finding_templates (
    id              BINARY(16)       NOT NULL,
    -- The locale the template was first written in. Its translation cannot
    -- be deleted, so a template always has at least one translation.
    source_locale   VARCHAR(35)      NOT NULL,
    severity        VARCHAR(16)      NOT NULL,
    cvss_vector     VARCHAR(256)     NOT NULL DEFAULT '',
    cvss_tenths     TINYINT UNSIGNED NULL,
    severity_source VARCHAR(8)       NOT NULL,
    severity_reason TEXT             NOT NULL DEFAULT (''),
    created_by      BINARY(16)       NOT NULL,
    updated_by      BINARY(16)       NOT NULL,
    -- Optimistic concurrency. Every change of the template or
    -- of one of its translations increments it. A finding records the
    -- version it was copied from.
    version         INT UNSIGNED     NOT NULL DEFAULT 1,
    created_at      DATETIME(6)      NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at      DATETIME(6)      NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    CONSTRAINT fk_finding_templates_created_by FOREIGN KEY (created_by) REFERENCES users (id),
    CONSTRAINT fk_finding_templates_updated_by FOREIGN KEY (updated_by) REFERENCES users (id),
    CONSTRAINT ck_finding_templates_source_locale CHECK (source_locale <> ''),
    CONSTRAINT ck_finding_templates_severity CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    CONSTRAINT ck_finding_templates_cvss CHECK ((cvss_vector = '') = (cvss_tenths IS NULL)),
    CONSTRAINT ck_finding_templates_cvss_tenths CHECK (cvss_tenths IS NULL OR cvss_tenths <= 100),
    CONSTRAINT ck_finding_templates_severity_source CHECK (severity_source IN ('cvss', 'manual')),
    CONSTRAINT ck_finding_templates_severity_cvss CHECK (severity_source = 'manual' OR cvss_vector <> ''),
    CONSTRAINT ck_finding_templates_severity_reason CHECK (
        (severity_reason <> '') = (severity_source = 'manual' AND cvss_vector <> ''))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- The text of a template in one report locale (a canonical BCP 47 tag of
-- reports.locales). A copy into a finding takes the engagement's
-- locale, else en, else the source locale. Fields and limits are those of
-- findings, including the stored document trees.
CREATE TABLE finding_template_translations (
    template_id    BINARY(16)        NOT NULL,
    locale         VARCHAR(35)       NOT NULL,
    title          VARCHAR(300)      NOT NULL,
    description    MEDIUMTEXT        NOT NULL,
    impact         MEDIUMTEXT        NOT NULL,
    recommendation MEDIUMTEXT        NOT NULL,
    refs           MEDIUMTEXT        NOT NULL,
    docs           JSON              NOT NULL,
    docs_version   SMALLINT UNSIGNED NOT NULL,
    updated_by     BINARY(16)        NOT NULL,
    updated_at     DATETIME(6)       NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (template_id, locale),
    FULLTEXT KEY ft_finding_template_translations (title, description, impact, recommendation, refs),
    CONSTRAINT fk_finding_template_translations_template FOREIGN KEY (template_id) REFERENCES finding_templates (id) ON DELETE CASCADE,
    CONSTRAINT fk_finding_template_translations_updated_by FOREIGN KEY (updated_by) REFERENCES users (id),
    CONSTRAINT ck_finding_template_translations_locale CHECK (locale <> ''),
    CONSTRAINT ck_finding_template_translations_title CHECK (title <> '')
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- Findings: the vulnerabilities of an engagement with their Markdown
-- content, the stored document trees of that content, CVSS scores, review
-- and remediation status.
CREATE TABLE findings (
    id                  BINARY(16)        NOT NULL,
    engagement_id       BINARY(16)        NOT NULL,
    title               VARCHAR(300)      NOT NULL,
    -- info, low, medium, high or critical.
    severity            VARCHAR(16)       NOT NULL,
    -- The canonical vector, empty when the finding has none.
    cvss_vector         VARCHAR(256)      NOT NULL DEFAULT '',
    -- The score times ten (0..100), computed when the finding is saved;
    -- NULL exactly when there is no vector.
    cvss_tenths         TINYINT UNSIGNED  NULL,
    -- cvss: the severity is the rating of the score. manual: set by hand,
    -- either without a vector or as a flagged override of it.
    severity_source     VARCHAR(8)        NOT NULL DEFAULT 'manual',
    -- Why an override differs from the score; required exactly for one.
    severity_reason     TEXT              NOT NULL DEFAULT (''),
    -- A finding copied from a template keeps where it came from: the template
    -- (cleared when the template is deleted), the template version and the
    -- locale of the copied translation. translation_needed flags a copy whose
    -- translation in the engagement's locale was missing, so the en (or source
    -- locale) text was copied instead. A user clears it once the
    -- text is translated. Editing a template never changes findings: they
    -- hold a copy.
    template_id         BINARY(16)        NULL,
    template_version    INT UNSIGNED      NULL,
    template_locale     VARCHAR(35)       NOT NULL DEFAULT '',
    translation_needed  BOOLEAN           NOT NULL DEFAULT FALSE,
    -- The tool's identifier of the issue a finding was imported from (for
    -- example nessus:19506), so that a later import of the same issue is marked.
    -- Empty for findings that were not imported.
    import_key          VARCHAR(64)       NOT NULL DEFAULT '',
    -- The status of a finding: draft, in_review (submitted for
    -- review) or final. A final finding is locked until it is reopened.
    -- approved marks a final finding that a reviewer approved while review was
    -- required. The *_by columns pair with the *_at columns. The checks name
    -- only the time columns, the user columns are kept in step by the
    -- application.
    status              VARCHAR(16)       NOT NULL DEFAULT 'draft',
    submitted_by        BINARY(16)        NULL,
    submitted_at        DATETIME(6)       NULL,
    finalized_by        BINARY(16)        NULL,
    finalized_at        DATETIME(6)       NULL,
    approved            BOOLEAN           NOT NULL DEFAULT FALSE,
    -- The remediation status of a finding, independent of its
    -- content status. The portal sets open, fix_reported and risk_accepted;
    -- retests set the others. remediation_version is the ETag of the
    -- remediation, separate from the content's version, so that a remediation
    -- change neither conflicts with an edit nor makes its author an editor.
    remediation_status  VARCHAR(16)       NOT NULL DEFAULT 'open',
    remediation_version INT UNSIGNED      NOT NULL DEFAULT 1,
    -- Markdown sources. The API calls refs "references", a reserved word.
    description         MEDIUMTEXT        NOT NULL,
    impact              MEDIUMTEXT        NOT NULL,
    recommendation      MEDIUMTEXT        NOT NULL,
    refs                MEDIUMTEXT        NOT NULL,
    -- The document trees of the four fields, parsed on write (parsing is
    -- the expensive part). docs_version is the tree format they were made
    -- with. Reads parse again when it is older than the current one.
    docs                JSON              NOT NULL,
    docs_version        SMALLINT UNSIGNED NOT NULL,
    evidence_seq        INT UNSIGNED      NOT NULL DEFAULT 0,
    created_by          BINARY(16)        NOT NULL,
    updated_by          BINARY(16)        NOT NULL,
    -- Optimistic concurrency.
    version             INT UNSIGNED      NOT NULL DEFAULT 1,
    created_at          DATETIME(6)       NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at          DATETIME(6)       NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    KEY ix_findings_engagement (engagement_id, created_at),
    -- findings(id, engagement_id) is the target of the composite foreign key of
    -- evidence, so that evidence cannot name a finding of another engagement.
    -- evidence_seq numbers the evidence of a finding (1, 2, ...). Numbers are
    -- never reused, so a Markdown reference "evidence:3" cannot come to mean
    -- another file after one was deleted.
    UNIQUE KEY uq_findings_engagement (id, engagement_id),
    KEY ix_findings_template (template_id),
    KEY ix_findings_status (engagement_id, status),
    KEY ix_findings_import (engagement_id, import_key),
    FULLTEXT KEY ft_findings (title, description, impact, recommendation, refs),
    CONSTRAINT fk_findings_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT fk_findings_created_by FOREIGN KEY (created_by) REFERENCES users (id),
    CONSTRAINT fk_findings_updated_by FOREIGN KEY (updated_by) REFERENCES users (id),
    CONSTRAINT ck_findings_severity CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    CONSTRAINT ck_findings_title CHECK (title <> ''),
    CONSTRAINT ck_findings_cvss CHECK ((cvss_vector = '') = (cvss_tenths IS NULL)),
    CONSTRAINT ck_findings_cvss_tenths CHECK (cvss_tenths IS NULL OR cvss_tenths <= 100),
    CONSTRAINT ck_findings_severity_source CHECK (severity_source IN ('cvss', 'manual')),
    CONSTRAINT ck_findings_severity_cvss CHECK (severity_source = 'manual' OR cvss_vector <> ''),
    CONSTRAINT ck_findings_severity_reason CHECK (
        (severity_reason <> '') = (severity_source = 'manual' AND cvss_vector <> '')),
    CONSTRAINT fk_findings_template FOREIGN KEY (template_id) REFERENCES finding_templates (id) ON DELETE SET NULL,
    CONSTRAINT ck_findings_template_copy CHECK ((template_version IS NULL) = (template_locale = '')),
    CONSTRAINT ck_findings_translation_needed CHECK (NOT translation_needed OR template_locale <> ''),
    CONSTRAINT fk_findings_submitted_by FOREIGN KEY (submitted_by) REFERENCES users (id),
    CONSTRAINT fk_findings_finalized_by FOREIGN KEY (finalized_by) REFERENCES users (id),
    CONSTRAINT ck_findings_status CHECK (status IN ('draft', 'in_review', 'final')),
    CONSTRAINT ck_findings_finalized CHECK ((status = 'final') = (finalized_at IS NOT NULL)),
    CONSTRAINT ck_findings_submitted CHECK (status <> 'in_review' OR submitted_at IS NOT NULL),
    CONSTRAINT ck_findings_draft CHECK (status <> 'draft' OR submitted_at IS NULL),
    CONSTRAINT ck_findings_approved CHECK (NOT approved OR status = 'final'),
    CONSTRAINT ck_findings_remediation CHECK (remediation_status IN ('open', 'fix_reported', 'retest_pending',
        'resolved', 'not_resolved', 'risk_accepted'))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- The assets a finding affects, typed and normalized like scope items.
-- engagement_id is stored directly, so the table is
-- engagement-bound for the query-scope check and cascades with the
-- engagement as well as with the finding.
CREATE TABLE finding_assets (
    id            BINARY(16)        NOT NULL,
    engagement_id BINARY(16)        NOT NULL,
    finding_id    BINARY(16)        NOT NULL,
    position      SMALLINT UNSIGNED NOT NULL,
    kind          VARCHAR(20)       NOT NULL,
    target        VARCHAR(2048)     NOT NULL,
    ports         VARCHAR(600)      NOT NULL DEFAULT '',
    -- SHA-256 over kind, target and ports. An asset appears once per finding.
    target_key    BINARY(32)        NOT NULL,
    -- The scope warning codes acknowledged for this asset, comma-separated,
    -- empty when none. An unchanged asset whose current warning was already
    -- acknowledged does not raise it again.
    acknowledged  VARCHAR(100)      NOT NULL DEFAULT '',
    PRIMARY KEY (id),
    UNIQUE KEY uq_finding_assets_target (finding_id, target_key),
    KEY ix_finding_assets_finding (finding_id, position),
    CONSTRAINT fk_finding_assets_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT fk_finding_assets_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE CASCADE,
    CONSTRAINT ck_finding_assets_kind CHECK (kind IN ('domain', 'ip', 'cidr', 'ip_range', 'url', 'api', 'mobile_app', 'cloud_account', 'other')),
    CONSTRAINT ck_finding_assets_target CHECK (target <> '')
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- Everyone who changed the content of a finding: its fields, assets or
-- evidence. With review required, none of them may approve it, so the
-- approval is always a second pair of eyes. Rows are never
-- removed while the finding exists, a reopened finding keeps its editors.
CREATE TABLE finding_editors (
    finding_id    BINARY(16)  NOT NULL,
    user_id       BINARY(16)  NOT NULL,
    engagement_id BINARY(16)  NOT NULL,
    first_at      DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (finding_id, user_id),
    KEY ix_finding_editors_engagement (engagement_id),
    CONSTRAINT fk_finding_editors_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE CASCADE,
    CONSTRAINT fk_finding_editors_user FOREIGN KEY (user_id) REFERENCES users (id),
    CONSTRAINT fk_finding_editors_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- Comments on a finding by the engagement's team: Markdown, stored with
-- its document tree like the finding's fields. Not editable, the
-- author or an admin deletes one. Internal only, never shown in the portal
-- or a report. Deleted with the finding, the engagement and by the purge.
CREATE TABLE finding_comments (
    id            BINARY(16)        NOT NULL,
    engagement_id BINARY(16)        NOT NULL,
    finding_id    BINARY(16)        NOT NULL,
    body          TEXT              NOT NULL,
    doc           JSON              NOT NULL,
    doc_version   SMALLINT UNSIGNED NOT NULL,
    author_id     BINARY(16)        NOT NULL,
    created_at    DATETIME(6)       NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    KEY ix_finding_comments_finding (finding_id, created_at),
    CONSTRAINT fk_finding_comments_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT fk_finding_comments_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE CASCADE,
    CONSTRAINT fk_finding_comments_author FOREIGN KEY (author_id) REFERENCES users (id),
    CONSTRAINT ck_finding_comments_body CHECK (body <> '')
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- One piece of evidence: its caption and place among the finding's
-- evidence. The file itself (purpose evidence) and its image rendition
-- (purpose evidence_preview) are attachments that belong to it.
CREATE TABLE evidence (
    id             BINARY(16)        NOT NULL,
    engagement_id  BINARY(16)        NOT NULL,
    finding_id     BINARY(16)        NOT NULL,
    -- The finding's evidence number, referenced from Markdown.
    number         INT UNSIGNED      NOT NULL,
    -- Order in the finding's evidence list.
    position       SMALLINT UNSIGNED NOT NULL,
    caption        VARCHAR(500)      NOT NULL DEFAULT '',
    -- available, not_image, too_large or unreadable.
    preview_status VARCHAR(16)       NOT NULL,
    width          INT UNSIGNED      NULL,
    height         INT UNSIGNED      NULL,
    created_by     BINARY(16)        NOT NULL,
    version        INT UNSIGNED      NOT NULL DEFAULT 1,
    created_at     DATETIME(6)       NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at     DATETIME(6)       NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_evidence_number (finding_id, number),
    KEY ix_evidence_finding (finding_id, position),
    KEY ix_evidence_engagement (engagement_id, finding_id),
    CONSTRAINT fk_evidence_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT fk_evidence_finding FOREIGN KEY (finding_id, engagement_id) REFERENCES findings (id, engagement_id) ON DELETE CASCADE,
    CONSTRAINT fk_evidence_created_by FOREIGN KEY (created_by) REFERENCES users (id),
    CONSTRAINT ck_evidence_number CHECK (number > 0),
    CONSTRAINT ck_evidence_preview CHECK (preview_status IN ('available', 'not_image', 'too_large', 'unreadable')),
    CONSTRAINT ck_evidence_dimensions CHECK ((preview_status = 'available') = (width IS NOT NULL AND height IS NOT NULL))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- Space promised to uploads that are still streaming. An upload
-- reserves its size under the engagement lock before it reads the body;
-- the quota check counts stored files and unexpired reservations, so
-- concurrent uploads cannot together exceed the quota. A reservation is
-- removed when its upload commits or fails; one left behind by a crash
-- stops counting when it expires and is deleted by the maintenance loop.
CREATE TABLE upload_reservations (
    id            BINARY(16)      NOT NULL,
    engagement_id BINARY(16)      NOT NULL,
    bytes         BIGINT UNSIGNED NOT NULL,
    expires_at    DATETIME(6)     NOT NULL,
    created_at    DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    KEY ix_upload_reservations_engagement (engagement_id, expires_at),
    KEY ix_upload_reservations_expiry (expires_at),
    CONSTRAINT fk_upload_reservations_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- +goose Down
DROP TABLE upload_reservations;
DROP TABLE evidence;
DROP TABLE finding_comments;
DROP TABLE finding_editors;
DROP TABLE finding_assets;
DROP TABLE findings;
DROP TABLE finding_template_translations;
DROP TABLE finding_templates;
