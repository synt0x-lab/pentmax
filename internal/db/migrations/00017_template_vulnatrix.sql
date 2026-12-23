-- Library templates imported from a Vulnatrix release.

-- +goose Up
-- A template imported from Vulnatrix keeps where it came from. All of it is
-- internal: reports and the portal never show it.
ALTER TABLE finding_templates
    -- The ID of the Vulnatrix finding, NULL for a template that was not
    -- imported. It is unique, so a later release finds its template again.
    ADD COLUMN vulnatrix_id VARCHAR(40) NULL AFTER cwe,
    -- The newest release the template was brought in line with.
    ADD COLUMN vulnatrix_version VARCHAR(64) NOT NULL DEFAULT '' AFTER vulnatrix_id,
    -- The internal note: why the CWE was chosen, related CWEs and the
    -- typical CVSS vector. Written by the import only.
    ADD COLUMN vulnatrix_note JSON NULL AFTER vulnatrix_version,
    -- SHA-256 of the en text and the CWE as they were imported. The template
    -- was edited here when its current text and CWE have another hash.
    ADD COLUMN vulnatrix_hash BINARY(32) NULL AFTER vulnatrix_note,
    -- Set when a release withdrew the finding: since which release, why, and
    -- the ID of the finding that replaces it, if any.
    ADD COLUMN retired_since VARCHAR(64) NOT NULL DEFAULT '' AFTER vulnatrix_hash,
    ADD COLUMN retired_reason VARCHAR(300) NOT NULL DEFAULT '' AFTER retired_since,
    ADD COLUMN retired_replaced_by VARCHAR(40) NOT NULL DEFAULT '' AFTER retired_reason,
    ADD UNIQUE KEY uq_finding_templates_vulnatrix (vulnatrix_id),
    ADD CONSTRAINT ck_finding_templates_vulnatrix CHECK (
        (vulnatrix_id IS NULL AND vulnatrix_version = '' AND vulnatrix_note IS NULL AND vulnatrix_hash IS NULL)
        OR (vulnatrix_id <> '' AND vulnatrix_version <> '' AND vulnatrix_note IS NOT NULL AND vulnatrix_hash IS NOT NULL)),
    ADD CONSTRAINT ck_finding_templates_retired CHECK (
        (retired_since = '') = (retired_reason = '')
        AND (retired_since = '' OR vulnatrix_id IS NOT NULL)
        AND (retired_replaced_by = '' OR retired_since <> ''));

-- source_changed marks a translation whose en original an import changed. A
-- user clears it once the translation matches again.
ALTER TABLE finding_template_translations
    ADD COLUMN source_changed BOOLEAN NOT NULL DEFAULT FALSE AFTER docs_version;

-- +goose Down
ALTER TABLE finding_template_translations
    DROP COLUMN source_changed;
ALTER TABLE finding_templates
    DROP CHECK ck_finding_templates_retired,
    DROP CHECK ck_finding_templates_vulnatrix,
    DROP KEY uq_finding_templates_vulnatrix,
    DROP COLUMN retired_replaced_by,
    DROP COLUMN retired_reason,
    DROP COLUMN retired_since,
    DROP COLUMN vulnatrix_hash,
    DROP COLUMN vulnatrix_note,
    DROP COLUMN vulnatrix_version,
    DROP COLUMN vulnatrix_id;
