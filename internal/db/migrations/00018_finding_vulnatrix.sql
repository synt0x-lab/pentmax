-- The Vulnatrix origin of findings created from an imported template.

-- +goose Up
-- A copy of the template's origin and internal note at the time the finding was
-- created. Internal like there: reports and the portal never show it.
ALTER TABLE findings
    ADD COLUMN vulnatrix_id VARCHAR(40) NOT NULL DEFAULT '' AFTER import_key,
    ADD COLUMN vulnatrix_version VARCHAR(64) NOT NULL DEFAULT '' AFTER vulnatrix_id,
    ADD COLUMN vulnatrix_note JSON NULL AFTER vulnatrix_version,
    ADD CONSTRAINT ck_findings_vulnatrix CHECK (
        (vulnatrix_id = '') = (vulnatrix_version = '') AND (vulnatrix_id = '') = (vulnatrix_note IS NULL));

-- +goose Down
ALTER TABLE findings
    DROP CHECK ck_findings_vulnatrix,
    DROP COLUMN vulnatrix_note,
    DROP COLUMN vulnatrix_version,
    DROP COLUMN vulnatrix_id;
