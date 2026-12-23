-- The report option that shows the CWE of the findings.

-- +goose Up
-- Versions made before the option existed do not show it.
ALTER TABLE report_versions
    ADD COLUMN include_cwe BOOLEAN NOT NULL DEFAULT FALSE AFTER final_findings_only;

-- +goose Down
ALTER TABLE report_versions
    DROP COLUMN include_cwe;
