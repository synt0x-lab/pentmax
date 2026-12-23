-- The CWE of a finding.

-- +goose Up
-- As in finding_templates. A finding copied from a template takes its CWE.
ALTER TABLE findings
    ADD COLUMN cwe INT UNSIGNED NULL AFTER severity_reason,
    ADD CONSTRAINT ck_findings_cwe CHECK (cwe > 0);

-- +goose Down
ALTER TABLE findings
    DROP CHECK ck_findings_cwe,
    DROP COLUMN cwe;
