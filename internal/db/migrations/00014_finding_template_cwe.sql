-- The CWE of a library template.

-- +goose Up
-- cwe is the number of an entry of the MITRE CWE List, NULL without one. It is
-- part of the language-neutral half of a template, like the severity. The
-- application checks it against the list it is pinned to, so the database only
-- refuses what can never be an ID.
ALTER TABLE finding_templates
    ADD COLUMN cwe INT UNSIGNED NULL AFTER severity_reason,
    ADD CONSTRAINT ck_finding_templates_cwe CHECK (cwe > 0);

-- +goose Down
ALTER TABLE finding_templates
    DROP CHECK ck_finding_templates_cwe,
    DROP COLUMN cwe;
