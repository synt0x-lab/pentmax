-- Organization settings: one row, changed by admins at run
-- time. Not engagement-bound, so no query scope. The route policy decides
-- who may change them.

-- name: GetSettings :one
SELECT s.review_required, s.version, s.updated_at, s.updated_by, u.display_name AS updater_name
FROM organization_settings s
LEFT JOIN users u ON u.id = s.updated_by
WHERE s.id = 1;

-- name: LockSettings :one
SELECT review_required, version
FROM organization_settings
WHERE id = 1
FOR UPDATE;

-- name: UpdateSettings :exec
UPDATE organization_settings
SET review_required = ?, updated_by = ?, version = version + 1
WHERE id = 1;

-- name: ShareReviewRequired :one
-- Read lock for a status change of a finding: a concurrent change of the
-- setting waits until the status change commits, so the change follows the
-- rule that was in force when it was made.
SELECT review_required
FROM organization_settings
WHERE id = 1
FOR SHARE;
