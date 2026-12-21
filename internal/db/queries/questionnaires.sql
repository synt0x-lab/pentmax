-- Scoping questionnaires. Templates are organization-wide;
-- questionnaires belong to an engagement and are read through the internal
-- query scope or, on the portal, through the portal query scope.

-- name: ListQuestionnaireTemplates :many
SELECT id, title, question_count, version, created_at, updated_at
FROM questionnaire_templates
ORDER BY title, id
LIMIT ?;

-- name: GetQuestionnaireTemplate :one
SELECT id, title, schema_text, question_count, version, created_at, updated_at
FROM questionnaire_templates
WHERE id = ?;

-- name: CountQuestionnaireTemplates :one
SELECT COUNT(*) AS n
FROM questionnaire_templates;

-- name: CreateQuestionnaireTemplate :exec
INSERT INTO questionnaire_templates (id, title, schema_text, question_count, created_by)
VALUES (?, ?, ?, ?, ?);

-- name: LockQuestionnaireTemplate :one
SELECT id, version
FROM questionnaire_templates
WHERE id = ?
FOR UPDATE;

-- name: UpdateQuestionnaireTemplate :exec
UPDATE questionnaire_templates
SET title = ?, schema_text = ?, question_count = ?, version = version + 1
WHERE id = ?;

-- name: DeleteQuestionnaireTemplate :exec
DELETE FROM questionnaire_templates
WHERE id = ?;

-- name: ListQuestionnaires :many
SELECT q.id, q.template_id, q.title, q.state, q.return_reason, q.sent_at, q.answered_at, q.submitted_at,
       q.converted_at, q.version
FROM questionnaires q
WHERE q.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = q.engagement_id AND a.user_id = sqlc.arg(scope_user_id)))
ORDER BY q.sent_at, q.id
LIMIT ?;

-- name: GetQuestionnaire :one
SELECT q.id, q.template_id, q.title, q.schema_text, q.answers, q.state, q.return_reason, q.sent_by, q.sent_at,
       q.answered_at, q.submitted_by, q.submitted_at, q.converted_by, q.converted_at, q.version,
       e.state AS engagement_state
FROM questionnaires q
JOIN engagements e ON e.id = q.engagement_id
WHERE q.id = sqlc.arg(id) AND q.engagement_id = sqlc.arg(engagement_id)
  AND (CAST(sqlc.arg(scope_all) AS UNSIGNED) = 1
       OR EXISTS (SELECT 1 FROM engagement_assignments a
                  WHERE a.engagement_id = q.engagement_id AND a.user_id = sqlc.arg(scope_user_id)));

-- name: LockQuestionnaire :one
-- scope: locked-by: LockEngagement
SELECT id, title, schema_text, answers, state, submitted_at, version
FROM questionnaires
WHERE id = ? AND engagement_id = ?
FOR UPDATE;

-- name: CountQuestionnaires :one
-- scope: locked-by: LockEngagementForChange
SELECT COUNT(*) AS n
FROM questionnaires
WHERE engagement_id = ?;

-- name: CreateQuestionnaire :exec
-- scope: locked-by: LockEngagementForChange
INSERT INTO questionnaires (id, engagement_id, template_id, title, schema_text, answers, sent_by, sent_at)
VALUES (?, ?, ?, ?, ?, '{}', ?, ?);

-- name: ReturnQuestionnaire :exec
-- scope: locked-by: LockEngagement
UPDATE questionnaires
SET state = 'open', return_reason = ?, version = version + 1
WHERE id = ? AND engagement_id = ?;

-- name: MarkQuestionnaireConverted :exec
-- scope: locked-by: LockEngagement
UPDATE questionnaires
SET converted_by = ?, converted_at = ?, version = version + 1
WHERE id = ? AND engagement_id = ?;

-- name: DeleteQuestionnaire :exec
-- scope: locked-by: LockEngagement
DELETE FROM questionnaires
WHERE id = ? AND engagement_id = ?;

-- name: PurgeQuestionnaires :exec
-- scope: locked-by: LockEngagementForChange
DELETE FROM questionnaires
WHERE engagement_id = ?;

-- name: PortalListQuestionnaires :many
-- The questionnaires of an engagement of the portal user's client, as far
-- as the portal shows the engagement.
SELECT q.id, q.title, q.state, q.return_reason, q.sent_at, q.answered_at, q.submitted_at, q.version
FROM questionnaires q
JOIN engagements e ON e.id = q.engagement_id
WHERE q.engagement_id = sqlc.arg(engagement_id)
  AND e.client_id = sqlc.arg(portal_client_id)
  AND e.state NOT IN ('draft', 'purged')
ORDER BY q.sent_at, q.id
LIMIT ?;

-- name: PortalGetQuestionnaire :one
SELECT q.id, q.title, q.schema_text, q.answers, q.state, q.return_reason, q.sent_at, q.answered_at,
       q.submitted_at, q.version, e.state AS engagement_state
FROM questionnaires q
JOIN engagements e ON e.id = q.engagement_id
WHERE q.id = sqlc.arg(id) AND q.engagement_id = sqlc.arg(engagement_id)
  AND e.client_id = sqlc.arg(portal_client_id)
  AND e.state NOT IN ('draft', 'purged');

-- name: PortalLockQuestionnaire :one
-- Locks the questionnaire and its engagement for the client's change, which
-- orders it with the engagement's transitions.
SELECT q.id, q.schema_text, q.state, q.version, e.state AS engagement_state
FROM questionnaires q
JOIN engagements e ON e.id = q.engagement_id
WHERE q.id = sqlc.arg(id) AND q.engagement_id = sqlc.arg(engagement_id)
  AND e.client_id = sqlc.arg(portal_client_id)
  AND e.state NOT IN ('draft', 'purged')
FOR UPDATE;

-- name: SaveQuestionnaireAnswers :exec
-- scope: locked-by: PortalLockQuestionnaire
UPDATE questionnaires
SET answers = ?, answered_at = ?, version = version + 1
WHERE id = ? AND engagement_id = ?;

-- name: SubmitQuestionnaire :exec
-- scope: locked-by: PortalLockQuestionnaire
UPDATE questionnaires
SET answers = ?, answered_at = ?, state = 'submitted', return_reason = NULL, submitted_by = ?, submitted_at = ?,
    version = version + 1
WHERE id = ? AND engagement_id = ?;
