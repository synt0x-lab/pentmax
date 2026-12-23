// Package audit records security-relevant events in a tamper-evident,
// append-only log.
//
//   - Events are stored in audit_events, chained by HMAC-SHA256: each event's
//     hash covers its fields and the previous event's hash. The keys live
//     outside the database (audit.keys), so someone with database access
//     alone cannot rewrite the chain unnoticed.
//   - Triggers refuse UPDATE and DELETE on audit_events for every account;
//     the application account cannot drop them.
//   - State changes record their events in the same transaction as the
//     change (Auditor.Atomic): no change without its record. Events outside a
//     change (failed sign-ins, denied attempts) are recorded best-effort
//     (Recorder.Record) and fall back to the application log if the database
//     write fails.
//   - Committed events can be forwarded to the application log as JSON for
//     an off-host copy.
//
// Events must never contain secrets (passwords, tokens, hashes of either)
// or finding content.
package audit

import (
	"context"
	"database/sql"
	"maps"

	"github.com/synt0x-lab/pentmax/internal/id"
)

// Outcomes.
const (
	OutcomeSuccess = "success"
	OutcomeFailure = "failure"
	OutcomeDenied  = "denied"
)

// Actions.
const (
	ActionSignIn         = "auth.sign_in"
	ActionSignOut        = "auth.sign_out"
	ActionReauthenticate = "auth.reauthenticate"
	ActionPasswordChange = "auth.password_change"
	// Self-service password reset. A request is recorded when the
	// worker handles it: the target is the account it was for, or none with
	// an e-mail digest (reason unknown_account); the outcome is success
	// when a link was sent, denied when the request was ignored (reason:
	// deactivated, wrong_surface, no_client, no_password, recently_sent).
	// The reset itself targets the account and holds the revoked counts.
	// Never the token, the address or the link.
	ActionPasswordResetRequest = "auth.password_reset_request"
	ActionPasswordReset        = "auth.password_reset"

	// Multi-factor authentication. Details hold the method
	// (totp, webauthn, recovery_code) and counts, never codes, secrets or
	// credential data; the target of a factor change is the user.
	ActionMFAVerify        = "auth.mfa_verify"
	ActionMFAEnrol         = "auth.mfa_enrol"
	ActionMFARemove        = "auth.mfa_remove"
	ActionMFARecoveryCodes = "auth.mfa_recovery_codes"
	ActionUserMFAReset     = "user.mfa_reset"
	ActionMFARewrap        = "mfa.rewrap"

	ActionUserCreate      = "user.create"
	ActionUserUpdate      = "user.update"
	ActionUserDeactivate  = "user.deactivate"
	ActionUserReactivate  = "user.reactivate"
	ActionUserSetPassword = "user.set_password"
	ActionUserUnlock      = "user.unlock"
	// Ending sessions from the command line: the target is the
	// user, or none for every account; details hold the counts of revoked
	// sessions and tokens.
	ActionUserEndSessions    = "user.end_sessions"
	ActionUserEndAllSessions = "user.end_all_sessions"
	// Account removal: the target is the anonymized account;
	// details hold counts, never the former address or name.
	ActionUserRemove = "user.remove"

	// Personal API tokens: the target is the token's owner;
	// details hold the token's ID, scope and expiry, never the token or its
	// hash, nor its name (free text).
	ActionTokenCreate = "token.create"
	ActionTokenRevoke = "token.revoke"

	// Portal access: the target is the contact; details hold the
	// client ID and, once it exists, the portal account's ID. Never the
	// token, the address or the name.
	ActionPortalInvite           = "portal.invite"
	ActionPortalInvitationRevoke = "portal.invitation_revoke"
	ActionPortalInvitationAccept = "portal.invitation_accept"
	ActionPortalAccessRevoke     = "portal.access_revoke"

	// Clients and contacts. Details hold identifiers and the
	// names of changed fields, never the values: the log is append-only, and
	// contact details are personal data that must remain erasable.
	ActionClientCreate  = "client.create"
	ActionClientUpdate  = "client.update"
	ActionClientDelete  = "client.delete"
	ActionContactCreate = "client.contact_create"
	ActionContactUpdate = "client.contact_update"
	ActionContactDelete = "client.contact_delete"
	// Engagement changes: the target is the engagement;
	// details hold IDs and changed field names. Assignment events name the
	// assigned user in "user_id".
	ActionEngagementCreate   = "engagement.create"
	ActionEngagementUpdate   = "engagement.update"
	ActionEngagementDelete   = "engagement.delete"
	ActionEngagementAssign   = "engagement.assign"
	ActionEngagementUnassign = "engagement.unassign"
	// Lifecycle: a transition records the states, the
	// acknowledged warnings, the timeline event and a MAC of the reason (never
	// the reason); a purge records what it deleted.
	ActionEngagementTransition = "engagement.transition"
	ActionEngagementPurge      = "engagement.purge"
	// ActionEngagementPurgeFiles is the removal of a purged engagement's
	// stored files after the purge committed: counts of files,
	// removed and failed; outcome failure when any removal failed (the
	// orphan sweeper retries them).
	ActionEngagementPurgeFiles = "engagement.purge_files"
	// Scope items: the target is the engagement; details
	// hold the item ID, its type and scope flag, changed field names and
	// import counts, never the targets themselves.
	ActionScopeCreate = "scope.create"
	ActionScopeUpdate = "scope.update"
	ActionScopeDelete = "scope.delete"
	ActionScopeImport = "scope.import"
	// Tool imports: the target is the engagement;
	// details hold the import ID, the tool and counts, never the file name,
	// hosts, titles or the tool's issue identifiers. Each finding an applied
	// import creates is finding.create with "import_id" in its details.
	ActionImportCreate  = "import.create"
	ActionImportApply   = "import.apply"
	ActionImportDiscard = "import.discard"
	// Checklists. Templates: the target is the template;
	// details hold counts of sections and items, never names or text. Runs
	// and items: the target is the engagement; details hold the run and item
	// IDs, the status and counts, never the note.
	ActionChecklistTemplateCreate = "checklist.template_create"
	ActionChecklistTemplateUpdate = "checklist.template_update"
	ActionChecklistTemplateDelete = "checklist.template_delete"
	ActionChecklistCreate         = "checklist.create"
	ActionChecklistDelete         = "checklist.delete"
	ActionChecklistItemUpdate     = "checklist.item_update"
	// Scoping questionnaires. Templates: the target is the
	// template; details hold the number of questions, never the text.
	// Questionnaires: the target is the engagement; details hold the
	// questionnaire and template IDs, the number of answered questions and
	// conversion counts, never answers or the reason of a return (they may
	// hold client-confidential data). Saving and submitting are done by
	// portal users.
	ActionQuestionnaireTemplateCreate = "questionnaire_template.create"
	ActionQuestionnaireTemplateUpdate = "questionnaire_template.update"
	ActionQuestionnaireTemplateDelete = "questionnaire_template.delete"
	ActionQuestionnaireSend           = "questionnaire.send"
	ActionQuestionnaireSave           = "questionnaire.save"
	ActionQuestionnaireSubmit         = "questionnaire.submit"
	ActionQuestionnaireReturn         = "questionnaire.return"
	ActionQuestionnaireDelete         = "questionnaire.delete"
	ActionQuestionnaireConvert        = "questionnaire.convert"
	// Credential vault: the target is the engagement;
	// details hold the entry ID, kind and codes, never a label, a username,
	// a target or the secret. A reveal is recorded in the transaction that
	// reads the secret. vault.shred is written by the maintenance loop
	// (expiry); shredding at closure is part of engagement.transition.
	ActionVaultCreate = "vault.create"
	ActionVaultUpdate = "vault.update"
	ActionVaultDelete = "vault.delete"
	ActionVaultReveal = "vault.reveal"
	ActionVaultShred  = "vault.shred"
	ActionVaultRewrap = "vault.rewrap"
	// Engagement files: the target is the engagement;
	// details hold the file ID, size and detected media type, never the
	// file name (personal data, e.g. a person's name in a document title)
	// or content. Downloads are recorded best-effort: who read which
	// confidential file.
	ActionFileUpload   = "file.upload"
	ActionFileDownload = "file.download"
	ActionFileDelete   = "file.delete"
	// Documents of a testing authorization are file.* events too, with
	// "purpose" and "authorization_id" in their details.
	//
	// Rules of engagement: the target is the engagement;
	// details hold the record's ID, the authorization type and the names of
	// changed fields, never the values (who granted it, notes, contact
	// details: personal data that must remain erasable).
	ActionAuthorizationCreate    = "authorization.create"
	ActionAuthorizationUpdate    = "authorization.update"
	ActionAuthorizationDelete    = "authorization.delete"
	ActionTestingWindowCreate    = "testing_window.create"
	ActionTestingWindowUpdate    = "testing_window.update"
	ActionTestingWindowDelete    = "testing_window.delete"
	ActionEmergencyContactCreate = "emergency_contact.create"
	ActionEmergencyContactUpdate = "emergency_contact.update"
	ActionEmergencyContactDelete = "emergency_contact.delete"
	// Findings: the target is the engagement; details hold
	// the finding's ID, severity, number of affected assets, the names of
	// changed fields and acknowledged scope warning codes with the timeline
	// event ID and an HMAC of the reason. Never the title, the
	// content or asset values: client-confidential vulnerability data.
	ActionFindingCreate = "finding.create"
	ActionFindingUpdate = "finding.update"
	ActionFindingDelete = "finding.delete"
	// An export of an engagement's findings as a file, recorded before the file
	// is sent: details hold the format, the number of findings, whether drafts
	// were included and the SHA-256 of the file.
	ActionFindingExport = "finding.export"
	// Finding status and comments: a status change records
	// the action, both statuses, whether it was an approval, acknowledged
	// warning codes with the timeline event and a MAC of the reason (a
	// reopening always has one). Comments record their IDs, never the text.
	ActionFindingStatus        = "finding.status"
	ActionFindingCommentCreate = "finding.comment_create"
	ActionFindingCommentDelete = "finding.comment_delete"
	// Remediation: a change of a published finding's
	// remediation status by the client (surface portal) or the team; details
	// hold the finding and history event IDs, both statuses, the surface and
	// a MAC of the note when there is one, never the note.
	ActionFindingRemediation = "finding.remediation"
	// Evidence: uploads, downloads of the original and
	// deletions are file.* events with "purpose" evidence and the finding
	// and evidence IDs in their details; viewing a preview is not recorded.
	// A caption change or a new order is evidence.update with the changed
	// field names only, never the caption.
	ActionEvidenceUpdate = "evidence.update"
	// Finding library: the target is the template; details
	// hold locale codes, the severity, the names of changed fields and, for
	// a template saved from a finding, the engagement and finding IDs (the
	// copied text may hold client data, so where it came from is recorded).
	// Never titles or content. A finding created from a template is
	// finding.create with "template_id", "template_version", "locale" and
	// "translation_needed" in its details.
	ActionTemplateCreate            = "library.template_create"
	ActionTemplateUpdate            = "library.template_update"
	ActionTemplateDelete            = "library.template_delete"
	ActionTemplateTranslationPut    = "library.translation_put"
	ActionTemplateTranslationDelete = "library.translation_delete"
	// An import of a Vulnatrix release, without a target; details hold its
	// version, the SHA-256 of the uploaded SHA256SUMS and dataset, whether the
	// admin confirmed having checked the signature, and the number of
	// templates per outcome. Every template it created or changed has an event
	// of its own before it, with "origin" vulnatrix, the Vulnatrix ID and the
	// release; "overwrote_local_edit" is set where an edit made here was lost.
	ActionVulnatrixImport = "library.vulnatrix_import"
	// Storage key rotation (`pentmax storage rewrap`, CLI): details hold the
	// new key ID and the number of rewrapped files.
	ActionStorageRewrap = "storage.rewrap"
	// Backups, both from the CLI. backup.create targets
	// the recorded backup run; details hold the snapshot time, schema
	// version, counts, archive size and SHA-256 and the number of missing
	// blobs. backup.restore has no target; details hold the restored
	// archive's snapshot time, chain digest, instance ID and the schema
	// versions before and after. It is the first event a restored log
	// gains, so the chain itself shows when a restore happened.
	ActionBackupCreate  = "backup.create"
	ActionBackupRestore = "backup.restore"
	// Organization settings: details hold the names and new
	// values of the changed settings. There is no target.
	ActionSettingsUpdate = "settings.update"
	// Report templates: the target is the template; details
	// hold the version ID and number, the template name, the SHA-256 and
	// size of the stored version and the number of catalog warnings.
	// Downloads are recorded best-effort. Installing a built-in template is
	// part of a release and only logged.
	ActionReportTemplateUpload   = "report_template.upload"
	ActionReportTemplateDownload = "report_template.download"
	ActionReportTemplateDelete   = "report_template.delete"
	// Report versions: the target is the engagement;
	// details hold the version ID and number, the template version, the
	// options, and for a rendered version the SHA-256 of its PDF and data.
	// report.generate is the request, report.render the job's outcome
	// (source job, for the requester), report.finalize carries the
	// acknowledged warnings and the MAC of the reason like a lifecycle
	// transition. Downloads of the PDF are file.download events with
	// "purpose" report. The written summary is never recorded, only that it
	// changed.
	ActionReportGenerate      = "report.generate"
	ActionReportRender        = "report.render"
	ActionReportFinalize      = "report.finalize"
	ActionReportDelete        = "report.delete"
	ActionReportSummaryUpdate = "report.summary_update"
	ActionReportPublish       = "report.publish"
	ActionReportWithdraw      = "report.withdraw"
	ActionReportDownload      = "report.download"
	// Retests: the target is the engagement; details hold
	// the retest ID and number, finding counts, the surface of a request,
	// acknowledged warning codes with the timeline event, and MACs of
	// reasons and notes, never their text. A result records the finding and
	// the result code. Evidence of a result is file.* and evidence.update
	// with "purpose" retest_evidence and the retest and finding IDs.
	ActionRetestCreate   = "retest.create"
	ActionRetestUpdate   = "retest.update"
	ActionRetestStart    = "retest.start"
	ActionRetestDecline  = "retest.decline"
	ActionRetestCancel   = "retest.cancel"
	ActionRetestResult   = "retest.result"
	ActionRetestComplete = "retest.complete"
)

// Actor is who performs an action: the user, how they reached pentmax and
// from where. Services take it from their callers and copy it into events.
type Actor struct {
	// UserID is the acting user; zero for the CLI.
	UserID id.ID
	// Source is SourceHTTP, SourceCLI or SourceJob (SourceToken is derived
	// from the request context, see WithToken).
	Source   string
	ClientIP string
}

// Event returns an event performed by a.
func (a Actor) Event(action, outcome string, target id.ID, details map[string]string) Event {
	return Event{
		Action: action, Outcome: outcome, Source: a.Source,
		ActorID: a.UserID, TargetID: target, ClientIP: a.ClientIP, Details: details,
	}
}

// Sources: how the actor reached pentmax.
const (
	SourceHTTP = "http"
	// SourceCLI: `pentmax admin` on the server (operator with container
	// access); there is no actor user.
	SourceCLI = "cli"
	// SourceJob: a background job acting for the user who asked for it
	// (the report render job), or for nobody (the retention
	// purge: no actor user); there is no client IP.
	SourceJob = "job"
	// SourceToken: an HTTP request authenticated by a personal API token of
	// the actor. Never set by callers: the log turns SourceHTTP
	// into it for requests whose context carries a token (WithToken), and
	// adds the token's ID to the details.
	SourceToken = "token"
)

// DetailTokenID is the detail key of the token that authenticated a
// SourceToken event.
const DetailTokenID = "token_id"

type tokenKey struct{}

// WithToken returns a copy of ctx whose HTTP events are recorded as
// performed with the API token tokenID. The session middleware
// sets it for every request authenticated by a token, so no service needs
// to know how its caller authenticated.
func WithToken(ctx context.Context, tokenID id.ID) context.Context {
	return context.WithValue(ctx, tokenKey{}, tokenID)
}

// tokenFrom returns the token of ctx, or the zero ID.
func tokenFrom(ctx context.Context) id.ID {
	v, _ := ctx.Value(tokenKey{}).(id.ID)
	return v
}

// withTokenSource rewrites an HTTP event of a token request: source token
// and the token's ID in the details. Other sources (a job started by a
// token request) stay as they are.
func withTokenSource(ctx context.Context, e Event) Event {
	tid := tokenFrom(ctx)
	if tid.IsZero() || (e.Source != "" && e.Source != SourceHTTP) {
		return e
	}
	details := make(map[string]string, len(e.Details)+1)
	maps.Copy(details, e.Details)
	details[DetailTokenID] = tid.String()
	e.Source, e.Details = SourceToken, details
	return e
}

// Event is one audit record as callers describe it. The log adds the time,
// the request ID from the context and the chain fields.
type Event struct {
	// Action is a dotted event name, e.g. "auth.sign_in".
	Action string
	// Outcome is OutcomeSuccess, OutcomeFailure or OutcomeDenied.
	Outcome string
	// Source is SourceHTTP (default when empty), SourceCLI or SourceJob;
	// SourceToken is set by the log (WithToken).
	Source string
	// ActorID is the acting user, if known.
	ActorID id.ID
	// TargetID is the object the action was applied to. Its kind follows
	// from the action: a user for user.*, a client for client.create/
	// update/delete, a contact for client.contact_*, an engagement for
	// engagement.*, scope.*, file.*, authorization.*, testing_window.* and
	// emergency_contact.*, finding.* and evidence.*, a finding template for
	// library.* except library.vulnatrix_import, a backup run for
	// backup.create; none for that import, storage.rewrap, settings.update
	// and backup.restore.
	TargetID id.ID
	// ClientIP is the client address (clientip package).
	ClientIP string
	// Details are action-specific, non-secret values.
	Details map[string]string
}

// Recorder records events that are not part of a state change. It must be
// safe for concurrent use and never fails the calling operation; it reports
// its own errors.
type Recorder interface {
	Record(ctx context.Context, e Event)
}

// Auditor is a Recorder that can also record events atomically with a
// state change.
type Auditor interface {
	Recorder
	// Atomic runs fn in a new database transaction. Events passed to record
	// are written to the audit log in the same transaction, after fn
	// returns and before the commit. If fn or the audit write fails, the
	// transaction is rolled back and the error returned: a change never
	// commits without its record.
	Atomic(ctx context.Context, fn func(tx *sql.Tx, record func(Event)) error) error
}
