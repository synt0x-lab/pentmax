package server

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/logging"
)

// Problem codes: stable, machine-readable reasons that clients react to
// (documented in the API specs).
const (
	codeReauthRequired  = "reauthentication_required"
	codeInvalidPassword = "invalid_password"
	codeAccountLocked   = "account_locked"
	codePasswordPolicy  = "password_policy"
	codeSamePassword    = "same_password"
	codeSelf            = "self"
	codeLastAdmin       = "last_admin"
	codeEmailTaken      = "email_taken"
	codeConflict        = "conflict"
	codeSurfaceChange   = "surface_change"
	codeInvalidField    = "invalid_field"
	codePortalAccess    = "portal_access"
	codeClientInUse     = "client_in_use"
	// Portal access and account removal.
	codeNoEmail           = "no_email"
	codeNoPortalAccess    = "no_portal_access"
	codeNoInvitation      = "no_invitation"
	codeInvitationInvalid = "invitation_invalid"
	// Password reset and outbound mail.
	codePasswordResetUnavailable = "password_reset_unavailable"
	codePasswordResetInvalid     = "password_reset_invalid"
	codeMailUnavailable          = "mail_unavailable"
	codeAccountRemoved           = "account_removed"
	codeAccountActive            = "account_active"
	codeOwnsEngagements          = "owns_engagements"
	codePortalAccount            = "portal_account"
	// Engagement teams.
	codeNotAssignable   = "not_assignable"
	codeOwnerAssignment = "owner_assignment"
	// Scope items.
	codeDuplicate   = "duplicate"
	codeScopeFull   = "scope_full"
	codeInvalidRows = "invalid_rows"
	// Files.
	codeIncompleteUpload = "incomplete_upload"
	codeTooManyFiles     = "too_many_files"
	codeFileUnavailable  = "file_unavailable"
	// Rules of engagement.
	codeTooManyRecords = "too_many_records"
	// Lifecycle.
	codePreconditionsUnmet = "preconditions_unmet"
	codeInvalidTransition  = "invalid_transition"
	codeNotPurgeable       = "not_purgeable"
	codeEngagementPurged   = "engagement_purged"
	codeEngagementNotDraft = "engagement_not_draft"
	// Scoping questionnaires.
	codeInvalidTemplate           = "invalid_template"
	codeDuplicateTitle            = "duplicate_title"
	codeTooManyTemplates          = "too_many_templates"
	codeTooManyQuestionnaires     = "too_many_questionnaires"
	codeEngagementState           = "engagement_state"
	codeQuestionnaireSubmitted    = "questionnaire_submitted"
	codeQuestionnaireNotSubmitted = "questionnaire_not_submitted"
	codeInvalidAnswers            = "invalid_answers"
	// Credential vault.
	codeTooManyVaultEntries = "too_many_vault_entries"
	codeVaultShredded       = "vault_shredded"
	codeTeamEntry           = "team_entry"
	// SARIF export.
	codeExportTooLarge = "export_too_large"
	// Optimistic concurrency.
	codeVersionMismatch      = "version_mismatch"
	codePreconditionRequired = "precondition_required"
)

// problem is an RFC 9457 problem details object. Detail must never contain
// internal error messages, stack traces or user-supplied content.
type problem struct {
	Type       string   `json:"type"`
	Title      string   `json:"title"`
	Status     int      `json:"status"`
	Detail     string   `json:"detail,omitempty"`
	RequestID  string   `json:"request_id,omitempty"`
	Code       string   `json:"code,omitempty"`
	Violations []string `json:"violations,omitempty"`
	// Field names the invalid request field (code invalid_field).
	Field string `json:"field,omitempty"`
	// Reason says why the field is invalid, where the API distinguishes it.
	Reason string `json:"reason,omitempty"`
	// Rows are the invalid lines of a CSV import (code invalid_rows).
	Rows []problemRow `json:"rows,omitempty"`
	// Fields are the invalid answers of a questionnaire (code
	// invalid_answers): question names and reasons, never values.
	Fields []problemField `json:"fields,omitempty"`
	// Warnings are the warnings a transition raises (code
	// preconditions_unmet); present, possibly empty, for that code.
	Warnings []string `json:"warnings,omitzero"`
	// UsedBytes, NeededBytes and QuotaBytes explain code quota_exceeded.
	UsedBytes   *int64 `json:"used_bytes,omitempty"`
	NeededBytes *int64 `json:"needed_bytes,omitempty"`
	QuotaBytes  *int64 `json:"quota_bytes,omitempty"`
	// Problems say why a report template was refused (code
	// template_invalid). They quote the admin's own template.
	Problems []internalapi.TemplateProblem `json:"problems,omitempty"`
	// Number is the version an upload duplicates (code template_duplicate).
	Number int `json:"number,omitempty"`
	// Diagnostics are Typst's messages for a template that does not render
	// (code render_failed), shown to the admin who previews it.
	Diagnostics string `json:"diagnostics,omitempty"`
}

// problemField is an invalid answer of a questionnaire, or a finding or place of
// a Vulnatrix release.
type problemField struct {
	Field  string `json:"field"`
	Reason string `json:"reason"`
}

// problemRow is an invalid line of an import.
type problemRow struct {
	Row    int    `json:"row"`
	Field  string `json:"field"`
	Reason string `json:"reason"`
}

// writeProblem writes an application/problem+json response.
func writeProblem(w http.ResponseWriter, r *http.Request, status int, detail string) {
	writeProblemDetails(w, r, problem{Status: status, Detail: detail})
}

// writeFrozen answers a change to the content of a closed or cancelled
// engagement (lifecycle.ErrFrozen) and reports whether err was one.
func writeFrozen(w http.ResponseWriter, r *http.Request, err error) bool {
	if !errors.Is(err, lifecycle.ErrFrozen) {
		return false
	}
	writeProblemCode(w, r, http.StatusConflict, codeEngagementState,
		"The engagement is closed or cancelled: its content is read-only.")
	return true
}

// writeProblemCode writes a problem response with a machine-readable code.
func writeProblemCode(w http.ResponseWriter, r *http.Request, status int, code, detail string) {
	writeProblemDetails(w, r, problem{Status: status, Code: code, Detail: detail})
}

// writeProblemDetails fills in type, title and request ID and writes p.
func writeProblemDetails(w http.ResponseWriter, r *http.Request, p problem) {
	p.Type = "about:blank"
	p.Title = http.StatusText(p.Status)
	p.RequestID = logging.RequestID(r.Context())
	h := w.Header()
	h.Set("Content-Type", "application/problem+json")
	h.Del("Content-Length")
	w.WriteHeader(p.Status)
	_ = json.NewEncoder(w).Encode(p) // the client may have gone; nothing to do
}

// writeJSON writes a 2xx JSON response.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
