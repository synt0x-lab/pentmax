//go:build integration

package server

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
)

// noRule lists the routes that the attack leaves out, because nobody has written a
// rule for them yet. Nothing is known here about who gets into them.
var noRule = map[string][]string{
	// What a client sees of their own engagements.
	"client portal": {
		"GET /api/portal/engagements",
		"GET /api/portal/engagements/{engagementId}/findings",
		"GET /api/portal/engagements/{engagementId}/findings/{findingId}",
		"GET /api/portal/engagements/{engagementId}/questionnaires",
		"GET /api/portal/engagements/{engagementId}/questionnaires/{questionnaireId}",
		"GET /api/portal/engagements/{engagementId}/reports",
		"GET /api/portal/engagements/{engagementId}/reports/{reportId}/content",
		"GET /api/portal/engagements/{engagementId}/reports/{reportId}/docx",
		"GET /api/portal/engagements/{engagementId}/retests",
		"POST /api/portal/engagements/{engagementId}/findings/{findingId}/remediation",
		"POST /api/portal/engagements/{engagementId}/questionnaires/{questionnaireId}/submit",
		"POST /api/portal/engagements/{engagementId}/retests",
		"POST /api/portal/engagements/{engagementId}/retests/{retestId}/withdraw",
		"POST /api/portal/engagements/{engagementId}/vault",
		"PUT /api/portal/engagements/{engagementId}/questionnaires/{questionnaireId}/answers",
	},
	// Credentials, evidence, files and authorizations of an engagement.
	"secrets and files": {
		"DELETE /api/internal/engagements/{id}/authorizations/{authorizationId}",
		"DELETE /api/internal/engagements/{id}/authorizations/{authorizationId}/documents/{fileId}",
		"DELETE /api/internal/engagements/{id}/findings/{findingId}/evidence/{evidenceId}",
		"DELETE /api/internal/engagements/{id}/vault/{entryId}",
		"GET /api/internal/engagements/{id}/authorizations",
		"GET /api/internal/engagements/{id}/authorizations/{authorizationId}/documents/{fileId}/content",
		"GET /api/internal/engagements/{id}/files",
		"GET /api/internal/engagements/{id}/findings/{findingId}/evidence",
		"GET /api/internal/engagements/{id}/findings/{findingId}/evidence/{evidenceId}/content",
		"GET /api/internal/engagements/{id}/findings/{findingId}/evidence/{evidenceId}/preview",
		"GET /api/internal/engagements/{id}/vault",
		"GET /api/internal/engagements/{id}/vault/{entryId}",
		"POST /api/internal/engagements/{id}/authorizations",
		"POST /api/internal/engagements/{id}/authorizations/{authorizationId}/documents",
		"POST /api/internal/engagements/{id}/findings/{findingId}/evidence",
		"POST /api/internal/engagements/{id}/vault",
		"POST /api/internal/engagements/{id}/vault/{entryId}/reveal",
		"PUT /api/internal/engagements/{id}/authorizations/{authorizationId}",
		"PUT /api/internal/engagements/{id}/findings/{findingId}/evidence/order",
		"PUT /api/internal/engagements/{id}/findings/{findingId}/evidence/{evidenceId}",
		"PUT /api/internal/engagements/{id}/vault/{entryId}",
	},
	// Findings with their comments and remediation.
	"findings": {
		"DELETE /api/internal/engagements/{id}/findings/{findingId}/comments/{commentId}",
		"GET /api/internal/engagements/{id}/findings",
		"GET /api/internal/engagements/{id}/findings/{findingId}/comments",
		"GET /api/internal/engagements/{id}/findings/{findingId}/remediation",
		"GET /api/internal/engagements/{id}/sarif",
		"POST /api/internal/engagements/{id}/findings",
		"POST /api/internal/engagements/{id}/findings/from-template",
		"POST /api/internal/engagements/{id}/findings/{findingId}/comments",
		"POST /api/internal/engagements/{id}/findings/{findingId}/remediation",
		"POST /api/internal/engagements/{id}/findings/{findingId}/status",
		"POST /api/internal/engagements/{id}/findings/{findingId}/template",
	},
	// Reports and retests of an engagement.
	"reports and retests": {
		"DELETE /api/internal/engagements/{id}/reports/{reportId}",
		"DELETE /api/internal/engagements/{id}/retests/{retestId}/findings/{findingId}/evidence/{evidenceId}",
		"GET /api/internal/engagements/{id}/report-summary",
		"GET /api/internal/engagements/{id}/reports",
		"GET /api/internal/engagements/{id}/reports/{reportId}",
		"GET /api/internal/engagements/{id}/reports/{reportId}/content",
		"GET /api/internal/engagements/{id}/reports/{reportId}/docx",
		"GET /api/internal/engagements/{id}/reports/{reportId}/downloads",
		"GET /api/internal/engagements/{id}/retests",
		"GET /api/internal/engagements/{id}/retests/{retestId}",
		"GET /api/internal/engagements/{id}/retests/{retestId}/findings/{findingId}/evidence",
		"GET /api/internal/engagements/{id}/retests/{retestId}/findings/{findingId}/evidence/{evidenceId}/content",
		"GET /api/internal/engagements/{id}/retests/{retestId}/findings/{findingId}/evidence/{evidenceId}/preview",
		"POST /api/internal/engagements/{id}/reports",
		"POST /api/internal/engagements/{id}/reports/{reportId}/finalize",
		"POST /api/internal/engagements/{id}/reports/{reportId}/publish",
		"POST /api/internal/engagements/{id}/reports/{reportId}/withdraw",
		"POST /api/internal/engagements/{id}/retests",
		"POST /api/internal/engagements/{id}/retests/{retestId}/cancel",
		"POST /api/internal/engagements/{id}/retests/{retestId}/complete",
		"POST /api/internal/engagements/{id}/retests/{retestId}/decline",
		"POST /api/internal/engagements/{id}/retests/{retestId}/findings/{findingId}/evidence",
		"POST /api/internal/engagements/{id}/retests/{retestId}/start",
		"PUT /api/internal/engagements/{id}/report-summary",
		"PUT /api/internal/engagements/{id}/retests/{retestId}",
		"PUT /api/internal/engagements/{id}/retests/{retestId}/findings/{findingId}",
		"PUT /api/internal/engagements/{id}/retests/{retestId}/findings/{findingId}/evidence/{evidenceId}",
	},
	// The other work on an engagement.
	"work on an engagement": {
		"DELETE /api/internal/engagements/{id}/checklists/{checklistId}",
		"DELETE /api/internal/engagements/{id}/emergency-contacts/{contactId}",
		"DELETE /api/internal/engagements/{id}/imports/{importId}",
		"DELETE /api/internal/engagements/{id}/questionnaires/{questionnaireId}",
		"DELETE /api/internal/engagements/{id}/scope/{itemId}",
		"DELETE /api/internal/engagements/{id}/testing-windows/{windowId}",
		"GET /api/internal/engagements/{id}/checklists",
		"GET /api/internal/engagements/{id}/checklists/{checklistId}",
		"GET /api/internal/engagements/{id}/emergency-contacts",
		"GET /api/internal/engagements/{id}/imports",
		"GET /api/internal/engagements/{id}/imports/{importId}",
		"GET /api/internal/engagements/{id}/questionnaires",
		"GET /api/internal/engagements/{id}/questionnaires/{questionnaireId}",
		"GET /api/internal/engagements/{id}/questionnaires/{questionnaireId}/proposals",
		"GET /api/internal/engagements/{id}/scope",
		"GET /api/internal/engagements/{id}/storage",
		"GET /api/internal/engagements/{id}/testing-windows",
		"GET /api/internal/engagements/{id}/timeline",
		"POST /api/internal/engagements/{id}/checklists",
		"POST /api/internal/engagements/{id}/emergency-contacts",
		"POST /api/internal/engagements/{id}/imports",
		"POST /api/internal/engagements/{id}/imports/{importId}/apply",
		"POST /api/internal/engagements/{id}/questionnaires",
		"POST /api/internal/engagements/{id}/questionnaires/{questionnaireId}/convert",
		"POST /api/internal/engagements/{id}/questionnaires/{questionnaireId}/return",
		"POST /api/internal/engagements/{id}/scope",
		"POST /api/internal/engagements/{id}/scope/import",
		"POST /api/internal/engagements/{id}/testing-windows",
		"POST /api/internal/engagements/{id}/transitions",
		"PUT /api/internal/engagements/{id}/checklists/{checklistId}/items/{itemId}",
		"PUT /api/internal/engagements/{id}/emergency-contacts/{contactId}",
		"PUT /api/internal/engagements/{id}/scope/{itemId}",
		"PUT /api/internal/engagements/{id}/testing-windows/{windowId}",
	},
	// Answers that hold objects of many engagements.
	"lists and search": {
		"GET /api/internal/clients",
		"GET /api/internal/clients/{id}",
		"GET /api/internal/engagements",
		"POST /api/internal/search",
	},
	// Users, clients, engagements and teams, for admins.
	"administration": {
		"DELETE /api/internal/clients/{id}",
		"DELETE /api/internal/clients/{id}/contacts/{contactId}",
		"DELETE /api/internal/clients/{id}/contacts/{contactId}/invitation",
		"DELETE /api/internal/engagements/{id}",
		"DELETE /api/internal/engagements/{id}/assignments/{userId}",
		"DELETE /api/internal/users/{id}/mfa",
		"DELETE /api/internal/users/{id}/tokens/{tokenId}",
		"GET /api/internal/users/{id}",
		"GET /api/internal/users/{id}/tokens",
		"POST /api/internal/clients",
		"POST /api/internal/clients/{id}/contacts",
		"POST /api/internal/clients/{id}/contacts/{contactId}/invitation",
		"POST /api/internal/clients/{id}/contacts/{contactId}/portal-access/revoke",
		"POST /api/internal/engagements",
		"POST /api/internal/engagements/{id}/purge",
		"POST /api/internal/users",
		"POST /api/internal/users/{id}/deactivate",
		"POST /api/internal/users/{id}/reactivate",
		"POST /api/internal/users/{id}/remove",
		"POST /api/internal/users/{id}/unlock",
		"PUT /api/internal/clients/{id}",
		"PUT /api/internal/clients/{id}/contacts/{contactId}",
		"PUT /api/internal/engagements/{id}",
		"PUT /api/internal/engagements/{id}/assignments/{userId}",
		"PUT /api/internal/users/{id}/password",
	},
	// Templates that all engagements share.
	"shared libraries": {
		"DELETE /api/internal/checklist-templates/{templateId}",
		"DELETE /api/internal/library/templates/{templateId}",
		"DELETE /api/internal/library/templates/{templateId}/translations/{locale}",
		"DELETE /api/internal/library/templates/{templateId}/translations/{locale}/source-changed",
		"DELETE /api/internal/questionnaire-templates/{templateId}",
		"DELETE /api/internal/report-templates/{templateId}/versions/{versionId}",
		"GET /api/internal/checklist-templates",
		"GET /api/internal/checklist-templates/{templateId}",
		"GET /api/internal/library/templates",
		"GET /api/internal/library/templates/{templateId}",
		"GET /api/internal/questionnaire-templates",
		"GET /api/internal/questionnaire-templates/{templateId}",
		"GET /api/internal/report-templates",
		"GET /api/internal/report-templates/{templateId}/versions/{versionId}/content",
		"POST /api/internal/checklist-templates",
		"POST /api/internal/checklist-templates/{templateId}/copy",
		"POST /api/internal/library/templates",
		"POST /api/internal/library/vulnatrix/import",
		"POST /api/internal/library/vulnatrix/preview",
		"POST /api/internal/questionnaire-templates",
		"POST /api/internal/report-templates",
		"POST /api/internal/report-templates/{templateId}/versions",
		"POST /api/internal/report-templates/{templateId}/versions/{versionId}/preview",
		"PUT /api/internal/checklist-templates/{templateId}",
		"PUT /api/internal/library/templates/{templateId}",
		"PUT /api/internal/library/templates/{templateId}/translations/{locale}",
		"PUT /api/internal/questionnaire-templates/{templateId}",
	},
	// The own login, factors and tokens.
	"own account": {
		"GET /api/portal/session",
		"DELETE /api/internal/session/mfa/totp",
		"DELETE /api/internal/session/mfa/webauthn/credentials/{credentialId}",
		"DELETE /api/internal/session/tokens/{tokenId}",
		"DELETE /api/portal/session/mfa/totp",
		"DELETE /api/portal/session/mfa/webauthn/credentials/{credentialId}",
		"GET /api/internal/session",
		"GET /api/internal/session/mfa",
		"GET /api/internal/session/tokens",
		"GET /api/portal/session/mfa",
		"POST /api/internal/session/mfa/recovery-codes",
		"POST /api/internal/session/mfa/totp/setup",
		"POST /api/internal/session/mfa/webauthn/credentials",
		"POST /api/internal/session/mfa/webauthn/registration-options",
		"POST /api/internal/session/reauthenticate",
		"POST /api/internal/session/tokens",
		"POST /api/portal/session/mfa/recovery-codes",
		"POST /api/portal/session/mfa/totp/setup",
		"POST /api/portal/session/mfa/webauthn/credentials",
		"POST /api/portal/session/mfa/webauthn/registration-options",
		"POST /api/portal/session/reauthenticate",
		"PUT /api/internal/session/mfa/totp",
		"PUT /api/internal/session/password",
		"PUT /api/portal/session/mfa/totp",
		"PUT /api/portal/session/password",
	},
	// Settings, status pages and helpers without objects.
	"system": {
		"GET /api/internal/cwe",
		"GET /api/internal/report-locales",
		"GET /api/internal/settings",
		"GET /api/internal/system/audit-anchor",
		"GET /api/internal/system/backup",
		"GET /api/internal/system/disk",
		"GET /api/internal/system/renderer",
		"GET /api/internal/system/retention",
		"GET /api/internal/system/version",
		"POST /api/internal/cvss/score",
		"POST /api/internal/markdown/preview",
		"PUT /api/internal/settings",
	},
	// Routes that work without a complete login.
	"sign-in and public": {
		"/ (fallback)",
		"/api/internal/",
		"/api/portal/",
		"DELETE /api/internal/session",
		"DELETE /api/portal/session",
		"GET /api/internal/password-reset",
		"GET /api/portal/password-reset",
		"GET /assets/",
		"GET /healthz",
		"GET /portal/",
		"GET /readyz",
		"POST /api/internal/password-reset",
		"POST /api/internal/password-reset/confirm",
		"POST /api/internal/session",
		"POST /api/internal/session/mfa/verify",
		"POST /api/internal/session/mfa/webauthn/assertion-options",
		"POST /api/portal/invitation/accept",
		"POST /api/portal/invitation/inspect",
		"POST /api/portal/password-reset",
		"POST /api/portal/password-reset/confirm",
		"POST /api/portal/session",
		"POST /api/portal/session/mfa/verify",
		"POST /api/portal/session/mfa/webauthn/assertion-options",
	},
}

// underAttack returns the routes of the server without those in the lists. gohardenx
// gets the result as the list of all routes. So it fails by itself when a route is
// new, or has a rule and is in a list as well. This function adds the mistakes in the
// lists that gohardenx cannot see.
func underAttack(routes []Route, lists map[string][]string) ([]string, error) {
	left := map[string]bool{}
	for _, r := range routes {
		left[r.Pattern] = true
	}
	for _, name := range slices.Sorted(maps.Keys(lists)) {
		for _, pattern := range lists[name] {
			if !left[pattern] {
				return nil, fmt.Errorf("noRule has %q under %q, but the server has no such route, or it is there twice", pattern, name)
			}
			delete(left, pattern)
		}
	}
	return slices.Sorted(maps.Keys(left)), nil
}

// notSet lists the fields of Options that the stack leaves empty. A service must
// never be among them: its stand-in answers 404 to everybody, which looks like a
// refusal, and proves nothing.
var notSet = map[string]string{
	"Checks":           "only for /readyz, which has no objects and no users",
	"CVSSDefault":      "the default of the configuration",
	"LoginLimiterNow":  "the real clock",
	"LoginRate":        "the default of the configuration",
	"Now":              "the real clock",
	"PortalLimiterNow": "the real clock",
	"PortalURL":        "the portal has the address of the application",
	"Retention":        "the automatic purge is off, and its status page says so",
	"SearchLimiterNow": "the real clock",
	"SearchRate":       "the default of the configuration",
	"TokenLimiterNow":  "the real clock",
	"TransferTimeout":  "the default of the configuration",
}

// checkOptions compares the empty fields of opts with reasons.
func checkOptions(opts any, reasons map[string]string) error {
	v := reflect.ValueOf(opts)
	known := map[string]bool{}
	for i := range v.NumField() {
		name, field := v.Type().Field(i).Name, v.Field(i)
		known[name] = true
		service := field.Kind() == reflect.Interface
		empty := field.IsZero() || service && field.Elem().Kind() == reflect.Pointer && field.Elem().IsNil()
		reason, listed := reasons[name]
		switch {
		case empty && service:
			return fmt.Errorf("the stack has no %s, so its routes answer 404 to everybody", name)
		case empty && reason == "":
			return fmt.Errorf("the stack leaves %s empty, and notSet gives no reason", name)
		case !empty && listed:
			return fmt.Errorf("notSet has %s, but the stack sets it", name)
		}
	}
	for name := range reasons {
		if !known[name] {
			return fmt.Errorf("notSet has %s, but Options has no such field", name)
		}
	}
	return nil
}
