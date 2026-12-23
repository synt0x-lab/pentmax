package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"unicode/utf8"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/api/portalapi"
	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/mfa"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/reports"
)

// apiMux adapts the Router to the ServeMux interface of the generated API
// packages, so that generated routes are registered through the
// policy-enforcing registry like every other route. Every
// generated pattern must have a policy; a missing or unused entry panics at
// startup.
type apiMux struct {
	rt       *Router
	policies map[string]policy.Policy
	used     map[string]bool
	// wrap, when set, wraps each handler inside its policy (portal rate
	// limit).
	wrap func(pattern string, h http.Handler) http.Handler
}

func (m *apiMux) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	p, ok := m.policies[pattern]
	if !ok {
		panic(fmt.Sprintf("server: generated route %q has no policy", pattern))
	}
	var handler http.Handler = http.HandlerFunc(h)
	if m.wrap != nil {
		handler = m.wrap(pattern, handler)
	}
	m.rt.Handle(pattern, p, handler)
	m.used[pattern] = true
}

func (m *apiMux) ServeHTTP(w http.ResponseWriter, r *http.Request) { m.rt.ServeHTTP(w, r) }

// mountAPI registers a generated API on rt with the given policies; wrap
// (optional) wraps each handler inside its policy.
func mountAPI(rt *Router, policies map[string]policy.Policy, wrap func(string, http.Handler) http.Handler, register func(*apiMux)) {
	m := &apiMux{rt: rt, policies: policies, used: make(map[string]bool), wrap: wrap}
	register(m)
	for pattern := range policies {
		if !m.used[pattern] {
			panic(fmt.Sprintf("server: policy for %q but no such generated route", pattern))
		}
	}
}

// Route patterns of the generated APIs and their policies. Signing in and
// out must work without a session; reading the session accepts every
// partial session; each pending step has its own policy, which
// admits full sessions and partial sessions at that step only; user
// administration is for admins only; everything else requires a full
// session of the surface's roles.
var (
	internalPolicies = map[string]policy.Policy{
		"POST /api/internal/session":                policy.Public,
		"DELETE /api/internal/session":              policy.Public,
		"GET /api/internal/session":                 policy.InternalSession,
		"PUT /api/internal/session/password":        policy.InternalPasswordChange,
		"POST /api/internal/session/reauthenticate": policy.InternalUser,
		// Password reset: before sign-in by definition; counted by
		// the per-client attempt limit, the link's token is the credential.
		"GET /api/internal/password-reset":          policy.Public,
		"POST /api/internal/password-reset":         policy.Public,
		"POST /api/internal/password-reset/confirm": policy.Public,
		// Second factors: verification while signing in
		// (and the security key options of a re-authentication), the set-up
		// of a first factor, and the management of the own factors in a full
		// session after a recent re-authentication (handler).
		"POST /api/internal/session/mfa/verify":                                policy.InternalMFAVerification,
		"POST /api/internal/session/mfa/webauthn/assertion-options":            policy.InternalMFAVerification,
		"GET /api/internal/session/mfa":                                        policy.InternalMFAEnrolment,
		"POST /api/internal/session/mfa/totp/setup":                            policy.InternalMFAEnrolment,
		"PUT /api/internal/session/mfa/totp":                                   policy.InternalMFAEnrolment,
		"POST /api/internal/session/mfa/webauthn/registration-options":         policy.InternalMFAEnrolment,
		"POST /api/internal/session/mfa/webauthn/credentials":                  policy.InternalMFAEnrolment,
		"DELETE /api/internal/session/mfa/totp":                                policy.InternalUser,
		"DELETE /api/internal/session/mfa/webauthn/credentials/{credentialId}": policy.InternalUser,
		"POST /api/internal/session/mfa/recovery-codes":                        policy.InternalUser,
		// Personal API tokens: the own tokens of a full session
		// (creating one needs a recent re-authentication, checked by the
		// handler); admins list and revoke any user's. Tokens cannot manage
		// tokens: these policies refuse them.
		"GET /api/internal/session/tokens":                 policy.InternalUser,
		"POST /api/internal/session/tokens":                policy.InternalUser,
		"DELETE /api/internal/session/tokens/{tokenId}":    policy.InternalUser,
		"GET /api/internal/users/{id}/tokens":              policy.Admin,
		"DELETE /api/internal/users/{id}/tokens/{tokenId}": policy.Admin,
		"DELETE /api/internal/users/{id}/mfa":              policy.Admin,
		"POST /api/internal/users/{id}/remove":             policy.Admin,
		"GET /api/internal/users":                          policy.Admin,
		"POST /api/internal/users":                         policy.Admin,
		"GET /api/internal/users/{id}":                     policy.Admin,
		"PATCH /api/internal/users/{id}":                   policy.Admin,
		"POST /api/internal/users/{id}/deactivate":         policy.Admin,
		"POST /api/internal/users/{id}/reactivate":         policy.Admin,
		"PUT /api/internal/users/{id}/password":            policy.Admin,
		"POST /api/internal/users/{id}/unlock":             policy.Admin,
		// Clients and contacts: changes are for admins;
		// reads are scoped, pentesters see the clients of their engagements.
		"GET /api/internal/clients":                              policy.InternalUser,
		"POST /api/internal/clients":                             policy.Admin,
		"GET /api/internal/clients/{id}":                         policy.InternalUser,
		"PUT /api/internal/clients/{id}":                         policy.Admin,
		"DELETE /api/internal/clients/{id}":                      policy.Admin,
		"POST /api/internal/clients/{id}/contacts":               policy.Admin,
		"PUT /api/internal/clients/{id}/contacts/{contactId}":    policy.Admin,
		"DELETE /api/internal/clients/{id}/contacts/{contactId}": policy.Admin,
		// Portal access: admins invite contacts and revoke access.
		"POST /api/internal/clients/{id}/contacts/{contactId}/invitation":           policy.Admin,
		"DELETE /api/internal/clients/{id}/contacts/{contactId}/invitation":         policy.Admin,
		"POST /api/internal/clients/{id}/contacts/{contactId}/portal-access/revoke": policy.Admin,
		// Engagements: reads are scoped to the assigned engagements
		// of pentesters; creating, changing and team management are for admins.
		// The reads accept API tokens.
		"GET /api/internal/engagements":                              policy.InternalRead,
		"POST /api/internal/engagements":                             policy.Admin,
		"GET /api/internal/engagements/{id}":                         policy.InternalRead,
		"PUT /api/internal/engagements/{id}":                         policy.Admin,
		"DELETE /api/internal/engagements/{id}":                      policy.Admin,
		"PUT /api/internal/engagements/{id}/assignments/{userId}":    policy.Admin,
		"DELETE /api/internal/engagements/{id}/assignments/{userId}": policy.Admin,
		// Lifecycle: transitions and the timeline for admins and
		// the team through the query scope; the purge is admin-only and needs
		// a fresh password confirmation (checked by the handler).
		"POST /api/internal/engagements/{id}/transitions": policy.InternalUser,
		"GET /api/internal/engagements/{id}/timeline":     policy.InternalUser,
		"POST /api/internal/engagements/{id}/purge":       policy.Admin,
		// Scope items: admins and the engagement's team, through
		// the query scope; foreign engagements answer 404. The list accepts
		// API tokens.
		"GET /api/internal/engagements/{id}/scope":             policy.InternalRead,
		"POST /api/internal/engagements/{id}/scope":            policy.InternalUser,
		"PUT /api/internal/engagements/{id}/scope/{itemId}":    policy.InternalUser,
		"DELETE /api/internal/engagements/{id}/scope/{itemId}": policy.InternalUser,
		"POST /api/internal/engagements/{id}/scope/import":     policy.InternalUser,
		// Tool imports: admins and the engagement's
		// team, through the query scope; sessions only, no API tokens.
		"GET /api/internal/engagements/{id}/imports":                   policy.InternalUser,
		patternImportUpload:                                            policy.InternalUser,
		"GET /api/internal/engagements/{id}/imports/{importId}":        policy.InternalUser,
		"DELETE /api/internal/engagements/{id}/imports/{importId}":     policy.InternalUser,
		"POST /api/internal/engagements/{id}/imports/{importId}/apply": policy.InternalUser,
		// Checklists: templates are organization-wide like the
		// finding library, deleting one is for admins; checklists belong to
		// the engagement's team, through the query scope.
		"GET /api/internal/checklist-templates":                                      policy.InternalUser,
		"POST /api/internal/checklist-templates":                                     policy.InternalUser,
		"GET /api/internal/checklist-templates/{templateId}":                         policy.InternalUser,
		"PUT /api/internal/checklist-templates/{templateId}":                         policy.InternalUser,
		"DELETE /api/internal/checklist-templates/{templateId}":                      policy.Admin,
		"POST /api/internal/checklist-templates/{templateId}/copy":                   policy.InternalUser,
		"GET /api/internal/engagements/{id}/checklists":                              policy.InternalUser,
		"POST /api/internal/engagements/{id}/checklists":                             policy.InternalUser,
		"GET /api/internal/engagements/{id}/checklists/{checklistId}":                policy.InternalUser,
		"DELETE /api/internal/engagements/{id}/checklists/{checklistId}":             policy.InternalUser,
		"PUT /api/internal/engagements/{id}/checklists/{checklistId}/items/{itemId}": policy.InternalUser,
		// Search: within the caller's query scope; sessions only.
		"POST /api/internal/search": policy.InternalUser,
		// Engagement files: admins and the engagement's
		// team, through the query scope; foreign engagements answer 404.
		"GET /api/internal/engagements/{id}/files":                  policy.InternalUser,
		patternFileUpload:                                           policy.InternalUser,
		"DELETE /api/internal/engagements/{id}/files/{fileId}":      policy.InternalUser,
		"GET /api/internal/engagements/{id}/files/{fileId}/content": policy.InternalUser,
		// Rules of engagement: admins and the engagement's team,
		// through the query scope; foreign engagements answer 404.
		"GET /api/internal/engagements/{id}/authorizations":                      policy.InternalUser,
		"POST /api/internal/engagements/{id}/authorizations":                     policy.InternalUser,
		"PUT /api/internal/engagements/{id}/authorizations/{authorizationId}":    policy.InternalUser,
		"DELETE /api/internal/engagements/{id}/authorizations/{authorizationId}": policy.InternalUser,
		patternDocumentUpload: policy.InternalUser,
		"DELETE /api/internal/engagements/{id}/authorizations/{authorizationId}/documents/{fileId}":      policy.InternalUser,
		"GET /api/internal/engagements/{id}/authorizations/{authorizationId}/documents/{fileId}/content": policy.InternalUser,
		"GET /api/internal/engagements/{id}/testing-windows":                                             policy.InternalUser,
		"POST /api/internal/engagements/{id}/testing-windows":                                            policy.InternalUser,
		"PUT /api/internal/engagements/{id}/testing-windows/{windowId}":                                  policy.InternalUser,
		"DELETE /api/internal/engagements/{id}/testing-windows/{windowId}":                               policy.InternalUser,
		"GET /api/internal/engagements/{id}/emergency-contacts":                                          policy.InternalUser,
		"POST /api/internal/engagements/{id}/emergency-contacts":                                         policy.InternalUser,
		"PUT /api/internal/engagements/{id}/emergency-contacts/{contactId}":                              policy.InternalUser,
		"DELETE /api/internal/engagements/{id}/emergency-contacts/{contactId}":                           policy.InternalUser,
		// Findings: admins and the engagement's team, through the
		// query scope; foreign engagements answer 404. The preview reads and
		// stores nothing. Listing, reading, creating and changing (drafts
		// only, the service's rule) accept API tokens.
		"GET /api/internal/engagements/{id}/findings":                       policy.InternalRead,
		"POST /api/internal/engagements/{id}/findings":                      policy.InternalWrite,
		"GET /api/internal/engagements/{id}/sarif":                          policy.InternalRead,
		"POST /api/internal/engagements/{id}/findings/from-template":        policy.InternalUser,
		"POST /api/internal/engagements/{id}/findings/{findingId}/template": policy.InternalUser,
		"GET /api/internal/engagements/{id}/findings/{findingId}":           policy.InternalRead,
		"PUT /api/internal/engagements/{id}/findings/{findingId}":           policy.InternalWrite,
		"DELETE /api/internal/engagements/{id}/findings/{findingId}":        policy.InternalUser,
		"POST /api/internal/markdown/preview":                               policy.InternalUser,
		// Finding status and comments: admins and the engagement's
		// team, through the query scope. Who may approve is the service's
		// rule (not an editor); who may delete a comment too (its author or
		// an admin).
		"POST /api/internal/engagements/{id}/findings/{findingId}/status":                 policy.InternalUser,
		"GET /api/internal/engagements/{id}/findings/{findingId}/comments":                policy.InternalUser,
		"POST /api/internal/engagements/{id}/findings/{findingId}/comments":               policy.InternalUser,
		"DELETE /api/internal/engagements/{id}/findings/{findingId}/comments/{commentId}": policy.InternalUser,
		// Remediation status: admins and the engagement's team,
		// through the query scope; changes only of published findings.
		"GET /api/internal/engagements/{id}/findings/{findingId}/remediation":  policy.InternalUser,
		"POST /api/internal/engagements/{id}/findings/{findingId}/remediation": policy.InternalUser,
		// Retest rounds: admins and the engagement's team, through
		// the query scope.
		"GET /api/internal/engagements/{id}/retests":                                                               policy.InternalUser,
		"POST /api/internal/engagements/{id}/retests":                                                              policy.InternalUser,
		"GET /api/internal/engagements/{id}/retests/{retestId}":                                                    policy.InternalUser,
		"PUT /api/internal/engagements/{id}/retests/{retestId}":                                                    policy.InternalUser,
		"POST /api/internal/engagements/{id}/retests/{retestId}/start":                                             policy.InternalUser,
		"POST /api/internal/engagements/{id}/retests/{retestId}/decline":                                           policy.InternalUser,
		"POST /api/internal/engagements/{id}/retests/{retestId}/cancel":                                            policy.InternalUser,
		"POST /api/internal/engagements/{id}/retests/{retestId}/complete":                                          policy.InternalUser,
		"PUT /api/internal/engagements/{id}/retests/{retestId}/findings/{findingId}":                               policy.InternalUser,
		"GET /api/internal/engagements/{id}/retests/{retestId}/findings/{findingId}/evidence":                      policy.InternalUser,
		patternRetestEvidenceUpload:                                                                                policy.InternalUser,
		"PUT /api/internal/engagements/{id}/retests/{retestId}/findings/{findingId}/evidence/{evidenceId}":         policy.InternalUser,
		"DELETE /api/internal/engagements/{id}/retests/{retestId}/findings/{findingId}/evidence/{evidenceId}":      policy.InternalUser,
		"GET /api/internal/engagements/{id}/retests/{retestId}/findings/{findingId}/evidence/{evidenceId}/content": policy.InternalUser,
		"GET /api/internal/engagements/{id}/retests/{retestId}/findings/{findingId}/evidence/{evidenceId}/preview": policy.InternalUser,
		// Organization settings: read by every internal user,
		// changed by admins after a recent re-authentication (handler).
		"GET /api/internal/settings": policy.InternalUser,
		"PUT /api/internal/settings": policy.Admin,
		// Renderer diagnostics: versions and a self-test render.
		"GET /api/internal/system/renderer":     policy.Admin,
		"GET /api/internal/system/retention":    policy.Admin,
		"GET /api/internal/system/audit-anchor": policy.Admin,
		"GET /api/internal/system/disk":         policy.Admin,
		"GET /api/internal/system/backup":       policy.Admin,
		// The server's version and source: every internal user
		// with a full session, no API tokens.
		"GET /api/internal/system/version": policy.InternalUser,
		// Report versions and the written summary: admins and the
		// engagement's team, through the query scope. Who may finalize is the
		// service's rule (not the requester while review is required).
		"GET /api/internal/engagements/{id}/report-summary":               policy.InternalUser,
		"PUT /api/internal/engagements/{id}/report-summary":               policy.InternalUser,
		"GET /api/internal/engagements/{id}/reports":                      policy.InternalUser,
		"POST /api/internal/engagements/{id}/reports":                     policy.InternalUser,
		"GET /api/internal/engagements/{id}/reports/{reportId}":           policy.InternalUser,
		"DELETE /api/internal/engagements/{id}/reports/{reportId}":        policy.InternalUser,
		"GET /api/internal/engagements/{id}/reports/{reportId}/content":   policy.InternalUser,
		"GET /api/internal/engagements/{id}/reports/{reportId}/docx":      policy.InternalUser,
		"POST /api/internal/engagements/{id}/reports/{reportId}/finalize": policy.InternalUser,
		// Report delivery: the team publishes to the portal.
		"POST /api/internal/engagements/{id}/reports/{reportId}/publish":  policy.InternalUser,
		"POST /api/internal/engagements/{id}/reports/{reportId}/withdraw": policy.InternalUser,
		"GET /api/internal/engagements/{id}/reports/{reportId}/downloads": policy.InternalUser,
		// Report templates: admins only, but every internal user
		// lists them to choose the template of a report version.
		"GET /api/internal/report-templates": policy.InternalUser,
		patternReportTemplateUpload:          policy.Admin,
		patternReportTemplateNew:             policy.Admin,
		"DELETE /api/internal/report-templates/{templateId}/versions/{versionId}":       policy.Admin,
		"GET /api/internal/report-templates/{templateId}/versions/{versionId}/content":  policy.Admin,
		"POST /api/internal/report-templates/{templateId}/versions/{versionId}/preview": policy.Admin,
		// Evidence and storage: admins and the
		// engagement's team, through the query scope. The list and uploads
		// (drafts only, the service's rule) accept API tokens.
		"GET /api/internal/engagements/{id}/findings/{findingId}/evidence": policy.InternalRead,
		patternEvidenceUpload: policy.InternalWrite,
		"PUT /api/internal/engagements/{id}/findings/{findingId}/evidence/order":                policy.InternalUser,
		"PUT /api/internal/engagements/{id}/findings/{findingId}/evidence/{evidenceId}":         policy.InternalUser,
		"DELETE /api/internal/engagements/{id}/findings/{findingId}/evidence/{evidenceId}":      policy.InternalUser,
		"GET /api/internal/engagements/{id}/findings/{findingId}/evidence/{evidenceId}/content": policy.InternalUser,
		"GET /api/internal/engagements/{id}/findings/{findingId}/evidence/{evidenceId}/preview": policy.InternalUser,
		"GET /api/internal/engagements/{id}/storage":                                            policy.InternalUser,
		// CVSS calculator: scores a vector, stores nothing.
		"POST /api/internal/cvss/score": policy.InternalUser,
		// The pinned CWE List, for the picker of findings and templates.
		"GET /api/internal/cwe": policy.InternalUser,
		// Finding library: organization-wide, read and
		// extended by every internal user; deleting a template is for admins.
		"GET /api/internal/report-locales":                                                         policy.InternalUser,
		"GET /api/internal/library/templates":                                                      policy.InternalUser,
		"POST /api/internal/library/templates":                                                     policy.InternalUser,
		"GET /api/internal/library/templates/{templateId}":                                         policy.InternalUser,
		"PUT /api/internal/library/templates/{templateId}":                                         policy.InternalUser,
		"DELETE /api/internal/library/templates/{templateId}":                                      policy.Admin,
		"PUT /api/internal/library/templates/{templateId}/translations/{locale}":                   policy.InternalUser,
		"DELETE /api/internal/library/templates/{templateId}/translations/{locale}":                policy.InternalUser,
		"DELETE /api/internal/library/templates/{templateId}/translations/{locale}/source-changed": policy.InternalUser,
		// An import writes many templates at once and can overwrite edits.
		patternVulnatrixPreview: policy.Admin,
		patternVulnatrixImport:  policy.Admin,
		// Scoping questionnaires: templates are organization-wide,
		// read by internal users and changed by admins; questionnaires are
		// sent, read, returned and converted by admins and the engagement's
		// team, through the query scope.
		"GET /api/internal/questionnaire-templates":                                     policy.InternalUser,
		"POST /api/internal/questionnaire-templates":                                    policy.Admin,
		"GET /api/internal/questionnaire-templates/{templateId}":                        policy.InternalUser,
		"PUT /api/internal/questionnaire-templates/{templateId}":                        policy.Admin,
		"DELETE /api/internal/questionnaire-templates/{templateId}":                     policy.Admin,
		"GET /api/internal/engagements/{id}/questionnaires":                             policy.InternalUser,
		"POST /api/internal/engagements/{id}/questionnaires":                            policy.InternalUser,
		"GET /api/internal/engagements/{id}/questionnaires/{questionnaireId}":           policy.InternalUser,
		"DELETE /api/internal/engagements/{id}/questionnaires/{questionnaireId}":        policy.InternalUser,
		"POST /api/internal/engagements/{id}/questionnaires/{questionnaireId}/return":   policy.InternalUser,
		"GET /api/internal/engagements/{id}/questionnaires/{questionnaireId}/proposals": policy.InternalUser,
		"POST /api/internal/engagements/{id}/questionnaires/{questionnaireId}/convert":  policy.InternalUser,
		// Credential vault: admins and the engagement's team,
		// through the query scope. A reveal also needs a recent
		// re-authentication (checked by the handler).
		"GET /api/internal/engagements/{id}/vault":                   policy.InternalUser,
		"POST /api/internal/engagements/{id}/vault":                  policy.InternalUser,
		"GET /api/internal/engagements/{id}/vault/{entryId}":         policy.InternalUser,
		"PUT /api/internal/engagements/{id}/vault/{entryId}":         policy.InternalUser,
		"DELETE /api/internal/engagements/{id}/vault/{entryId}":      policy.InternalUser,
		"POST /api/internal/engagements/{id}/vault/{entryId}/reveal": policy.InternalUser,
	}
	portalPolicies = map[string]policy.Policy{
		"POST /api/portal/session":                                           policy.Public,
		"DELETE /api/portal/session":                                         policy.Public,
		"GET /api/portal/session":                                            policy.PortalSession,
		"PUT /api/portal/session/password":                                   policy.PortalPasswordChange,
		"POST /api/portal/session/reauthenticate":                            policy.PortalUser,
		"POST /api/portal/session/mfa/verify":                                policy.PortalMFAVerification,
		"POST /api/portal/session/mfa/webauthn/assertion-options":            policy.PortalMFAVerification,
		"GET /api/portal/session/mfa":                                        policy.PortalMFAEnrolment,
		"POST /api/portal/session/mfa/totp/setup":                            policy.PortalMFAEnrolment,
		"PUT /api/portal/session/mfa/totp":                                   policy.PortalMFAEnrolment,
		"POST /api/portal/session/mfa/webauthn/registration-options":         policy.PortalMFAEnrolment,
		"POST /api/portal/session/mfa/webauthn/credentials":                  policy.PortalMFAEnrolment,
		"DELETE /api/portal/session/mfa/totp":                                policy.PortalUser,
		"DELETE /api/portal/session/mfa/webauthn/credentials/{credentialId}": policy.PortalUser,
		"POST /api/portal/session/mfa/recovery-codes":                        policy.PortalUser,
		// Invitations: the token is the credential; anybody may
		// present one. Counted by the per-client attempt limit.
		"POST /api/portal/invitation/inspect": policy.Public,
		"POST /api/portal/invitation/accept":  policy.Public,
		// Password reset, like the internal surface's.
		"GET /api/portal/password-reset":          policy.Public,
		"POST /api/portal/password-reset":         policy.Public,
		"POST /api/portal/password-reset/confirm": policy.Public,
		// Client data, through the portal query scope.
		"GET /api/portal/engagements":                policy.PortalUser,
		"GET /api/portal/engagements/{engagementId}": policy.PortalUser,
		// Scoping questionnaires, through the portal query scope.
		"GET /api/portal/engagements/{engagementId}/questionnaires":                           policy.PortalUser,
		"GET /api/portal/engagements/{engagementId}/questionnaires/{questionnaireId}":         policy.PortalUser,
		"PUT /api/portal/engagements/{engagementId}/questionnaires/{questionnaireId}/answers": policy.PortalUser,
		"POST /api/portal/engagements/{engagementId}/questionnaires/{questionnaireId}/submit": policy.PortalUser,
		// Credential vault: write-only for the client.
		"GET /api/portal/engagements/{engagementId}/vault":              policy.PortalUser,
		"POST /api/portal/engagements/{engagementId}/vault":             policy.PortalUser,
		"PUT /api/portal/engagements/{engagementId}/vault/{entryId}":    policy.PortalUser,
		"DELETE /api/portal/engagements/{engagementId}/vault/{entryId}": policy.PortalUser,
		// Published findings and their remediation.
		"GET /api/portal/engagements/{engagementId}/findings":                          policy.PortalUser,
		"GET /api/portal/engagements/{engagementId}/findings/{findingId}":              policy.PortalUser,
		"POST /api/portal/engagements/{engagementId}/findings/{findingId}/remediation": policy.PortalUser,
		// Retest rounds.
		"GET /api/portal/engagements/{engagementId}/retests":                      policy.PortalUser,
		"POST /api/portal/engagements/{engagementId}/retests":                     policy.PortalUser,
		"POST /api/portal/engagements/{engagementId}/retests/{retestId}/withdraw": policy.PortalUser,
		// Published reports.
		"GET /api/portal/engagements/{engagementId}/reports":                    policy.PortalUser,
		"GET /api/portal/engagements/{engagementId}/reports/{reportId}/content": policy.PortalUser,
		"GET /api/portal/engagements/{engagementId}/reports/{reportId}/docx":    policy.PortalUser,
	}
)

// invalidParam answers malformed path parameters (e.g. a user ID that is
// not a UUID) instead of the generator's plain-text default. It runs after
// the route's policy, so anonymous and non-admin callers never reach it.
func invalidParam(w http.ResponseWriter, r *http.Request, _ error) {
	writeProblem(w, r, http.StatusBadRequest, "Invalid request parameter.")
}

// decodeJSON decodes exactly one JSON object from the request body into dst,
// rejecting unknown fields (no mass assignment) and trailing data.
// It writes a problem response and returns false on failure.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(dst)
	if err == nil {
		if _, extra := dec.Token(); !errors.Is(extra, io.EOF) {
			err = errors.New("trailing data after JSON object")
		}
	}
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "")
			return false
		}
		writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
		return false
	}
	return true
}

// validLength checks a string length in characters, as JSON Schema does.
func validLength(s string, minLen, maxLen int) bool {
	n := utf8.RuneCountInString(s)
	return utf8.ValidString(s) && n >= minLen && n <= maxLen
}

// validSignIn applies the SignInRequest schema constraints of both specs.
func validSignIn(email, password string) bool {
	return validLength(email, 3, 254) && validLength(password, 1, 512)
}

// internalAPI implements internalapi.ServerInterface.
type internalAPI struct {
	sessions       *sessionAPI
	reset          *resetAPI
	users          *usersAPI
	clients        *clientsAPI
	engagements    *engagementsAPI
	lifecycle      *lifecycleAPI
	scope          *scopeAPI
	files          *filesAPI
	rules          *rulesAPI
	findings       *findingsAPI
	sarif          *sarifAPI
	evidence       *evidenceAPI
	library        *libraryAPI
	settings       *settingsAPI
	renderer       *rendererAPI
	retention      *retentionAPI
	auditAnchor    *auditAnchorAPI
	disk           *diskAPI
	backup         *backupAPI
	templates      *reportTemplatesAPI
	reports        *reportsAPI
	portal         *portalAccessAPI
	questionnaires *questionnairesAPI
	vault          *vaultAPI
	remediation    *remediationAPI
	retests        *retestsAPI
	imports        *importsAPI
	checklists     *checklistsAPI
	search         *searchAPI
	tokens         *tokensAPI
}

var _ internalapi.ServerInterface = (*internalAPI)(nil)

func (a *internalAPI) ListChecklistTemplates(w http.ResponseWriter, r *http.Request) {
	a.checklists.listTemplates(w, r)
}

func (a *internalAPI) CreateChecklistTemplate(w http.ResponseWriter, r *http.Request) {
	a.checklists.createTemplate(w, r)
}

func (a *internalAPI) GetChecklistTemplate(w http.ResponseWriter, r *http.Request, tid internalapi.TemplateID) {
	a.checklists.getTemplate(w, r, tid)
}

func (a *internalAPI) UpdateChecklistTemplate(w http.ResponseWriter, r *http.Request, tid internalapi.TemplateID,
	p internalapi.UpdateChecklistTemplateParams,
) {
	a.checklists.updateTemplate(w, r, tid, p.IfMatch)
}

func (a *internalAPI) DeleteChecklistTemplate(w http.ResponseWriter, r *http.Request, tid internalapi.TemplateID,
	p internalapi.DeleteChecklistTemplateParams,
) {
	a.checklists.deleteTemplate(w, r, tid, p.IfMatch)
}

func (a *internalAPI) CopyChecklistTemplate(w http.ResponseWriter, r *http.Request, tid internalapi.TemplateID) {
	a.checklists.copyTemplate(w, r, tid)
}

func (a *internalAPI) ListChecklists(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.checklists.list(w, r, eid)
}

func (a *internalAPI) CreateChecklist(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.checklists.create(w, r, eid)
}

func (a *internalAPI) GetChecklist(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, cid internalapi.ChecklistID) {
	a.checklists.get(w, r, eid, cid)
}

func (a *internalAPI) DeleteChecklist(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, cid internalapi.ChecklistID) {
	a.checklists.delete(w, r, eid, cid)
}

func (a *internalAPI) UpdateChecklistItem(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	cid internalapi.ChecklistID, iid internalapi.ChecklistItemID, p internalapi.UpdateChecklistItemParams,
) {
	a.checklists.updateItem(w, r, eid, cid, iid, p.IfMatch)
}

func (a *internalAPI) Search(w http.ResponseWriter, r *http.Request) {
	a.search.search(w, r)
}

func (a *internalAPI) ListImports(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.imports.list(w, r, eid)
}

func (a *internalAPI) CreateImport(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, p internalapi.CreateImportParams) {
	a.imports.create(w, r, eid, p.Filename)
}

func (a *internalAPI) GetImport(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, iid internalapi.ImportID) {
	a.imports.get(w, r, eid, iid)
}

func (a *internalAPI) DiscardImport(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, iid internalapi.ImportID) {
	a.imports.discard(w, r, eid, iid)
}

func (a *internalAPI) ApplyImport(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, iid internalapi.ImportID) {
	a.imports.apply(w, r, eid, iid)
}

func (a *internalAPI) ListQuestionnaireTemplates(w http.ResponseWriter, r *http.Request) {
	a.questionnaires.listTemplates(w, r)
}

func (a *internalAPI) CreateQuestionnaireTemplate(w http.ResponseWriter, r *http.Request) {
	a.questionnaires.createTemplate(w, r)
}

func (a *internalAPI) GetQuestionnaireTemplate(w http.ResponseWriter, r *http.Request, tid internalapi.QuestionnaireTemplateID) {
	a.questionnaires.getTemplate(w, r, tid)
}

func (a *internalAPI) UpdateQuestionnaireTemplate(w http.ResponseWriter, r *http.Request, tid internalapi.QuestionnaireTemplateID,
	p internalapi.UpdateQuestionnaireTemplateParams,
) {
	a.questionnaires.updateTemplate(w, r, tid, p.IfMatch)
}

func (a *internalAPI) DeleteQuestionnaireTemplate(w http.ResponseWriter, r *http.Request, tid internalapi.QuestionnaireTemplateID,
	p internalapi.DeleteQuestionnaireTemplateParams,
) {
	a.questionnaires.deleteTemplate(w, r, tid, p.IfMatch)
}

func (a *internalAPI) ListQuestionnaires(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.questionnaires.list(w, r, eid)
}

func (a *internalAPI) SendQuestionnaire(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.questionnaires.send(w, r, eid)
}

func (a *internalAPI) GetQuestionnaire(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	qid internalapi.QuestionnaireID,
) {
	a.questionnaires.get(w, r, eid, qid)
}

func (a *internalAPI) DeleteQuestionnaire(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	qid internalapi.QuestionnaireID, p internalapi.DeleteQuestionnaireParams,
) {
	a.questionnaires.delete(w, r, eid, qid, p.IfMatch)
}

func (a *internalAPI) ReturnQuestionnaire(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	qid internalapi.QuestionnaireID, p internalapi.ReturnQuestionnaireParams,
) {
	a.questionnaires.returnToClient(w, r, eid, qid, p.IfMatch)
}

func (a *internalAPI) ListQuestionnaireProposals(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	qid internalapi.QuestionnaireID,
) {
	a.questionnaires.proposals(w, r, eid, qid)
}

func (a *internalAPI) ConvertQuestionnaire(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	qid internalapi.QuestionnaireID, p internalapi.ConvertQuestionnaireParams,
) {
	a.questionnaires.convert(w, r, eid, qid, p.IfMatch)
}

func (a *internalAPI) GetFindingRemediation(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	fid internalapi.FindingID,
) {
	a.remediation.get(w, r, eid, fid)
}

func (a *internalAPI) ChangeFindingRemediation(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	fid internalapi.FindingID, p internalapi.ChangeFindingRemediationParams,
) {
	a.remediation.change(w, r, eid, fid, p.IfMatch)
}

func (a *internalAPI) ListVaultEntries(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.vault.list(w, r, eid)
}

func (a *internalAPI) CreateVaultEntry(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.vault.create(w, r, eid)
}

func (a *internalAPI) GetVaultEntry(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	vid internalapi.VaultEntryID,
) {
	a.vault.get(w, r, eid, vid)
}

func (a *internalAPI) UpdateVaultEntry(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	vid internalapi.VaultEntryID, p internalapi.UpdateVaultEntryParams,
) {
	a.vault.update(w, r, eid, vid, p.IfMatch)
}

func (a *internalAPI) DeleteVaultEntry(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	vid internalapi.VaultEntryID, p internalapi.DeleteVaultEntryParams,
) {
	a.vault.delete(w, r, eid, vid, p.IfMatch)
}

func (a *internalAPI) RevealVaultEntry(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	vid internalapi.VaultEntryID,
) {
	a.vault.reveal(w, r, eid, vid)
}

func (a *internalAPI) CreateSession(w http.ResponseWriter, r *http.Request) {
	var req internalapi.SignInRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !validSignIn(req.Email, req.Password) {
		writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
		return
	}
	a.sessions.signIn(w, r, req.Email, req.Password, func(p identity.Principal) any { return internalSession(p) })
}

func (a *internalAPI) GetSession(w http.ResponseWriter, r *http.Request) {
	p, ok := current(r)
	if !ok {
		writeProblem(w, r, http.StatusUnauthorized, "Authentication required.")
		return
	}
	writeJSON(w, http.StatusOK, internalSession(p))
}

func (a *internalAPI) DeleteSession(w http.ResponseWriter, r *http.Request) {
	a.sessions.signOut(w, r)
}

func (a *internalAPI) ChangeOwnPassword(w http.ResponseWriter, r *http.Request) {
	var req internalapi.ChangePasswordRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !validLength(req.CurrentPassword, 1, 512) || !validLength(req.NewPassword, 1, 512) {
		writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
		return
	}
	a.sessions.changePassword(w, r, req.CurrentPassword, req.NewPassword, func(p identity.Principal) any { return internalSession(p) })
}

func (a *internalAPI) Reauthenticate(w http.ResponseWriter, r *http.Request) {
	var req internalapi.ReauthenticateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	a.sessions.reauthenticate(w, r, req.Password, internalProof(req.Mfa))
}

func internalProof(p internalapi.MFAProof) proofInput {
	return proofInput{method: string(p.Method), code: p.Code, credential: p.Credential}
}

// internalMFA renders the MFA bodies of the internal API.
var internalMFA = mfaRender{
	session: func(p identity.Principal) any { return internalSession(p) },
	status: func(s mfa.Status) any {
		out := internalapi.MFAStatus{RecoveryCodesRemaining: s.RecoveryCodes, SecurityKeys: make([]internalapi.SecurityKey, 0, len(s.WebAuthn))}
		if s.TOTP != nil {
			out.Totp = &internalapi.TOTPAuthenticator{CreatedAt: s.TOTP.CreatedAt, LastUsedAt: s.TOTP.LastUsedAt}
		}
		for _, k := range s.WebAuthn {
			out.SecurityKeys = append(out.SecurityKeys, internalapi.SecurityKey{Id: k.ID, Name: k.Name, CreatedAt: k.CreatedAt, LastUsedAt: k.LastUsedAt})
		}
		return out
	},
	setup: func(s mfa.TOTPSetup) any {
		return internalapi.TOTPSetup{
			Secret: s.Secret, Uri: s.URI, ExpiresAt: s.ExpiresAt,
			Qr: internalapi.QRCode{Size: s.QR.Size, Rows: s.QR.Rows},
		}
	},
	options: func(o json.RawMessage) any { return internalapi.WebAuthnOptions{Options: o} },
	codes:   func(c []string) any { return internalapi.RecoveryCodes{RecoveryCodes: c} },
	enrolment: func(res auth.EnrolResult, s any) any {
		var out internalapi.MFAEnrolment
		if len(res.RecoveryCodes) > 0 {
			out.RecoveryCodes = &res.RecoveryCodes
		}
		if ses, ok := s.(internalapi.Session); ok {
			out.Session = &ses
		}
		if !res.CredentialID.IsZero() {
			out.SecurityKeyId = &res.CredentialID
		}
		return out
	},
}

func (a *internalAPI) GetMFAStatus(w http.ResponseWriter, r *http.Request) {
	a.sessions.mfaStatus(w, r, internalMFA)
}

func (a *internalAPI) VerifySecondFactor(w http.ResponseWriter, r *http.Request) {
	var req internalapi.MFAProof
	if !decodeJSON(w, r, &req) {
		return
	}
	a.sessions.verify(w, r, internalProof(req), internalMFA)
}

func (a *internalAPI) CreateAssertionOptions(w http.ResponseWriter, r *http.Request) {
	a.sessions.assertionOptions(w, r, internalMFA)
}

func (a *internalAPI) BeginTOTPSetup(w http.ResponseWriter, r *http.Request) {
	a.sessions.beginTOTP(w, r, internalMFA)
}

func (a *internalAPI) ConfirmTOTP(w http.ResponseWriter, r *http.Request) {
	var req internalapi.TOTPConfirmRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	a.sessions.confirmTOTP(w, r, req.Code, internalMFA)
}

func (a *internalAPI) DeleteTOTP(w http.ResponseWriter, r *http.Request) { a.sessions.removeTOTP(w, r) }

func (a *internalAPI) CreateRegistrationOptions(w http.ResponseWriter, r *http.Request) {
	a.sessions.registrationOptions(w, r, internalMFA)
}

func (a *internalAPI) RegisterSecurityKey(w http.ResponseWriter, r *http.Request) {
	var req internalapi.SecurityKeyRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	a.sessions.registerKey(w, r, req.Name, req.Credential, internalMFA)
}

func (a *internalAPI) DeleteSecurityKey(w http.ResponseWriter, r *http.Request, credID internalapi.CredentialID) {
	a.sessions.removeKey(w, r, credID)
}

func (a *internalAPI) RegenerateRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	a.sessions.recoveryCodes(w, r, internalMFA)
}

func (a *internalAPI) ResetUserMFA(w http.ResponseWriter, r *http.Request, uid internalapi.UserID) {
	a.users.resetMFA(w, r, uid)
}

func (a *internalAPI) ListOwnAPITokens(w http.ResponseWriter, r *http.Request) {
	a.tokens.listOwn(w, r)
}

func (a *internalAPI) CreateAPIToken(w http.ResponseWriter, r *http.Request) { a.tokens.create(w, r) }

func (a *internalAPI) RevokeOwnAPIToken(w http.ResponseWriter, r *http.Request, tid internalapi.TokenID) {
	a.tokens.revokeOwn(w, r, tid)
}

func (a *internalAPI) ListUserAPITokens(w http.ResponseWriter, r *http.Request, uid internalapi.UserID) {
	a.tokens.listOf(w, r, uid)
}

func (a *internalAPI) RevokeUserAPIToken(w http.ResponseWriter, r *http.Request, uid internalapi.UserID, tid internalapi.TokenID) {
	a.tokens.revokeOf(w, r, uid, tid)
}

func (a *internalAPI) ListUsers(w http.ResponseWriter, r *http.Request)  { a.users.list(w, r) }
func (a *internalAPI) CreateUser(w http.ResponseWriter, r *http.Request) { a.users.create(w, r) }
func (a *internalAPI) GetUser(w http.ResponseWriter, r *http.Request, uid internalapi.UserID) {
	a.users.get(w, r, uid)
}

func (a *internalAPI) UpdateUser(w http.ResponseWriter, r *http.Request, uid internalapi.UserID) {
	a.users.update(w, r, uid)
}

func (a *internalAPI) DeactivateUser(w http.ResponseWriter, r *http.Request, uid internalapi.UserID) {
	a.users.deactivate(w, r, uid)
}

func (a *internalAPI) ReactivateUser(w http.ResponseWriter, r *http.Request, uid internalapi.UserID) {
	a.users.reactivate(w, r, uid)
}

func (a *internalAPI) SetUserPassword(w http.ResponseWriter, r *http.Request, uid internalapi.UserID) {
	a.users.setPassword(w, r, uid)
}

func (a *internalAPI) UnlockUser(w http.ResponseWriter, r *http.Request, uid internalapi.UserID) {
	a.users.unlock(w, r, uid)
}

func (a *internalAPI) RemoveUser(w http.ResponseWriter, r *http.Request, uid internalapi.UserID) {
	a.users.remove(w, r, uid)
}

func (a *internalAPI) InviteContact(w http.ResponseWriter, r *http.Request, cid internalapi.ClientID, kid internalapi.ContactID) {
	a.portal.invite(w, r, cid, kid)
}

func (a *internalAPI) RevokeContactInvitation(w http.ResponseWriter, r *http.Request, cid internalapi.ClientID, kid internalapi.ContactID) {
	a.portal.revokeInvitation(w, r, cid, kid)
}

func (a *internalAPI) RevokePortalAccess(w http.ResponseWriter, r *http.Request, cid internalapi.ClientID, kid internalapi.ContactID) {
	a.portal.revokeAccess(w, r, cid, kid)
}

func (a *internalAPI) ListClients(w http.ResponseWriter, r *http.Request)  { a.clients.list(w, r) }
func (a *internalAPI) CreateClient(w http.ResponseWriter, r *http.Request) { a.clients.create(w, r) }

func (a *internalAPI) GetClient(w http.ResponseWriter, r *http.Request, cid internalapi.ClientID) {
	a.clients.get(w, r, cid)
}

func (a *internalAPI) UpdateClient(w http.ResponseWriter, r *http.Request, cid internalapi.ClientID, p internalapi.UpdateClientParams) {
	a.clients.update(w, r, cid, p.IfMatch)
}

func (a *internalAPI) DeleteClient(w http.ResponseWriter, r *http.Request, cid internalapi.ClientID, p internalapi.DeleteClientParams) {
	a.clients.delete(w, r, cid, p.IfMatch)
}

func (a *internalAPI) CreateContact(w http.ResponseWriter, r *http.Request, cid internalapi.ClientID) {
	a.clients.createContact(w, r, cid)
}

func (a *internalAPI) UpdateContact(w http.ResponseWriter, r *http.Request, cid internalapi.ClientID, kid internalapi.ContactID,
	p internalapi.UpdateContactParams,
) {
	a.clients.updateContact(w, r, cid, kid, p.IfMatch)
}

func (a *internalAPI) DeleteContact(w http.ResponseWriter, r *http.Request, cid internalapi.ClientID, kid internalapi.ContactID,
	p internalapi.DeleteContactParams,
) {
	a.clients.deleteContact(w, r, cid, kid, p.IfMatch)
}

func (a *internalAPI) ListEngagements(w http.ResponseWriter, r *http.Request) {
	a.engagements.list(w, r)
}

func (a *internalAPI) CreateEngagement(w http.ResponseWriter, r *http.Request) {
	a.engagements.create(w, r)
}

func (a *internalAPI) GetEngagement(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.engagements.get(w, r, eid)
}

func (a *internalAPI) UpdateEngagement(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	p internalapi.UpdateEngagementParams,
) {
	a.engagements.update(w, r, eid, p.IfMatch)
}

func (a *internalAPI) DeleteEngagement(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	p internalapi.DeleteEngagementParams,
) {
	a.engagements.delete(w, r, eid, p.IfMatch)
}

func (a *internalAPI) AssignEngagement(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, uid internalapi.AssigneeID) {
	a.engagements.assign(w, r, eid, uid)
}

func (a *internalAPI) UnassignEngagement(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, uid internalapi.AssigneeID) {
	a.engagements.unassign(w, r, eid, uid)
}

func (a *internalAPI) TransitionEngagement(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	p internalapi.TransitionEngagementParams,
) {
	a.lifecycle.transition(w, r, eid, p.IfMatch)
}

func (a *internalAPI) ListEngagementTimeline(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.lifecycle.timeline(w, r, eid)
}

func (a *internalAPI) PurgeEngagement(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	p internalapi.PurgeEngagementParams,
) {
	a.lifecycle.purge(w, r, eid, p.IfMatch)
}

func (a *internalAPI) ListScopeItems(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.scope.list(w, r, eid)
}

func (a *internalAPI) CreateScopeItem(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.scope.create(w, r, eid)
}

func (a *internalAPI) UpdateScopeItem(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	sid internalapi.ScopeItemID, p internalapi.UpdateScopeItemParams,
) {
	a.scope.update(w, r, eid, sid, p.IfMatch)
}

func (a *internalAPI) DeleteScopeItem(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	sid internalapi.ScopeItemID, p internalapi.DeleteScopeItemParams,
) {
	a.scope.delete(w, r, eid, sid, p.IfMatch)
}

func (a *internalAPI) ImportScopeItems(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.scope.importItems(w, r, eid)
}

func (a *internalAPI) ListEngagementFiles(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.files.list(w, r, eid)
}

func (a *internalAPI) UploadEngagementFile(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	p internalapi.UploadEngagementFileParams,
) {
	a.files.upload(w, r, eid, attachments.EngagementFiles(), p.Filename)
}

func (a *internalAPI) DeleteEngagementFile(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, fid internalapi.FileID) {
	a.files.delete(w, r, eid, attachments.EngagementFiles(), fid)
}

func (a *internalAPI) DownloadEngagementFile(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, fid internalapi.FileID) {
	a.files.download(w, r, eid, attachments.EngagementFiles(), fid)
}

func (a *internalAPI) ListAuthorizations(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.rules.listAuthorizations(w, r, eid)
}

func (a *internalAPI) CreateAuthorization(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.rules.createAuthorization(w, r, eid)
}

func (a *internalAPI) UpdateAuthorization(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	aid internalapi.AuthorizationID, p internalapi.UpdateAuthorizationParams,
) {
	a.rules.updateAuthorization(w, r, eid, aid, p.IfMatch)
}

func (a *internalAPI) DeleteAuthorization(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	aid internalapi.AuthorizationID, p internalapi.DeleteAuthorizationParams,
) {
	a.rules.deleteAuthorization(w, r, eid, aid, p.IfMatch)
}

func (a *internalAPI) UploadAuthorizationDocument(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	aid internalapi.AuthorizationID, p internalapi.UploadAuthorizationDocumentParams,
) {
	a.files.upload(w, r, eid, documentOwner(aid), p.Filename)
}

func (a *internalAPI) DeleteAuthorizationDocument(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	aid internalapi.AuthorizationID, fid internalapi.FileID,
) {
	a.files.delete(w, r, eid, documentOwner(aid), fid)
}

func (a *internalAPI) DownloadAuthorizationDocument(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	aid internalapi.AuthorizationID, fid internalapi.FileID,
) {
	a.files.download(w, r, eid, documentOwner(aid), fid)
}

func (a *internalAPI) ListTestingWindows(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.rules.listWindows(w, r, eid)
}

func (a *internalAPI) CreateTestingWindow(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.rules.createWindow(w, r, eid)
}

func (a *internalAPI) UpdateTestingWindow(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	wid internalapi.TestingWindowID, p internalapi.UpdateTestingWindowParams,
) {
	a.rules.updateWindow(w, r, eid, wid, p.IfMatch)
}

func (a *internalAPI) DeleteTestingWindow(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	wid internalapi.TestingWindowID, p internalapi.DeleteTestingWindowParams,
) {
	a.rules.deleteWindow(w, r, eid, wid, p.IfMatch)
}

func (a *internalAPI) ListEmergencyContacts(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.rules.listContacts(w, r, eid)
}

func (a *internalAPI) CreateEmergencyContact(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.rules.createContact(w, r, eid)
}

func (a *internalAPI) UpdateEmergencyContact(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	cid internalapi.EmergencyContactID, p internalapi.UpdateEmergencyContactParams,
) {
	a.rules.updateContact(w, r, eid, cid, p.IfMatch)
}

func (a *internalAPI) DeleteEmergencyContact(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	cid internalapi.EmergencyContactID, p internalapi.DeleteEmergencyContactParams,
) {
	a.rules.deleteContact(w, r, eid, cid, p.IfMatch)
}

func (a *internalAPI) ExportFindingsSarif(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	p internalapi.ExportFindingsSarifParams,
) {
	a.sarif.export(w, r, eid, p.IncludeDrafts != nil && *p.IncludeDrafts)
}

func (a *internalAPI) ListFindings(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.findings.list(w, r, eid)
}

func (a *internalAPI) CreateFinding(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.findings.create(w, r, eid)
}

func (a *internalAPI) GetFinding(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, fid internalapi.FindingID) {
	a.findings.get(w, r, eid, fid)
}

func (a *internalAPI) UpdateFinding(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	fid internalapi.FindingID, p internalapi.UpdateFindingParams,
) {
	a.findings.update(w, r, eid, fid, p.IfMatch)
}

func (a *internalAPI) DeleteFinding(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	fid internalapi.FindingID, p internalapi.DeleteFindingParams,
) {
	a.findings.delete(w, r, eid, fid, p.IfMatch)
}

func (a *internalAPI) ListEvidence(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, fid internalapi.FindingID) {
	a.evidence.list(w, r, eid, fid)
}

func (a *internalAPI) UploadEvidence(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, fid internalapi.FindingID,
	p internalapi.UploadEvidenceParams,
) {
	a.evidence.upload(w, r, eid, fid, p.Filename)
}

func (a *internalAPI) ReorderEvidence(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, fid internalapi.FindingID) {
	a.evidence.reorder(w, r, eid, fid)
}

func (a *internalAPI) UpdateEvidence(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, fid internalapi.FindingID,
	vid internalapi.EvidenceID, p internalapi.UpdateEvidenceParams,
) {
	a.evidence.update(w, r, eid, fid, vid, p.IfMatch)
}

func (a *internalAPI) DeleteEvidence(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, fid internalapi.FindingID,
	vid internalapi.EvidenceID, p internalapi.DeleteEvidenceParams,
) {
	a.evidence.delete(w, r, eid, fid, vid, p.IfMatch)
}

func (a *internalAPI) DownloadEvidence(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, fid internalapi.FindingID,
	vid internalapi.EvidenceID,
) {
	a.evidence.download(w, r, eid, fid, vid)
}

func (a *internalAPI) GetEvidencePreview(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, fid internalapi.FindingID,
	vid internalapi.EvidenceID,
) {
	a.evidence.preview(w, r, eid, fid, vid)
}

func (a *internalAPI) GetEngagementStorage(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.evidence.storage(w, r, eid)
}

func (a *internalAPI) PreviewMarkdown(w http.ResponseWriter, r *http.Request) {
	a.findings.preview(w, r)
}

func (a *internalAPI) ScoreCVSS(w http.ResponseWriter, r *http.Request) {
	a.findings.scoreCVSS(w, r)
}

func (a *internalAPI) CreateFindingFromTemplate(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.findings.createFromTemplate(w, r, eid)
}

func (a *internalAPI) SaveFindingAsTemplate(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, fid internalapi.FindingID) {
	a.library.saveFinding(w, r, eid, fid)
}

func (a *internalAPI) ChangeFindingStatus(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	fid internalapi.FindingID, p internalapi.ChangeFindingStatusParams,
) {
	a.findings.changeStatus(w, r, eid, fid, p.IfMatch)
}

func (a *internalAPI) ListFindingComments(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, fid internalapi.FindingID) {
	a.findings.listComments(w, r, eid, fid)
}

func (a *internalAPI) CreateFindingComment(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID, fid internalapi.FindingID) {
	a.findings.addComment(w, r, eid, fid)
}

func (a *internalAPI) DeleteFindingComment(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	fid internalapi.FindingID, cid internalapi.CommentID,
) {
	a.findings.deleteComment(w, r, eid, fid, cid)
}

func (a *internalAPI) GetSettings(w http.ResponseWriter, r *http.Request) { a.settings.get(w, r) }

func (a *internalAPI) GetRendererStatus(w http.ResponseWriter, r *http.Request) {
	a.renderer.status(w, r)
}

func (a *internalAPI) GetRetentionStatus(w http.ResponseWriter, r *http.Request) {
	a.retention.status(w, r)
}

func (a *internalAPI) GetAuditAnchor(w http.ResponseWriter, r *http.Request) {
	a.auditAnchor.get(w, r)
}

func (a *internalAPI) GetDiskStatus(w http.ResponseWriter, r *http.Request) {
	a.disk.status(w, r)
}

func (a *internalAPI) GetBackupStatus(w http.ResponseWriter, r *http.Request) {
	a.backup.status(w, r)
}

func (a *internalAPI) ListReportTemplates(w http.ResponseWriter, r *http.Request) {
	a.templates.list(w, r)
}

func (a *internalAPI) CreateReportTemplate(w http.ResponseWriter, r *http.Request) {
	a.templates.create(w, r)
}

func (a *internalAPI) AddReportTemplateVersion(w http.ResponseWriter, r *http.Request, tid internalapi.ReportTemplateID) {
	a.templates.addVersion(w, r, tid)
}

func (a *internalAPI) DeleteReportTemplateVersion(w http.ResponseWriter, r *http.Request, tid internalapi.ReportTemplateID,
	vid internalapi.ReportTemplateVersionID,
) {
	a.templates.delete(w, r, tid, vid)
}

func (a *internalAPI) DownloadReportTemplateVersion(w http.ResponseWriter, r *http.Request, tid internalapi.ReportTemplateID,
	vid internalapi.ReportTemplateVersionID,
) {
	a.templates.download(w, r, tid, vid)
}

func (a *internalAPI) PreviewReportTemplateVersion(w http.ResponseWriter, r *http.Request, tid internalapi.ReportTemplateID,
	vid internalapi.ReportTemplateVersionID,
) {
	a.templates.preview(w, r, tid, vid)
}

func (a *internalAPI) GetReportSummary(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.reports.getSummary(w, r, eid)
}

func (a *internalAPI) PutReportSummary(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	p internalapi.PutReportSummaryParams,
) {
	a.reports.putSummary(w, r, eid, p.IfMatch)
}

func (a *internalAPI) ListReportVersions(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.reports.list(w, r, eid)
}

func (a *internalAPI) GenerateReportVersion(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID) {
	a.reports.generate(w, r, eid)
}

func (a *internalAPI) GetReportVersion(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	rid internalapi.ReportVersionID,
) {
	a.reports.get(w, r, eid, rid)
}

func (a *internalAPI) DeleteReportVersion(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	rid internalapi.ReportVersionID,
) {
	a.reports.delete(w, r, eid, rid)
}

func (a *internalAPI) DownloadReportVersion(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	rid internalapi.ReportVersionID,
) {
	a.reports.download(w, r, eid, rid, reports.FormatPDF)
}

func (a *internalAPI) DownloadReportVersionDOCX(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	rid internalapi.ReportVersionID,
) {
	a.reports.download(w, r, eid, rid, reports.FormatDOCX)
}

func (a *internalAPI) FinalizeReportVersion(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	rid internalapi.ReportVersionID, p internalapi.FinalizeReportVersionParams,
) {
	a.reports.finalize(w, r, eid, rid, p.IfMatch)
}

func (a *internalAPI) PublishReportVersion(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	rid internalapi.ReportVersionID,
) {
	a.reports.publish(w, r, eid, rid)
}

func (a *internalAPI) WithdrawReportVersion(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	rid internalapi.ReportVersionID,
) {
	a.reports.withdraw(w, r, eid, rid)
}

func (a *internalAPI) ListReportDownloads(w http.ResponseWriter, r *http.Request, eid internalapi.EngagementID,
	rid internalapi.ReportVersionID,
) {
	a.reports.downloads(w, r, eid, rid)
}

func (a *internalAPI) UpdateSettings(w http.ResponseWriter, r *http.Request, p internalapi.UpdateSettingsParams) {
	a.settings.update(w, r, p.IfMatch)
}

func (a *internalAPI) ListCWE(w http.ResponseWriter, r *http.Request) {
	listCWE(w, r)
}

func (a *internalAPI) ListReportLocales(w http.ResponseWriter, r *http.Request) {
	a.library.locales(w, r)
}

func (a *internalAPI) ListTemplates(w http.ResponseWriter, r *http.Request) { a.library.list(w, r) }

func (a *internalAPI) CreateTemplate(w http.ResponseWriter, r *http.Request) { a.library.create(w, r) }

func (a *internalAPI) GetTemplate(w http.ResponseWriter, r *http.Request, tid internalapi.TemplateID) {
	a.library.get(w, r, tid)
}

func (a *internalAPI) UpdateTemplate(w http.ResponseWriter, r *http.Request, tid internalapi.TemplateID, p internalapi.UpdateTemplateParams) {
	a.library.update(w, r, tid, p.IfMatch)
}

func (a *internalAPI) DeleteTemplate(w http.ResponseWriter, r *http.Request, tid internalapi.TemplateID, p internalapi.DeleteTemplateParams) {
	a.library.delete(w, r, tid, p.IfMatch)
}

func (a *internalAPI) PutTemplateTranslation(w http.ResponseWriter, r *http.Request, tid internalapi.TemplateID,
	locale internalapi.Locale, p internalapi.PutTemplateTranslationParams,
) {
	a.library.putTranslation(w, r, tid, locale, p.IfMatch)
}

func (a *internalAPI) DeleteTemplateTranslation(w http.ResponseWriter, r *http.Request, tid internalapi.TemplateID,
	locale internalapi.Locale, p internalapi.DeleteTemplateTranslationParams,
) {
	a.library.deleteTranslation(w, r, tid, locale, p.IfMatch)
}

func (a *internalAPI) ClearTranslationSourceChanged(w http.ResponseWriter, r *http.Request, tid internalapi.TemplateID,
	locale internalapi.Locale, p internalapi.ClearTranslationSourceChangedParams,
) {
	a.library.clearSourceChanged(w, r, tid, locale, p.IfMatch)
}

func (a *internalAPI) PreviewVulnatrix(w http.ResponseWriter, r *http.Request) {
	a.library.previewVulnatrix(w, r)
}

func (a *internalAPI) ImportVulnatrix(w http.ResponseWriter, r *http.Request) {
	a.library.importVulnatrix(w, r)
}

func internalSession(p identity.Principal) internalapi.Session {
	s := internalapi.Session{
		User: internalapi.User{
			Id: p.UserID, Email: p.Email, DisplayName: p.DisplayName, Role: internalapi.UserRole(p.Role),
		},
		State:                  internalapi.SessionState(p.State),
		PasswordChangeRequired: p.PasswordChangeRequired,
		HasMfa:                 p.HasMFA,
	}
	if p.PendingStep != identity.StepNone {
		step := internalapi.SessionPendingStep(p.PendingStep)
		s.PendingStep = &step
	}
	return s
}

// portalAPI implements portalapi.ServerInterface. Its responses use the
// portal's own allow-list schemas.
type portalAPI struct {
	sessions       *sessionAPI
	reset          *resetAPI
	reads          *portalReadsAPI
	questionnaires *portalQuestionnairesAPI
	vault          *portalVaultAPI
	reports        *portalReportsAPI
	remediation    *portalRemediationAPI
	retests        *portalRetestsAPI
}

func (a *portalAPI) InspectPortalInvitation(w http.ResponseWriter, r *http.Request) {
	a.reads.inspect(w, r)
}

func (a *portalAPI) AcceptPortalInvitation(w http.ResponseWriter, r *http.Request) {
	a.reads.accept(w, r)
}

func (a *portalAPI) ListPortalEngagements(w http.ResponseWriter, r *http.Request) {
	a.reads.engagements(w, r)
}

func (a *portalAPI) GetPortalEngagement(w http.ResponseWriter, r *http.Request, eid portalapi.EngagementID) {
	a.reads.engagement(w, r, eid)
}

func (a *portalAPI) ListPortalQuestionnaires(w http.ResponseWriter, r *http.Request, eid portalapi.EngagementID) {
	a.questionnaires.list(w, r, eid)
}

func (a *portalAPI) GetPortalQuestionnaire(w http.ResponseWriter, r *http.Request, eid portalapi.EngagementID,
	qid portalapi.QuestionnaireID,
) {
	a.questionnaires.get(w, r, eid, qid)
}

func (a *portalAPI) SavePortalQuestionnaireAnswers(w http.ResponseWriter, r *http.Request, eid portalapi.EngagementID,
	qid portalapi.QuestionnaireID, p portalapi.SavePortalQuestionnaireAnswersParams,
) {
	a.questionnaires.answer(w, r, eid, qid, p.IfMatch, false)
}

func (a *portalAPI) SubmitPortalQuestionnaire(w http.ResponseWriter, r *http.Request, eid portalapi.EngagementID,
	qid portalapi.QuestionnaireID, p portalapi.SubmitPortalQuestionnaireParams,
) {
	a.questionnaires.answer(w, r, eid, qid, p.IfMatch, true)
}

func (a *portalAPI) ListPortalVaultEntries(w http.ResponseWriter, r *http.Request, eid portalapi.EngagementID) {
	a.vault.list(w, r, eid)
}

func (a *portalAPI) CreatePortalVaultEntry(w http.ResponseWriter, r *http.Request, eid portalapi.EngagementID) {
	a.vault.create(w, r, eid)
}

func (a *portalAPI) UpdatePortalVaultEntry(w http.ResponseWriter, r *http.Request, eid portalapi.EngagementID,
	vid portalapi.VaultEntryID, p portalapi.UpdatePortalVaultEntryParams,
) {
	a.vault.update(w, r, eid, vid, p.IfMatch)
}

func (a *portalAPI) DeletePortalVaultEntry(w http.ResponseWriter, r *http.Request, eid portalapi.EngagementID,
	vid portalapi.VaultEntryID, p portalapi.DeletePortalVaultEntryParams,
) {
	a.vault.delete(w, r, eid, vid, p.IfMatch)
}

func (a *portalAPI) ListPortalFindings(w http.ResponseWriter, r *http.Request, eid portalapi.EngagementID) {
	a.remediation.list(w, r, eid)
}

func (a *portalAPI) GetPortalFinding(w http.ResponseWriter, r *http.Request, eid portalapi.EngagementID,
	fid portalapi.FindingID,
) {
	a.remediation.get(w, r, eid, fid)
}

func (a *portalAPI) ChangePortalFindingRemediation(w http.ResponseWriter, r *http.Request, eid portalapi.EngagementID,
	fid portalapi.FindingID, p portalapi.ChangePortalFindingRemediationParams,
) {
	a.remediation.change(w, r, eid, fid, p.IfMatch)
}

func (a *portalAPI) ListPortalReports(w http.ResponseWriter, r *http.Request, eid portalapi.EngagementID) {
	a.reports.list(w, r, eid)
}

func (a *portalAPI) DownloadPortalReport(w http.ResponseWriter, r *http.Request, eid portalapi.EngagementID,
	rid portalapi.ReportID,
) {
	a.reports.download(w, r, eid, rid, reports.FormatPDF)
}

func (a *portalAPI) DownloadPortalReportDOCX(w http.ResponseWriter, r *http.Request, eid portalapi.EngagementID,
	rid portalapi.ReportID,
) {
	a.reports.download(w, r, eid, rid, reports.FormatDOCX)
}

var _ portalapi.ServerInterface = (*portalAPI)(nil)

func (a *portalAPI) CreatePortalSession(w http.ResponseWriter, r *http.Request) {
	var req portalapi.PortalSignInRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !validSignIn(req.Email, req.Password) {
		writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
		return
	}
	a.sessions.signIn(w, r, req.Email, req.Password, func(p identity.Principal) any { return portalSession(p) })
}

func (a *portalAPI) GetPortalSession(w http.ResponseWriter, r *http.Request) {
	p, ok := current(r)
	if !ok {
		writeProblem(w, r, http.StatusUnauthorized, "Authentication required.")
		return
	}
	writeJSON(w, http.StatusOK, portalSession(p))
}

func (a *portalAPI) DeletePortalSession(w http.ResponseWriter, r *http.Request) {
	a.sessions.signOut(w, r)
}

func (a *portalAPI) ChangePortalPassword(w http.ResponseWriter, r *http.Request) {
	var req portalapi.PortalChangePasswordRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !validLength(req.CurrentPassword, 1, 512) || !validLength(req.NewPassword, 1, 512) {
		writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
		return
	}
	a.sessions.changePassword(w, r, req.CurrentPassword, req.NewPassword, func(p identity.Principal) any { return portalSession(p) })
}

func portalSession(p identity.Principal) portalapi.PortalSession {
	s := portalapi.PortalSession{
		User:                   portalapi.PortalUser{Email: p.Email, DisplayName: p.DisplayName},
		State:                  portalapi.PortalSessionState(p.State),
		PasswordChangeRequired: p.PasswordChangeRequired,
		HasMfa:                 p.HasMFA,
	}
	if p.PendingStep != identity.StepNone {
		step := portalapi.PortalSessionPendingStep(p.PendingStep)
		s.PendingStep = &step
	}
	return s
}

func (a *portalAPI) ReauthenticatePortal(w http.ResponseWriter, r *http.Request) {
	var req portalapi.PortalReauthenticateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	a.sessions.reauthenticate(w, r, req.Password, portalProof(req.Mfa))
}

func portalProof(p portalapi.PortalMFAProof) proofInput {
	return proofInput{method: string(p.Method), code: p.Code, credential: p.Credential}
}

// portalMFA renders the MFA bodies of the portal API: its own allow-list
// schemas.
var portalMFA = mfaRender{
	session: func(p identity.Principal) any { return portalSession(p) },
	status: func(s mfa.Status) any {
		out := portalapi.PortalMFAStatus{RecoveryCodesRemaining: s.RecoveryCodes, SecurityKeys: make([]portalapi.PortalSecurityKey, 0, len(s.WebAuthn))}
		if s.TOTP != nil {
			out.Totp = &portalapi.PortalTOTPAuthenticator{CreatedAt: s.TOTP.CreatedAt, LastUsedAt: s.TOTP.LastUsedAt}
		}
		for _, k := range s.WebAuthn {
			out.SecurityKeys = append(out.SecurityKeys, portalapi.PortalSecurityKey{Id: k.ID, Name: k.Name, CreatedAt: k.CreatedAt, LastUsedAt: k.LastUsedAt})
		}
		return out
	},
	setup: func(s mfa.TOTPSetup) any {
		return portalapi.PortalTOTPSetup{
			Secret: s.Secret, Uri: s.URI, ExpiresAt: s.ExpiresAt,
			Qr: portalapi.PortalQRCode{Size: s.QR.Size, Rows: s.QR.Rows},
		}
	},
	options: func(o json.RawMessage) any { return portalapi.PortalWebAuthnOptions{Options: o} },
	codes:   func(c []string) any { return portalapi.PortalRecoveryCodes{RecoveryCodes: c} },
	enrolment: func(res auth.EnrolResult, s any) any {
		var out portalapi.PortalMFAEnrolment
		if len(res.RecoveryCodes) > 0 {
			out.RecoveryCodes = &res.RecoveryCodes
		}
		if ses, ok := s.(portalapi.PortalSession); ok {
			out.Session = &ses
		}
		if !res.CredentialID.IsZero() {
			out.SecurityKeyId = &res.CredentialID
		}
		return out
	},
}

func (a *portalAPI) GetPortalMFAStatus(w http.ResponseWriter, r *http.Request) {
	a.sessions.mfaStatus(w, r, portalMFA)
}

func (a *portalAPI) VerifyPortalSecondFactor(w http.ResponseWriter, r *http.Request) {
	var req portalapi.PortalMFAProof
	if !decodeJSON(w, r, &req) {
		return
	}
	a.sessions.verify(w, r, portalProof(req), portalMFA)
}

func (a *portalAPI) CreatePortalAssertionOptions(w http.ResponseWriter, r *http.Request) {
	a.sessions.assertionOptions(w, r, portalMFA)
}

func (a *portalAPI) BeginPortalTOTPSetup(w http.ResponseWriter, r *http.Request) {
	a.sessions.beginTOTP(w, r, portalMFA)
}

func (a *portalAPI) ConfirmPortalTOTP(w http.ResponseWriter, r *http.Request) {
	var req portalapi.PortalTOTPConfirmRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	a.sessions.confirmTOTP(w, r, req.Code, portalMFA)
}

func (a *portalAPI) DeletePortalTOTP(w http.ResponseWriter, r *http.Request) {
	a.sessions.removeTOTP(w, r)
}

func (a *portalAPI) CreatePortalRegistrationOptions(w http.ResponseWriter, r *http.Request) {
	a.sessions.registrationOptions(w, r, portalMFA)
}

func (a *portalAPI) RegisterPortalSecurityKey(w http.ResponseWriter, r *http.Request) {
	var req portalapi.PortalSecurityKeyRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	a.sessions.registerKey(w, r, req.Name, req.Credential, portalMFA)
}

func (a *portalAPI) DeletePortalSecurityKey(w http.ResponseWriter, r *http.Request, credID portalapi.CredentialID) {
	a.sessions.removeKey(w, r, credID)
}

func (a *portalAPI) RegeneratePortalRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	a.sessions.recoveryCodes(w, r, portalMFA)
}
