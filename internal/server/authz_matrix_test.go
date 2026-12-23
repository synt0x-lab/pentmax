package server

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"text/tabwriter"

	"github.com/synt0x-lab/pentmax/internal/apitoken"
	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/clients"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/engagements"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/library"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/mfa"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/portal"
	"github.com/synt0x-lab/pentmax/internal/questionnaire"
	"github.com/synt0x-lab/pentmax/internal/roe"
	"github.com/synt0x-lab/pentmax/internal/sarif"
	"github.com/synt0x-lab/pentmax/internal/scope"
	"github.com/synt0x-lab/pentmax/internal/session"
	"github.com/synt0x-lab/pentmax/internal/settings"
	"github.com/synt0x-lab/pentmax/internal/useradmin"
	"github.com/synt0x-lab/pentmax/internal/vulnatrix"
)

var updateGolden = flag.Bool("update", false, "rewrite the golden files under testdata/")

const matrixGolden = "testdata/authz-matrix.golden"

// matrixPrincipal is one column of the authorization matrix.
type matrixPrincipal struct {
	name  string
	token string // empty: anonymous
	// bearer sends token as a personal API token (Authorization: Bearer) instead of a session cookie.
	bearer bool
	pr     identity.Principal
}

func matrixPrincipals() []matrixPrincipal {
	uid := mustID("01900000-0000-7000-8000-0000000000aa")
	p := func(name string, role identity.Role, state identity.SessionState, step identity.Step) matrixPrincipal {
		// A distinct valid-format token (43 base64url characters) per column.
		token := strings.ToUpper(strings.ReplaceAll(name, "~", "-p"))
		token += strings.Repeat("x", 43-len(token))
		return matrixPrincipal{name: name, token: token, pr: identity.Principal{
			UserID: uid, Email: name + "@example.test", DisplayName: name, Role: role, State: state,
			PasswordChangeRequired: step == identity.StepPasswordChange,
			HasMFA:                 step != identity.StepMFAEnrolment,
			PendingStep:            step,
		}}
	}
	var out []matrixPrincipal
	out = append(out, matrixPrincipal{name: "anon"})
	for _, r := range []struct {
		name string
		role identity.Role
	}{{"admin", identity.RoleAdmin}, {"pentester", identity.RolePentester}, {"client", identity.RoleClient}} {
		out = append(out,
			p(r.name, r.role, identity.StateFull, identity.StepNone),
			// Partial sessions, one per pending step.
			p(r.name+"~mfa", r.role, identity.StatePartial, identity.StepMFAVerification),
			p(r.name+"~pw", r.role, identity.StatePartial, identity.StepPasswordChange),
			p(r.name+"~enrol", r.role, identity.StatePartial, identity.StepMFAEnrolment),
		)
	}
	// A session row in a state this version does not know (downgrade,
	// tampering): must never be treated as signed in.
	out = append(out, p("bogus", identity.RoleAdmin, "bogus", identity.StepNone))
	// Personal API tokens, one per role and scope. A client's
	// token cannot exist (only internal users get tokens, a role change
	// revokes them); the column shows that the policies refuse one anyway.
	tid := mustID("01900000-0000-7000-8000-0000000000bb")
	for _, t := range []struct {
		name  string
		role  identity.Role
		scope identity.TokenScope
	}{
		{"admin+read", identity.RoleAdmin, identity.TokenRead},
		{"admin+write", identity.RoleAdmin, identity.TokenWrite},
		{"pentester+read", identity.RolePentester, identity.TokenRead},
		{"pentester+write", identity.RolePentester, identity.TokenWrite},
		{"client+write", identity.RoleClient, identity.TokenWrite},
	} {
		out = append(out, matrixPrincipal{
			name: t.name, token: "pmx_" + strings.ReplaceAll(t.name, "+", "-"), bearer: true,
			pr: identity.Principal{
				UserID: uid, Email: t.name + "@example.test", DisplayName: t.name, Role: t.role,
				State: identity.StateToken, HasMFA: true, TokenID: tid, TokenScope: t.scope,
			},
		})
	}
	return out
}

// stepRoutes are the only routes (besides reading the session) that a
// partial session at each pending step may reach, on either surface
// (without a completed second factor a session reaches only
// the MFA endpoints).
var stepRoutes = map[identity.Step][]string{
	identity.StepMFAVerification: {
		"POST /session/mfa/verify", "POST /session/mfa/webauthn/assertion-options",
	},
	identity.StepPasswordChange: {"PUT /session/password"},
	identity.StepMFAEnrolment: {
		"GET /session/mfa", "POST /session/mfa/totp/setup", "PUT /session/mfa/totp",
		"POST /session/mfa/webauthn/registration-options", "POST /session/mfa/webauthn/credentials",
	},
}

// routeObjects declares, for every route with a path parameter, which kind
// of object the parameter addresses. The test fails for a parameterized
// route without an entry, so new object routes must be classified.
//
// Kinds:
//   - "user (global)": user accounts; admin-only routes, not bound to an
//     engagement, so there is no own/foreign distinction.
//   - "client (admin-only)", "engagement (admin-only)": changes of clients,
//     contacts, engagements and teams; admin-only routes, and admins see
//     every object, so own/foreign does not apply to the caller.
//   - "client (scoped)", "engagement (scoped)", "scope (scoped)",
//     "file (scoped)", "authorization (scoped)", "testing window (scoped)",
//     "emergency contact (scoped)", "lifecycle (scoped)", "finding
//     (scoped)", "evidence (scoped)", "report (scoped)": routes open to
//     pentesters whose objects are scoped; report
//     versions and the written summary are "report"; all but client and
//     engagement routes
//     include changes. Documents of authorizations are files; transitions
//     and the timeline are the lifecycle, the purge is admin-only; the
//     storage usage of an engagement belongs to the evidence service.
//     TestScopedRoutesHideForeignObjects requests every route of these
//     kinds with own, foreign and missing objects and requires that a
//     foreign object answers exactly like a missing one.
//   - "template (organization-wide)": finding library templates.
//     The library is shared by every internal user on purpose, so there is
//     no own/foreign distinction; the route policies alone decide (deletion
//     is admin-only). Saving a finding as a template reads engagement data
//     and is therefore a scoped finding route.
//   - "report template (admin-only)": report templates and their versions;
//     admin-only routes, organization-wide objects. Their list
//     has no path parameter and is open to internal users.
//   - "questionnaire template (organization-wide)": scoping questionnaire
//     templates, read by every internal user, changed by admins.
//   - "checklist template (organization-wide)", "checklist (scoped)":
//     checklist templates are shared like the finding library, checklists
//     belong to an engagement like the other scoped kinds.
//   - "questionnaire (scoped)", "vault (scoped)": the questionnaires and the
//     credential vault of an engagement, like the other
//     scoped kinds. A reveal also needs a recent re-authentication.
//   - "engagement (portal)", "questionnaire (portal)", "vault (portal)",
//     "report (portal)", "finding (portal)": client data on the portal,
//     scoped by the portal user's client (policy.PortalScope); a report, and a finding of
//     one, is visible only while published.
//     TestPortalRoutesOnTheRealStack requests every route of these kinds
//     with own, foreign and missing objects on the real services.
//
//nolint:gosec // G101: routes and object kinds, not credentials.
var routeObjects = map[string]string{
	"GET /api/internal/users/{id}":                                                                   "user (global)",
	"PATCH /api/internal/users/{id}":                                                                 "user (global)",
	"POST /api/internal/users/{id}/deactivate":                                                       "user (global)",
	"POST /api/internal/users/{id}/reactivate":                                                       "user (global)",
	"PUT /api/internal/users/{id}/password":                                                          "user (global)",
	"POST /api/internal/users/{id}/unlock":                                                           "user (global)",
	"DELETE /api/internal/users/{id}/mfa":                                                            "user (global)",
	"POST /api/internal/users/{id}/remove":                                                           "user (global)",
	"POST /api/internal/clients/{id}/contacts/{contactId}/invitation":                                "client (admin-only)",
	"DELETE /api/internal/clients/{id}/contacts/{contactId}/invitation":                              "client (admin-only)",
	"POST /api/internal/clients/{id}/contacts/{contactId}/portal-access/revoke":                      "client (admin-only)",
	"GET /api/portal/engagements/{engagementId}":                                                     "engagement (portal)",
	"GET /api/portal/engagements/{engagementId}/questionnaires":                                      "questionnaire (portal)",
	"GET /api/portal/engagements/{engagementId}/questionnaires/{questionnaireId}":                    "questionnaire (portal)",
	"PUT /api/portal/engagements/{engagementId}/questionnaires/{questionnaireId}/answers":            "questionnaire (portal)",
	"POST /api/portal/engagements/{engagementId}/questionnaires/{questionnaireId}/submit":            "questionnaire (portal)",
	"GET /api/internal/questionnaire-templates/{templateId}":                                         "questionnaire template (organization-wide)",
	"PUT /api/internal/questionnaire-templates/{templateId}":                                         "questionnaire template (organization-wide)",
	"DELETE /api/internal/questionnaire-templates/{templateId}":                                      "questionnaire template (organization-wide)",
	"GET /api/internal/engagements/{id}/questionnaires":                                              "questionnaire (scoped)",
	"POST /api/internal/engagements/{id}/questionnaires":                                             "questionnaire (scoped)",
	"GET /api/internal/engagements/{id}/questionnaires/{questionnaireId}":                            "questionnaire (scoped)",
	"DELETE /api/internal/engagements/{id}/questionnaires/{questionnaireId}":                         "questionnaire (scoped)",
	"POST /api/internal/engagements/{id}/questionnaires/{questionnaireId}/return":                    "questionnaire (scoped)",
	"GET /api/internal/engagements/{id}/questionnaires/{questionnaireId}/proposals":                  "questionnaire (scoped)",
	"POST /api/internal/engagements/{id}/questionnaires/{questionnaireId}/convert":                   "questionnaire (scoped)",
	"GET /api/internal/engagements/{id}/vault":                                                       "vault (scoped)",
	"POST /api/internal/engagements/{id}/vault":                                                      "vault (scoped)",
	"GET /api/internal/engagements/{id}/vault/{entryId}":                                             "vault (scoped)",
	"PUT /api/internal/engagements/{id}/vault/{entryId}":                                             "vault (scoped)",
	"DELETE /api/internal/engagements/{id}/vault/{entryId}":                                          "vault (scoped)",
	"POST /api/internal/engagements/{id}/vault/{entryId}/reveal":                                     "vault (scoped)",
	"GET /api/portal/engagements/{engagementId}/vault":                                               "vault (portal)",
	"POST /api/portal/engagements/{engagementId}/vault":                                              "vault (portal)",
	"PUT /api/portal/engagements/{engagementId}/vault/{entryId}":                                     "vault (portal)",
	"DELETE /api/portal/engagements/{engagementId}/vault/{entryId}":                                  "vault (portal)",
	"DELETE /api/internal/session/mfa/webauthn/credentials/{credentialId}":                           "security key (own)",
	"DELETE /api/internal/session/tokens/{tokenId}":                                                  "api token (own)",
	"GET /api/internal/users/{id}/tokens":                                                            "user (global)",
	"DELETE /api/internal/users/{id}/tokens/{tokenId}":                                               "user (global)",
	"DELETE /api/portal/session/mfa/webauthn/credentials/{credentialId}":                             "security key (own)",
	"GET /api/internal/clients/{id}":                                                                 "client (scoped)",
	"PUT /api/internal/clients/{id}":                                                                 "client (admin-only)",
	"DELETE /api/internal/clients/{id}":                                                              "client (admin-only)",
	"POST /api/internal/clients/{id}/contacts":                                                       "client (admin-only)",
	"PUT /api/internal/clients/{id}/contacts/{contactId}":                                            "client (admin-only)",
	"DELETE /api/internal/clients/{id}/contacts/{contactId}":                                         "client (admin-only)",
	"GET /api/internal/engagements/{id}":                                                             "engagement (scoped)",
	"PUT /api/internal/engagements/{id}":                                                             "engagement (admin-only)",
	"DELETE /api/internal/engagements/{id}":                                                          "engagement (admin-only)",
	"PUT /api/internal/engagements/{id}/assignments/{userId}":                                        "engagement (admin-only)",
	"DELETE /api/internal/engagements/{id}/assignments/{userId}":                                     "engagement (admin-only)",
	"POST /api/internal/engagements/{id}/transitions":                                                "lifecycle (scoped)",
	"GET /api/internal/engagements/{id}/timeline":                                                    "lifecycle (scoped)",
	"POST /api/internal/engagements/{id}/purge":                                                      "engagement (admin-only)",
	"GET /api/internal/engagements/{id}/scope":                                                       "scope (scoped)",
	"POST /api/internal/engagements/{id}/scope":                                                      "scope (scoped)",
	"PUT /api/internal/engagements/{id}/scope/{itemId}":                                              "scope (scoped)",
	"DELETE /api/internal/engagements/{id}/scope/{itemId}":                                           "scope (scoped)",
	"POST /api/internal/engagements/{id}/scope/import":                                               "scope (scoped)",
	"GET /api/internal/engagements/{id}/files":                                                       "file (scoped)",
	"POST /api/internal/engagements/{id}/files":                                                      "file (scoped)",
	"DELETE /api/internal/engagements/{id}/files/{fileId}":                                           "file (scoped)",
	"GET /api/internal/engagements/{id}/files/{fileId}/content":                                      "file (scoped)",
	"GET /api/internal/engagements/{id}/authorizations":                                              "authorization (scoped)",
	"POST /api/internal/engagements/{id}/authorizations":                                             "authorization (scoped)",
	"PUT /api/internal/engagements/{id}/authorizations/{authorizationId}":                            "authorization (scoped)",
	"DELETE /api/internal/engagements/{id}/authorizations/{authorizationId}":                         "authorization (scoped)",
	"POST /api/internal/engagements/{id}/authorizations/{authorizationId}/documents":                 "file (scoped)",
	"DELETE /api/internal/engagements/{id}/authorizations/{authorizationId}/documents/{fileId}":      "file (scoped)",
	"GET /api/internal/engagements/{id}/authorizations/{authorizationId}/documents/{fileId}/content": "file (scoped)",
	"GET /api/internal/engagements/{id}/testing-windows":                                             "testing window (scoped)",
	"POST /api/internal/engagements/{id}/testing-windows":                                            "testing window (scoped)",
	"PUT /api/internal/engagements/{id}/testing-windows/{windowId}":                                  "testing window (scoped)",
	"DELETE /api/internal/engagements/{id}/testing-windows/{windowId}":                               "testing window (scoped)",
	"GET /api/internal/engagements/{id}/emergency-contacts":                                          "emergency contact (scoped)",
	"POST /api/internal/engagements/{id}/emergency-contacts":                                         "emergency contact (scoped)",
	"PUT /api/internal/engagements/{id}/emergency-contacts/{contactId}":                              "emergency contact (scoped)",
	"DELETE /api/internal/engagements/{id}/emergency-contacts/{contactId}":                           "emergency contact (scoped)",
	"GET /api/internal/engagements/{id}/findings":                                                    "finding (scoped)",
	"POST /api/internal/engagements/{id}/findings":                                                   "finding (scoped)",
	"GET /api/internal/engagements/{id}/findings/{findingId}":                                        "finding (scoped)",
	"PUT /api/internal/engagements/{id}/findings/{findingId}":                                        "finding (scoped)",
	"DELETE /api/internal/engagements/{id}/findings/{findingId}":                                     "finding (scoped)",
	"GET /api/internal/engagements/{id}/findings/{findingId}/evidence":                               "evidence (scoped)",
	"POST /api/internal/engagements/{id}/findings/{findingId}/evidence":                              "evidence (scoped)",
	"PUT /api/internal/engagements/{id}/findings/{findingId}/evidence/order":                         "evidence (scoped)",
	"PUT /api/internal/engagements/{id}/findings/{findingId}/evidence/{evidenceId}":                  "evidence (scoped)",
	"DELETE /api/internal/engagements/{id}/findings/{findingId}/evidence/{evidenceId}":               "evidence (scoped)",
	"GET /api/internal/engagements/{id}/findings/{findingId}/evidence/{evidenceId}/content":          "evidence (scoped)",
	"GET /api/internal/engagements/{id}/findings/{findingId}/evidence/{evidenceId}/preview":          "evidence (scoped)",
	"GET /api/internal/engagements/{id}/sarif":                                                       "finding (scoped)",
	"GET /api/internal/engagements/{id}/storage":                                                     "evidence (scoped)",
	"POST /api/internal/engagements/{id}/findings/from-template":                                     "finding (scoped)",
	"POST /api/internal/engagements/{id}/findings/{findingId}/template":                              "finding (scoped)",
	"POST /api/internal/engagements/{id}/findings/{findingId}/status":                                "finding (scoped)",
	"GET /api/internal/engagements/{id}/findings/{findingId}/comments":                               "finding (scoped)",
	"POST /api/internal/engagements/{id}/findings/{findingId}/comments":                              "finding (scoped)",
	"DELETE /api/internal/engagements/{id}/findings/{findingId}/comments/{commentId}":                "finding (scoped)",
	"GET /api/internal/engagements/{id}/report-summary":                                              "report (scoped)",
	"PUT /api/internal/engagements/{id}/report-summary":                                              "report (scoped)",
	"GET /api/internal/engagements/{id}/reports":                                                     "report (scoped)",
	"POST /api/internal/engagements/{id}/reports":                                                    "report (scoped)",
	"GET /api/internal/engagements/{id}/reports/{reportId}":                                          "report (scoped)",
	"DELETE /api/internal/engagements/{id}/reports/{reportId}":                                       "report (scoped)",
	"GET /api/internal/engagements/{id}/reports/{reportId}/content":                                  "report (scoped)",
	"GET /api/internal/engagements/{id}/reports/{reportId}/docx":                                     "report (scoped)",
	"POST /api/internal/engagements/{id}/reports/{reportId}/finalize":                                "report (scoped)",
	"POST /api/internal/engagements/{id}/reports/{reportId}/publish":                                 "report (scoped)",
	"POST /api/internal/engagements/{id}/reports/{reportId}/withdraw":                                "report (scoped)",
	"GET /api/internal/engagements/{id}/reports/{reportId}/downloads":                                "report (scoped)",
	"GET /api/portal/engagements/{engagementId}/reports":                                             "report (portal)",
	"GET /api/internal/engagements/{id}/findings/{findingId}/remediation":                            "finding (scoped)",
	"POST /api/internal/engagements/{id}/findings/{findingId}/remediation":                           "finding (scoped)",
	"GET /api/portal/engagements/{engagementId}/findings":                                            "finding (portal)",
	"GET /api/portal/engagements/{engagementId}/findings/{findingId}":                                "finding (portal)",
	"POST /api/portal/engagements/{engagementId}/findings/{findingId}/remediation":                   "finding (portal)",
	"GET /api/portal/engagements/{engagementId}/reports/{reportId}/content":                          "report (portal)",
	"GET /api/portal/engagements/{engagementId}/reports/{reportId}/docx":                             "report (portal)",
	"GET /api/internal/engagements/{id}/imports":                                                     "import (scoped)",
	patternImportUpload: "import (scoped)",
	"GET /api/internal/engagements/{id}/imports/{importId}":                                                    "import (scoped)",
	"DELETE /api/internal/engagements/{id}/imports/{importId}":                                                 "import (scoped)",
	"POST /api/internal/engagements/{id}/imports/{importId}/apply":                                             "import (scoped)",
	"GET /api/internal/checklist-templates/{templateId}":                                                       "checklist template (organization-wide)",
	"PUT /api/internal/checklist-templates/{templateId}":                                                       "checklist template (organization-wide)",
	"DELETE /api/internal/checklist-templates/{templateId}":                                                    "checklist template (organization-wide)",
	"POST /api/internal/checklist-templates/{templateId}/copy":                                                 "checklist template (organization-wide)",
	"GET /api/internal/engagements/{id}/checklists":                                                            "checklist (scoped)",
	"POST /api/internal/engagements/{id}/checklists":                                                           "checklist (scoped)",
	"GET /api/internal/engagements/{id}/checklists/{checklistId}":                                              "checklist (scoped)",
	"DELETE /api/internal/engagements/{id}/checklists/{checklistId}":                                           "checklist (scoped)",
	"PUT /api/internal/engagements/{id}/checklists/{checklistId}/items/{itemId}":                               "checklist (scoped)",
	"GET /api/internal/engagements/{id}/retests":                                                               "retest (scoped)",
	"POST /api/internal/engagements/{id}/retests":                                                              "retest (scoped)",
	"GET /api/internal/engagements/{id}/retests/{retestId}":                                                    "retest (scoped)",
	"PUT /api/internal/engagements/{id}/retests/{retestId}":                                                    "retest (scoped)",
	"POST /api/internal/engagements/{id}/retests/{retestId}/start":                                             "retest (scoped)",
	"POST /api/internal/engagements/{id}/retests/{retestId}/decline":                                           "retest (scoped)",
	"POST /api/internal/engagements/{id}/retests/{retestId}/cancel":                                            "retest (scoped)",
	"POST /api/internal/engagements/{id}/retests/{retestId}/complete":                                          "retest (scoped)",
	"PUT /api/internal/engagements/{id}/retests/{retestId}/findings/{findingId}":                               "retest (scoped)",
	"GET /api/internal/engagements/{id}/retests/{retestId}/findings/{findingId}/evidence":                      "retest (scoped)",
	patternRetestEvidenceUpload:                                                                                "retest (scoped)",
	"PUT /api/internal/engagements/{id}/retests/{retestId}/findings/{findingId}/evidence/{evidenceId}":         "retest (scoped)",
	"DELETE /api/internal/engagements/{id}/retests/{retestId}/findings/{findingId}/evidence/{evidenceId}":      "retest (scoped)",
	"GET /api/internal/engagements/{id}/retests/{retestId}/findings/{findingId}/evidence/{evidenceId}/content": "retest (scoped)",
	"GET /api/internal/engagements/{id}/retests/{retestId}/findings/{findingId}/evidence/{evidenceId}/preview": "retest (scoped)",
	"GET /api/portal/engagements/{engagementId}/retests":                                                       "retest (portal)",
	"POST /api/portal/engagements/{engagementId}/retests":                                                      "retest (portal)",
	"POST /api/portal/engagements/{engagementId}/retests/{retestId}/withdraw":                                  "retest (portal)",
	"GET /api/internal/library/templates/{templateId}":                                                         "template (organization-wide)",
	"PUT /api/internal/library/templates/{templateId}":                                                         "template (organization-wide)",
	"DELETE /api/internal/library/templates/{templateId}":                                                      "template (organization-wide)",
	"PUT /api/internal/library/templates/{templateId}/translations/{locale}":                                   "template (organization-wide)",
	"DELETE /api/internal/library/templates/{templateId}/translations/{locale}":                                "template (organization-wide)",
	"DELETE /api/internal/library/templates/{templateId}/translations/{locale}/source-changed":                 "template (organization-wide)",
	"POST /api/internal/report-templates/{templateId}/versions":                                                "report template (admin-only)",
	"DELETE /api/internal/report-templates/{templateId}/versions/{versionId}":                                  "report template (admin-only)",
	"GET /api/internal/report-templates/{templateId}/versions/{versionId}/content":                             "report template (admin-only)",
	"POST /api/internal/report-templates/{templateId}/versions/{versionId}/preview":                            "report template (admin-only)",
}

// knownObjectKinds are the kinds covered without own/foreign fixtures,
// because only admins (who see every object) reach their routes.
// checkRouteObjects verifies that their routes have the admin policy.
var knownObjectKinds = map[string]bool{
	"user (global)": true, "client (admin-only)": true, "engagement (admin-only)": true,
	"report template (admin-only)": true,
}

// sharedObjectKinds are visible to every internal user by design: their
// routes need no own/foreign fixtures, and checkRouteObjects requires an
// internal-only policy for them.
var sharedObjectKinds = map[string]bool{
	"template (organization-wide)": true, "questionnaire template (organization-wide)": true,
	"checklist template (organization-wide)": true,
}

// portalObjectKinds are scoped by the portal user's client; their routes must
// have the portal-user policy (checkRouteObjects) and are covered by
// TestPortalRoutesOnTheRealStack.
var portalObjectKinds = map[string]bool{
	"engagement (portal)": true, "questionnaire (portal)": true, "vault (portal)": true, "report (portal)": true,
	"finding (portal)": true, "retest (portal)": true,
}

// ownObjectKinds belong to the signed-in user: the service looks them up by
// the caller's user ID together with the object ID, so another user's
// object is a missing one (auth.TestManageFactors).
// API tokens likewise (DeleteAPIToken matches the owner, apitoken's
// integration test).
var ownObjectKinds = map[string]bool{"security key (own)": true, "api token (own)": true}

// scopedObjectKinds are covered by TestScopedRoutesHideForeignObjects.
var scopedObjectKinds = map[string]bool{
	"client (scoped)": true, "engagement (scoped)": true, "scope (scoped)": true, "file (scoped)": true,
	"authorization (scoped)": true, "testing window (scoped)": true, "emergency contact (scoped)": true,
	"lifecycle (scoped)": true, "finding (scoped)": true, "evidence (scoped)": true, "report (scoped)": true,
	"questionnaire (scoped)": true, "vault (scoped)": true, "retest (scoped)": true, "import (scoped)": true,
	"checklist (scoped)": true,
}

// matrixSessions resolves the tokens of matrixPrincipals.
type matrixSessions map[string]identity.Principal

func (m matrixSessions) Authenticate(_ context.Context, token string) (identity.Principal, error) {
	if p, ok := m[token]; ok {
		return p, nil
	}
	return identity.Principal{}, session.ErrNoSession
}

// tripwire implements Authenticator and UserAdmin and counts every call, so
// that the matrix can assert that denied requests never reach a backend.
type tripwire struct{ calls atomic.Int64 }

func (w *tripwire) hit() { w.calls.Add(1) }

func (w *tripwire) SignIn(context.Context, identity.Surface, string, string, session.Meta) (auth.SignInResult, error) {
	w.hit()
	return auth.SignInResult{}, auth.ErrInvalidCredentials
}

func (w *tripwire) SignOut(context.Context, string, *identity.Principal, session.Meta) error {
	w.hit()
	return nil
}

func (w *tripwire) Reauthenticate(context.Context, identity.Principal, string, string, mfa.Proof, session.Meta) error {
	w.hit()
	return auth.ErrInvalidCredentials
}

func (w *tripwire) ChangeOwnPassword(context.Context, identity.Principal, string, string, string, session.Meta) (auth.SignInResult, error) {
	w.hit()
	return auth.SignInResult{}, auth.ErrInvalidCredentials
}

func (w *tripwire) VerifySecondFactor(context.Context, identity.Principal, string, mfa.Proof, session.Meta) (auth.SignInResult, error) {
	w.hit()
	return auth.SignInResult{}, mfa.ErrInvalidProof
}

func (w *tripwire) MFAStatus(context.Context, identity.Principal) (mfa.Status, error) {
	w.hit()
	return mfa.Status{}, nil
}

func (w *tripwire) BeginAssertion(context.Context, identity.Principal, string) (json.RawMessage, error) {
	w.hit()
	return nil, mfa.ErrNoCredentials
}

func (w *tripwire) BeginTOTP(context.Context, identity.Principal) (mfa.TOTPSetup, error) {
	w.hit()
	return mfa.TOTPSetup{}, auth.ErrWrongStep
}

func (w *tripwire) ConfirmTOTP(context.Context, identity.Principal, string, string, session.Meta) (auth.EnrolResult, error) {
	w.hit()
	return auth.EnrolResult{}, mfa.ErrNoEnrolment
}

func (w *tripwire) BeginRegistration(context.Context, identity.Principal, string) (json.RawMessage, error) {
	w.hit()
	return nil, auth.ErrWrongStep
}

func (w *tripwire) FinishRegistration(context.Context, identity.Principal, string, string, []byte, session.Meta) (auth.EnrolResult, error) {
	w.hit()
	return auth.EnrolResult{}, mfa.ErrNoCeremony
}

func (w *tripwire) RemoveTOTP(context.Context, identity.Principal, session.Meta) error {
	w.hit()
	return mfa.ErrNotFound
}

func (w *tripwire) RemoveCredential(context.Context, identity.Principal, id.ID, session.Meta) error {
	w.hit()
	return mfa.ErrNotFound
}

func (w *tripwire) NewRecoveryCodes(context.Context, identity.Principal, session.Meta) ([]string, error) {
	w.hit()
	return nil, auth.ErrWrongStep
}

func (w *tripwire) ResetMFA(context.Context, useradmin.Actor, id.ID) (useradmin.User, error) {
	w.hit()
	return useradmin.User{}, useradmin.ErrNotFound
}

func (w *tripwire) Remove(context.Context, useradmin.Actor, id.ID, string) (useradmin.User, error) {
	w.hit()
	return useradmin.User{}, useradmin.ErrNotFound
}

func (w *tripwire) List(context.Context) ([]useradmin.User, error) {
	w.hit()
	return nil, nil
}

func (w *tripwire) Get(context.Context, id.ID) (useradmin.User, error) {
	w.hit()
	return useradmin.User{}, useradmin.ErrNotFound
}

func (w *tripwire) Create(context.Context, useradmin.Actor, useradmin.NewUser) (useradmin.User, error) {
	w.hit()
	return useradmin.User{}, useradmin.ErrNotFound
}

func (w *tripwire) Update(context.Context, useradmin.Actor, id.ID, useradmin.Update) (useradmin.User, error) {
	w.hit()
	return useradmin.User{}, useradmin.ErrNotFound
}

func (w *tripwire) Deactivate(context.Context, useradmin.Actor, id.ID) (useradmin.User, error) {
	w.hit()
	return useradmin.User{}, useradmin.ErrNotFound
}

func (w *tripwire) Reactivate(context.Context, useradmin.Actor, id.ID) (useradmin.User, error) {
	w.hit()
	return useradmin.User{}, useradmin.ErrNotFound
}

func (w *tripwire) SetPassword(context.Context, useradmin.Actor, id.ID, string, bool) (useradmin.User, error) {
	w.hit()
	return useradmin.User{}, useradmin.ErrNotFound
}

func (w *tripwire) Unlock(context.Context, useradmin.Actor, id.ID) (useradmin.User, error) {
	w.hit()
	return useradmin.User{}, useradmin.ErrNotFound
}

// tokenTripwire implements TokenAdmin: it resolves the matrix's tokens
// (part of authentication, not a backend call) and counts everything else.
type tokenTripwire struct {
	*tripwire
	tokens matrixSessions
}

func (w tokenTripwire) Authenticate(_ context.Context, token string) (identity.Principal, error) {
	if p, ok := w.tokens[token]; ok {
		return p, nil
	}
	return identity.Principal{}, apitoken.ErrInvalidToken
}

func (w tokenTripwire) Create(context.Context, audit.Actor, identity.Principal, apitoken.Input) (apitoken.Created, error) {
	w.hit()
	return apitoken.Created{}, apitoken.ErrNotAllowed
}

func (w tokenTripwire) List(context.Context, id.ID) ([]apitoken.Token, error) {
	w.hit()
	return nil, apitoken.ErrNotFound
}

func (w tokenTripwire) Revoke(context.Context, audit.Actor, id.ID, id.ID) error {
	w.hit()
	return apitoken.ErrNotFound
}

// Config is configuration, not a backend call.
func (tokenTripwire) Config() apitoken.Config { return noTokens{}.Config() }

// clientTripwire implements ClientAdmin (method names overlap with
// UserAdmin, so it is a separate type sharing the counter).
type clientTripwire struct{ *tripwire }

func (w clientTripwire) List(context.Context, policy.InternalScope) ([]clients.Summary, error) {
	w.hit()
	return nil, nil
}

func (w clientTripwire) Get(context.Context, policy.InternalScope, id.ID) (clients.Client, error) {
	w.hit()
	return clients.Client{}, clients.ErrNotFound
}

func (w clientTripwire) Create(context.Context, policy.InternalScope, audit.Actor, clients.ClientInput) (clients.Client, error) {
	w.hit()
	return clients.Client{}, clients.ErrNotFound
}

func (w clientTripwire) Update(context.Context, policy.InternalScope, audit.Actor, id.ID, uint32, clients.ClientInput) (clients.Client, error) {
	w.hit()
	return clients.Client{}, clients.ErrNotFound
}

func (w clientTripwire) Delete(context.Context, policy.InternalScope, audit.Actor, id.ID, uint32) error {
	w.hit()
	return clients.ErrNotFound
}

func (w clientTripwire) CreateContact(context.Context, policy.InternalScope, audit.Actor, id.ID, clients.ContactInput) (clients.Contact, error) {
	w.hit()
	return clients.Contact{}, clients.ErrNotFound
}

func (w clientTripwire) UpdateContact(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32, clients.ContactInput) (clients.Contact, error) {
	w.hit()
	return clients.Contact{}, clients.ErrNotFound
}

func (w clientTripwire) DeleteContact(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32) error {
	w.hit()
	return clients.ErrNotFound
}

// questionnaireTripwire implements QuestionnaireAdmin with the shared
// counter.
type questionnaireTripwire struct{ *tripwire }

func (w questionnaireTripwire) ListTemplates(context.Context) ([]questionnaire.TemplateSummary, error) {
	w.hit()
	return nil, nil
}

func (w questionnaireTripwire) GetTemplate(context.Context, id.ID) (questionnaire.TemplateDoc, error) {
	w.hit()
	return questionnaire.TemplateDoc{}, questionnaire.ErrNotFound
}

func (w questionnaireTripwire) CreateTemplate(context.Context, audit.Actor, []byte) (questionnaire.TemplateDoc, error) {
	w.hit()
	return questionnaire.TemplateDoc{}, questionnaire.ErrNotFound
}

func (w questionnaireTripwire) UpdateTemplate(context.Context, audit.Actor, id.ID, uint32, []byte) (questionnaire.TemplateDoc, error) {
	w.hit()
	return questionnaire.TemplateDoc{}, questionnaire.ErrNotFound
}

func (w questionnaireTripwire) DeleteTemplate(context.Context, audit.Actor, id.ID, uint32) error {
	w.hit()
	return questionnaire.ErrNotFound
}

func (w questionnaireTripwire) List(context.Context, policy.InternalScope, id.ID) ([]questionnaire.Summary, error) {
	w.hit()
	return nil, questionnaire.ErrNotFound
}

func (w questionnaireTripwire) Get(context.Context, policy.InternalScope, id.ID, id.ID) (questionnaire.Questionnaire, error) {
	w.hit()
	return questionnaire.Questionnaire{}, questionnaire.ErrNotFound
}

func (w questionnaireTripwire) Send(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) (questionnaire.Questionnaire, error) {
	w.hit()
	return questionnaire.Questionnaire{}, questionnaire.ErrNotFound
}

func (w questionnaireTripwire) Delete(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32) error {
	w.hit()
	return questionnaire.ErrNotFound
}

func (w questionnaireTripwire) Return(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32, string) (questionnaire.Questionnaire, error) {
	w.hit()
	return questionnaire.Questionnaire{}, questionnaire.ErrNotFound
}

func (w questionnaireTripwire) Proposals(context.Context, policy.InternalScope, id.ID, id.ID) ([]questionnaire.Proposal, error) {
	w.hit()
	return nil, questionnaire.ErrNotFound
}

func (w questionnaireTripwire) Convert(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32, []scope.Input) (questionnaire.ConvertResult, error) {
	w.hit()
	return questionnaire.ConvertResult{}, questionnaire.ErrNotFound
}

func (w questionnaireTripwire) PortalList(context.Context, policy.PortalScope, id.ID) ([]questionnaire.Summary, error) {
	w.hit()
	return nil, questionnaire.ErrNotFound
}

func (w questionnaireTripwire) PortalGet(context.Context, policy.PortalScope, id.ID, id.ID) (questionnaire.Questionnaire, error) {
	w.hit()
	return questionnaire.Questionnaire{}, questionnaire.ErrNotFound
}

func (w questionnaireTripwire) Save(context.Context, policy.PortalScope, audit.Actor, id.ID, id.ID, uint32, []byte) (questionnaire.Questionnaire, error) {
	w.hit()
	return questionnaire.Questionnaire{}, questionnaire.ErrNotFound
}

func (w questionnaireTripwire) Submit(context.Context, policy.PortalScope, audit.Actor, id.ID, id.ID, uint32, []byte) (questionnaire.Questionnaire, error) {
	w.hit()
	return questionnaire.Questionnaire{}, questionnaire.ErrNotFound
}

// portalTripwire implements PortalAdmin with the shared counter.
type portalTripwire struct{ *tripwire }

func (w portalTripwire) Invite(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, bool) (portal.Invitation, error) {
	w.hit()
	return portal.Invitation{}, portal.ErrNotFound
}

func (w portalTripwire) RevokeInvitation(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) error {
	w.hit()
	return portal.ErrNotFound
}

func (w portalTripwire) RevokeAccess(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) error {
	w.hit()
	return portal.ErrNotFound
}

func (w portalTripwire) Inspect(context.Context, string) (portal.InvitationInfo, error) {
	w.hit()
	return portal.InvitationInfo{}, portal.ErrInvalidInvitation
}

func (w portalTripwire) Accept(context.Context, string, string, string, session.Meta) (auth.SignInResult, error) {
	w.hit()
	return auth.SignInResult{}, portal.ErrInvalidInvitation
}

func (w portalTripwire) Scope(context.Context, identity.Principal) (policy.PortalScope, error) {
	w.hit()
	return policy.PortalScope{}, portal.ErrNoClient
}

func (w portalTripwire) Engagements(context.Context, policy.PortalScope) ([]portal.Engagement, error) {
	w.hit()
	return nil, portal.ErrNoClient
}

func (w portalTripwire) Engagement(context.Context, policy.PortalScope, id.ID) (portal.Engagement, error) {
	w.hit()
	return portal.Engagement{}, portal.ErrNotFound
}

// engagementTripwire implements EngagementAdmin with the shared counter.
type engagementTripwire struct{ *tripwire }

func (w engagementTripwire) List(context.Context, policy.InternalScope) ([]engagements.Summary, error) {
	w.hit()
	return nil, nil
}

func (w engagementTripwire) Get(context.Context, policy.InternalScope, id.ID) (engagements.Engagement, error) {
	w.hit()
	return engagements.Engagement{}, engagements.ErrNotFound
}

func (w engagementTripwire) Create(context.Context, policy.InternalScope, audit.Actor, engagements.NewEngagement) (engagements.Engagement, error) {
	w.hit()
	return engagements.Engagement{}, engagements.ErrNotFound
}

func (w engagementTripwire) Update(context.Context, policy.InternalScope, audit.Actor, id.ID, uint32, engagements.Update) (engagements.Engagement, error) {
	w.hit()
	return engagements.Engagement{}, engagements.ErrNotFound
}

func (w engagementTripwire) Delete(context.Context, policy.InternalScope, audit.Actor, id.ID, uint32) error {
	w.hit()
	return engagements.ErrNotFound
}

func (w engagementTripwire) Assign(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) error {
	w.hit()
	return engagements.ErrNotFound
}

func (w engagementTripwire) Unassign(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) error {
	w.hit()
	return engagements.ErrNotFound
}

// scopeTripwire implements ScopeAdmin with the shared counter.
type scopeTripwire struct{ *tripwire }

func (w scopeTripwire) List(context.Context, policy.InternalScope, id.ID) (scope.List, error) {
	w.hit()
	return scope.List{}, scope.ErrNotFound
}

func (w scopeTripwire) Create(context.Context, policy.InternalScope, audit.Actor, id.ID, scope.Input) (scope.Item, error) {
	w.hit()
	return scope.Item{}, scope.ErrNotFound
}

func (w scopeTripwire) Update(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32, scope.Input) (scope.Item, error) {
	w.hit()
	return scope.Item{}, scope.ErrNotFound
}

func (w scopeTripwire) Delete(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32) error {
	w.hit()
	return scope.ErrNotFound
}

func (w scopeTripwire) Import(context.Context, policy.InternalScope, audit.Actor, id.ID, string, bool) (scope.ImportResult, error) {
	w.hit()
	return scope.ImportResult{}, scope.ErrNotFound
}

// fileTripwire implements FileAdmin with the shared counter.
type fileTripwire struct{ *tripwire }

func (w fileTripwire) List(context.Context, policy.InternalScope, id.ID, attachments.Owner) ([]attachments.File, error) {
	w.hit()
	return nil, attachments.ErrNotFound
}

func (w fileTripwire) Upload(context.Context, policy.InternalScope, audit.Actor, id.ID, attachments.Owner, string, int64,
	io.Reader,
) (attachments.File, error) {
	w.hit()
	return attachments.File{}, attachments.ErrNotFound
}

func (w fileTripwire) Open(context.Context, policy.InternalScope, audit.Actor, id.ID, attachments.Owner, id.ID) (*attachments.Download, error) {
	w.hit()
	return nil, attachments.ErrNotFound
}

func (w fileTripwire) Delete(context.Context, policy.InternalScope, audit.Actor, id.ID, attachments.Owner, id.ID) error {
	w.hit()
	return attachments.ErrNotFound
}

// MaxBytes is configuration, not a backend call.
func (fileTripwire) MaxBytes() int64 { return 1 << 20 }

// rulesTripwire implements RulesAdmin with the shared counter.
type rulesTripwire struct{ *tripwire }

func (w rulesTripwire) ListAuthorizations(context.Context, policy.InternalScope, id.ID) ([]roe.Authorization, error) {
	w.hit()
	return nil, roe.ErrNotFound
}

func (w rulesTripwire) CreateAuthorization(context.Context, policy.InternalScope, audit.Actor, id.ID, roe.AuthorizationInput) (roe.Authorization, error) {
	w.hit()
	return roe.Authorization{}, roe.ErrNotFound
}

func (w rulesTripwire) UpdateAuthorization(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32,
	roe.AuthorizationInput,
) (roe.Authorization, error) {
	w.hit()
	return roe.Authorization{}, roe.ErrNotFound
}

func (w rulesTripwire) DeleteAuthorization(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32) error {
	w.hit()
	return roe.ErrNotFound
}

func (w rulesTripwire) ListWindows(context.Context, policy.InternalScope, id.ID) ([]roe.Window, error) {
	w.hit()
	return nil, roe.ErrNotFound
}

func (w rulesTripwire) CreateWindow(context.Context, policy.InternalScope, audit.Actor, id.ID, roe.WindowInput) (roe.Window, error) {
	w.hit()
	return roe.Window{}, roe.ErrNotFound
}

func (w rulesTripwire) UpdateWindow(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32, roe.WindowInput) (roe.Window, error) {
	w.hit()
	return roe.Window{}, roe.ErrNotFound
}

func (w rulesTripwire) DeleteWindow(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32) error {
	w.hit()
	return roe.ErrNotFound
}

func (w rulesTripwire) ListContacts(context.Context, policy.InternalScope, id.ID) ([]roe.Contact, error) {
	w.hit()
	return nil, roe.ErrNotFound
}

func (w rulesTripwire) CreateContact(context.Context, policy.InternalScope, audit.Actor, id.ID, roe.ContactInput) (roe.Contact, error) {
	w.hit()
	return roe.Contact{}, roe.ErrNotFound
}

func (w rulesTripwire) UpdateContact(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32, roe.ContactInput) (roe.Contact, error) {
	w.hit()
	return roe.Contact{}, roe.ErrNotFound
}

func (w rulesTripwire) DeleteContact(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32) error {
	w.hit()
	return roe.ErrNotFound
}

// lifecycleTripwire implements LifecycleAdmin with the shared counter.
type lifecycleTripwire struct{ *tripwire }

func (w lifecycleTripwire) Transition(context.Context, policy.InternalScope, audit.Actor, id.ID, uint32, lifecycle.TransitionInput) error {
	w.hit()
	return lifecycle.ErrNotFound
}

func (w lifecycleTripwire) Timeline(context.Context, policy.InternalScope, id.ID) ([]lifecycle.Event, error) {
	w.hit()
	return nil, lifecycle.ErrNotFound
}

func (w lifecycleTripwire) Purge(context.Context, policy.InternalScope, audit.Actor, id.ID, uint32, string) error {
	w.hit()
	return lifecycle.ErrNotFound
}

func (w lifecycleTripwire) Plan(context.Context, int) ([]lifecycle.Candidate, error) {
	w.hit()
	return nil, nil
}

func (w lifecycleTripwire) Tombstones(context.Context) ([]lifecycle.TombstoneRecord, error) {
	w.hit()
	return nil, nil
}

// sarifTripwire implements SarifExporter with the shared counter.
type sarifTripwire struct{ *tripwire }

func (w sarifTripwire) Export(context.Context, policy.InternalScope, audit.Actor, id.ID, sarif.Options) (sarif.File, error) {
	w.hit()
	return sarif.File{}, sarif.ErrNotFound
}

// findingsTripwire implements FindingsAdmin with the shared counter.
type findingsTripwire struct{ *tripwire }

func (w findingsTripwire) List(context.Context, policy.InternalScope, id.ID) ([]findings.Summary, error) {
	w.hit()
	return nil, findings.ErrNotFound
}

func (w findingsTripwire) Get(context.Context, policy.InternalScope, id.ID, id.ID) (findings.Finding, error) {
	w.hit()
	return findings.Finding{}, findings.ErrNotFound
}

func (w findingsTripwire) Create(context.Context, policy.InternalScope, audit.Actor, id.ID, findings.Input) (findings.Finding, error) {
	w.hit()
	return findings.Finding{}, findings.ErrNotFound
}

func (w findingsTripwire) Update(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32, findings.Input) (findings.Finding, error) {
	w.hit()
	return findings.Finding{}, findings.ErrNotFound
}

func (w findingsTripwire) Delete(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32) error {
	w.hit()
	return findings.ErrNotFound
}

func (w findingsTripwire) CreateFromTemplate(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) (findings.Finding, error) {
	w.hit()
	return findings.Finding{}, findings.ErrNotFound
}

func (w findingsTripwire) ChangeStatus(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, uint32,
	findings.StatusInput,
) (findings.Finding, error) {
	w.hit()
	return findings.Finding{}, findings.ErrNotFound
}

func (w findingsTripwire) ListComments(context.Context, policy.InternalScope, id.ID, id.ID) ([]findings.Comment, error) {
	w.hit()
	return nil, findings.ErrNotFound
}

func (w findingsTripwire) AddComment(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, string) (findings.Comment, error) {
	w.hit()
	return findings.Comment{}, findings.ErrNotFound
}

func (w findingsTripwire) DeleteComment(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, id.ID) error {
	w.hit()
	return findings.ErrNotFound
}

// settingsTripwire implements SettingsAdmin with the shared counter.
type settingsTripwire struct{ *tripwire }

func (w settingsTripwire) Get(context.Context) (settings.Settings, error) {
	w.hit()
	return settings.Settings{Version: 1}, nil
}

func (w settingsTripwire) Update(context.Context, audit.Actor, uint32, settings.Input) (settings.Settings, error) {
	w.hit()
	return settings.Settings{}, settings.ErrVersionMismatch
}

// libraryTripwire implements LibraryAdmin with the shared counter.
type libraryTripwire struct{ *tripwire }

// Locales is configuration, not a backend call.
func (libraryTripwire) Locales() []string { return []string{"en"} }

func (w libraryTripwire) List(context.Context) ([]library.Summary, error) {
	w.hit()
	return nil, nil
}

func (w libraryTripwire) Get(context.Context, id.ID, id.ID) (library.Template, error) {
	w.hit()
	return library.Template{}, library.ErrNotFound
}

func (w libraryTripwire) Create(context.Context, audit.Actor, library.NewTemplate) (library.Template, error) {
	w.hit()
	return library.Template{}, library.ErrNotFound
}

func (w libraryTripwire) CreateFromFinding(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) (library.Template, error) {
	w.hit()
	return library.Template{}, library.ErrNotFound
}

func (w libraryTripwire) Update(context.Context, audit.Actor, id.ID, uint32, library.Classification) (library.Template, error) {
	w.hit()
	return library.Template{}, library.ErrNotFound
}

func (w libraryTripwire) PutTranslation(context.Context, audit.Actor, id.ID, uint32, string, findings.TextInput) (library.Template, error) {
	w.hit()
	return library.Template{}, library.ErrNotFound
}

func (w libraryTripwire) DeleteTranslation(context.Context, audit.Actor, id.ID, uint32, string) (library.Template, error) {
	w.hit()
	return library.Template{}, library.ErrNotFound
}

func (w libraryTripwire) ClearSourceChanged(context.Context, audit.Actor, id.ID, uint32, string) (library.Template, error) {
	w.hit()
	return library.Template{}, library.ErrNotFound
}

func (w libraryTripwire) PreviewVulnatrix(context.Context, audit.Actor, vulnatrix.Files) (library.VulnatrixPreview, error) {
	w.hit()
	return library.VulnatrixPreview{}, library.ErrNotFound
}

func (w libraryTripwire) ImportVulnatrix(context.Context, audit.Actor, library.VulnatrixImport) (library.VulnatrixResult, error) {
	w.hit()
	return library.VulnatrixResult{}, library.ErrNotFound
}

func (w libraryTripwire) Delete(context.Context, audit.Actor, id.ID, uint32) error {
	w.hit()
	return library.ErrNotFound
}

// evidenceTripwire implements EvidenceAdmin with the shared counter.
type evidenceTripwire struct{ *tripwire }

func (w evidenceTripwire) ListEvidence(context.Context, policy.InternalScope, id.ID, id.ID) ([]attachments.Evidence, error) {
	w.hit()
	return nil, attachments.ErrNotFound
}

func (w evidenceTripwire) UploadEvidence(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, string, int64,
	io.Reader,
) (attachments.Evidence, error) {
	w.hit()
	return attachments.Evidence{}, attachments.ErrNotFound
}

func (w evidenceTripwire) OpenEvidence(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, id.ID, bool) (*attachments.Download, error) {
	w.hit()
	return nil, attachments.ErrNotFound
}

func (w evidenceTripwire) UpdateEvidence(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, id.ID, uint32,
	string,
) (attachments.Evidence, error) {
	w.hit()
	return attachments.Evidence{}, attachments.ErrNotFound
}

func (w evidenceTripwire) ReorderEvidence(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, []id.ID) ([]attachments.Evidence, error) {
	w.hit()
	return nil, attachments.ErrNotFound
}

func (w evidenceTripwire) DeleteEvidence(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, id.ID, uint32) error {
	w.hit()
	return attachments.ErrNotFound
}

func (w evidenceTripwire) ListRetestEvidence(context.Context, policy.InternalScope, id.ID, id.ID, id.ID) ([]attachments.Evidence, error) {
	w.hit()
	return nil, attachments.ErrNotFound
}

func (w evidenceTripwire) UploadRetestEvidence(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, id.ID, string,
	int64, io.Reader,
) (attachments.Evidence, error) {
	w.hit()
	return attachments.Evidence{}, attachments.ErrNotFound
}

func (w evidenceTripwire) OpenRetestEvidence(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, id.ID, id.ID,
	bool,
) (*attachments.Download, error) {
	w.hit()
	return nil, attachments.ErrNotFound
}

func (w evidenceTripwire) UpdateRetestEvidence(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, id.ID, id.ID,
	uint32, string,
) (attachments.Evidence, error) {
	w.hit()
	return attachments.Evidence{}, attachments.ErrNotFound
}

func (w evidenceTripwire) DeleteRetestEvidence(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID, id.ID, id.ID,
	uint32,
) error {
	w.hit()
	return attachments.ErrNotFound
}

func (w evidenceTripwire) Storage(context.Context, policy.InternalScope, id.ID) (attachments.Usage, error) {
	w.hit()
	return attachments.Usage{}, attachments.ErrNotFound
}

// matrixRequest turns a route pattern into a concrete request that the
// route matches: the method (GET for method-less patterns) and a path with
// sample values for its parameters.
func matrixRequest(t *testing.T, pattern string) (method, path string) {
	t.Helper()
	if pattern == patternFallback {
		return http.MethodGet, "/no/such/route"
	}
	method, path = http.MethodGet, pattern
	if m, p, ok := strings.Cut(pattern, " "); ok {
		method, path = m, p
	}
	var b strings.Builder
	for {
		start := strings.Index(path, "{")
		if start < 0 {
			b.WriteString(path)
			break
		}
		end := strings.Index(path[start:], "}")
		if end < 0 {
			t.Fatalf("route %q: unbalanced parameter braces", pattern)
		}
		b.WriteString(path[:start])
		switch {
		case strings.HasSuffix(path[start:start+end], "..."):
			b.WriteString("x")
		case path[start:start+end+1] == "{locale}":
			// A report locale, the only parameter that is not a
			// UUID.
			b.WriteString("en")
		default:
			// Every parameter is a UUIDv7; a valid one, so that
			// parameter parsing never answers instead of the handler.
			b.WriteString("01900000-0000-7000-8000-000000000001")
		}
		path = path[start+end+1:]
	}
	return method, b.String()
}

// cell is one outcome of the matrix.
type cell string

const (
	cellAllow cell = "allow"
	cell401   cell = "401"
	cell404   cell = "404"
)

// TestAuthorizationMatrix generates route × principal outcomes from the
// live route registry and compares them with the reviewed, checked-in
// matrix. Every request goes through the complete
// middleware chain; the router reports which route decided and how.
//
// Regenerate after an intended change with
//
//	go test ./internal/server -run TestAuthorizationMatrix -update
//
// and review the diff of testdata/authz-matrix.golden.
func TestAuthorizationMatrix(t *testing.T) {
	t.Parallel()

	principals := matrixPrincipals()
	sessions, tokens := matrixSessions{}, matrixSessions{}
	for _, p := range principals {
		switch {
		case p.bearer:
			tokens[p.token] = p.pr
		case p.token != "":
			sessions[p.token] = p.pr
		}
	}
	backend := &tripwire{}
	s := New(config.Default().Server, slog.New(slog.DiscardHandler), Options{
		Sessions: sessions, Auth: backend, Users: backend, Clients: clientTripwire{backend},
		Engagements: engagementTripwire{backend}, Scope: scopeTripwire{backend}, Files: fileTripwire{backend},
		Rules: rulesTripwire{backend}, Lifecycle: lifecycleTripwire{backend}, Findings: findingsTripwire{backend}, Sarif: sarifTripwire{backend},
		Evidence: evidenceTripwire{backend}, Library: libraryTripwire{backend}, Settings: settingsTripwire{backend},
		Portal: portalTripwire{backend}, Questionnaires: questionnaireTripwire{backend}, SPA: testSPA(),
		Tokens: tokenTripwire{backend, tokens},
	})
	var observed []string // "route decision" of the current request
	s.router.observe = func(route string, d policy.Decision) {
		observed = append(observed, fmt.Sprintf("%s|%d", route, d))
	}

	routes := s.Routes()
	slices.SortFunc(routes, func(a, b Route) int { return strings.Compare(a.Pattern, b.Pattern) })

	checkRouteObjects(t, routes)

	var out bytes.Buffer
	writeMatrixHeader(&out, principals)
	tw := tabwriter.NewWriter(&out, 0, 0, 2, ' ', 0)
	header := []string{"ROUTE", "POLICY", "OBJECT"}
	for _, p := range principals {
		header = append(header, p.name)
	}
	// Errors of the tabwriter surface in Flush below.
	_, _ = fmt.Fprintln(tw, strings.Join(header, "\t"))

	for _, r := range routes {
		method, path := matrixRequest(t, r.Pattern)
		object := routeObjects[r.Pattern]
		if object == "" {
			object = "-"
		}
		row := []string{r.Pattern, r.Policy, object}
		for _, p := range principals {
			c := runMatrixCell(t, s.Handler(), backend, &observed, r.Pattern, method, path, p)
			checkMatrixInvariants(t, r, p, c)
			row = append(row, string(c))
		}
		_, _ = fmt.Fprintln(tw, strings.Join(row, "\t"))
	}
	if err := tw.Flush(); err != nil {
		t.Fatal(err)
	}

	got := out.Bytes()
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(matrixGolden), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(matrixGolden, got, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(matrixGolden)
	if err != nil {
		t.Fatalf("reading %s (create it with -update): %v", matrixGolden, err)
	}
	// Tolerate CRLF checkouts on Windows.
	want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(got, want) {
		t.Errorf("authorization matrix changed. If intended, regenerate with -update and review the diff.\n--- got ---\n%s", got)
	}
}

// runMatrixCell sends one request and classifies the decision of the route
// that handled it.
func runMatrixCell(t *testing.T, h http.Handler, backend *tripwire, observed *[]string,
	pattern, method, path string, p matrixPrincipal,
) cell {
	t.Helper()
	*observed = (*observed)[:0]
	before := backend.calls.Load()

	req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	if slices.Contains(rawUploadPatterns, pattern) {
		// The only routes with a raw body.
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	switch {
	case p.bearer:
		req.Header.Set("Authorization", "Bearer "+p.token)
	case p.token != "":
		withCookie(p.token)(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if len(*observed) != 1 {
		t.Fatalf("%s %s as %s: %d policy decisions %v, want exactly 1", method, path, p.name, len(*observed), *observed)
	}
	route, decision, _ := strings.Cut((*observed)[0], "|")
	if route != pattern {
		t.Fatalf("%s %s as %s was decided by route %q, want %q", method, path, p.name, route, pattern)
	}

	var c cell
	switch decision {
	case fmt.Sprint(int(policy.Allow)):
		return cellAllow
	case fmt.Sprint(int(policy.Unauthenticated)):
		c = cell401
	default:
		c = cell404
	}
	if want := map[cell]int{cell401: http.StatusUnauthorized, cell404: http.StatusNotFound}[c]; rec.Code != want {
		t.Errorf("%s %s as %s: denied with %d, want %d", method, path, p.name, rec.Code, want)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("%s %s as %s: denial Content-Type %q", method, path, p.name, ct)
	}
	if backend.calls.Load() != before {
		t.Errorf("%s %s as %s: denied request reached a backend", method, path, p.name)
	}
	return c
}

// checkMatrixInvariants asserts rules that hold regardless of the golden
// file, so that an -update cannot silently accept a violation of them.
func checkMatrixInvariants(t *testing.T, r Route, p matrixPrincipal, c cell) {
	t.Helper()
	if r.Policy == policy.Public.Name() || c != cellAllow {
		return
	}
	_, path, ok := strings.Cut(r.Pattern, " ")
	if !ok {
		path = r.Pattern
	}
	fail := func(why string) {
		t.Errorf("route %q (policy %s) allows %s: %s", r.Pattern, r.Policy, p.name, why)
	}
	switch {
	case p.token == "":
		fail("non-public routes require a session")
	case p.bearer:
		if !strings.HasPrefix(path, "/api/internal/") || !identity.SurfaceInternal.Allows(p.pr.Role) ||
			tokenRoutes[r.Policy] == "" || !p.pr.TokenScope.Covers(tokenRoutes[r.Policy]) {
			fail("an API token reaches only the internal routes of its scope")
		}
	case p.pr.State != identity.StateFull && p.pr.State != identity.StatePartial:
		fail("a session in an unknown state is never signed in")
	case strings.HasPrefix(path, "/api/internal/") && !identity.SurfaceInternal.Allows(p.pr.Role):
		fail("the internal API rejects client users")
	case strings.HasPrefix(path, "/api/portal/") && !identity.SurfacePortal.Allows(p.pr.Role):
		fail("the portal API is for client users only")
	case p.pr.State == identity.StatePartial && !partialAllows(r.Pattern, p.pr.PendingStep):
		fail("a partial session reaches only the routes of its pending step")
	}
}

// tokenRoutes are the policies that admit API tokens and the scope each
// needs.
var tokenRoutes = map[string]identity.TokenScope{
	policy.InternalRead.Name():  identity.TokenRead,
	policy.InternalWrite.Name(): identity.TokenWrite,
}

// partialAllows reports whether pattern is reading the session or one of
// the routes of step.
func partialAllows(pattern string, step identity.Step) bool {
	method, path, _ := strings.Cut(pattern, " ")
	for _, prefix := range []string{"/api/internal", "/api/portal"} {
		if rest, ok := strings.CutPrefix(path, prefix); ok {
			if method+" "+rest == "GET /session" {
				return true
			}
			return slices.Contains(stepRoutes[step], method+" "+rest)
		}
	}
	return false
}

// checkRouteObjects requires an object kind for every parameterized route
// and rejects stale or unknown entries.
func checkRouteObjects(t *testing.T, routes []Route) {
	t.Helper()
	registered := map[string]bool{}
	for _, r := range routes {
		registered[r.Pattern] = true
		kind, ok := routeObjects[r.Pattern]
		if strings.Contains(r.Pattern, "{") && !ok {
			t.Errorf("route %q has a path parameter but no object kind in routeObjects", r.Pattern)
		}
		if ok && sharedObjectKinds[kind] && r.Policy != policy.InternalUser.Name() && r.Policy != policy.Admin.Name() {
			t.Errorf("route %q: object kind %q is for internal users only, policy is %s", r.Pattern, kind, r.Policy)
		}
		if ok && portalObjectKinds[kind] && r.Policy != policy.PortalUser.Name() {
			t.Errorf("route %q: object kind %q is portal data, policy is %s", r.Pattern, kind, r.Policy)
		}
		if ok && !knownObjectKinds[kind] && !scopedObjectKinds[kind] && !sharedObjectKinds[kind] && !ownObjectKinds[kind] &&
			!portalObjectKinds[kind] {
			t.Errorf("route %q: object kind %q has no own/foreign fixtures yet", r.Pattern, kind)
		}
		if ok && knownObjectKinds[kind] && r.Policy != policy.Admin.Name() {
			t.Errorf("route %q: object kind %q is covered without own/foreign fixtures only for admin routes, policy is %s",
				r.Pattern, kind, r.Policy)
		}
	}
	for pattern := range routeObjects {
		if !registered[pattern] {
			t.Errorf("routeObjects lists %q, which is not a registered route", pattern)
		}
	}
}

func writeMatrixHeader(b *bytes.Buffer, principals []matrixPrincipal) {
	names := make([]string, 0, len(principals))
	for _, p := range principals {
		names = append(names, p.name)
	}
	b.WriteString(`# Pentmax authorization matrix. Generated by TestAuthorizationMatrix
# (internal/server/authz_matrix_test.go); do not edit by hand. Regenerate:
#   go test ./internal/server -run TestAuthorizationMatrix -update
# and review the diff.
#
# Outcomes of the route policy for a request from each principal:
#   allow  the handler runs. It may still refuse on its own, e.g. without
#          a recent re-authentication, or because the object lies outside
#          the caller's query scope (answered 404 like a missing one).
#   401    authentication required: no session, or not sufficient.
#   404    the route does not exist for the caller (no existence oracle).
#
# Principals: anon = no session; name = full session; name~mfa, name~pw,
# name~enrol = partial session waiting for the second factor, a password
# change, or the set-up of a first factor; bogus = session in an
# unknown state; role+scope = personal API token of a user with that role
# and scope, sent as Authorization: Bearer.
`)
	b.WriteString("# Columns: " + strings.Join(names, ", ") + "\n\n")
}
