package server

import (
	"log/slog"
	"math"
	"net/http"
	"strconv"

	"github.com/synt0x-lab/pentmax/internal/ratelimit"
)

// portalLimited are the portal routes that write lasting rows (the record
// itself, its audit event, a download record) or serve a report PDF. Each
// portal account may call them portal.rate_limit times per
// portal.rate_window together; more answer 429. Reads that write nothing are not limited.
var portalLimited = map[string]bool{
	"PUT /api/portal/engagements/{engagementId}/questionnaires/{questionnaireId}/answers": true,
	"POST /api/portal/engagements/{engagementId}/questionnaires/{questionnaireId}/submit": true,
	"POST /api/portal/engagements/{engagementId}/vault":                                   true,
	"POST /api/portal/engagements/{engagementId}/findings/{findingId}/remediation":        true,
	"POST /api/portal/engagements/{engagementId}/retests":                                 true,
	"POST /api/portal/engagements/{engagementId}/retests/{retestId}/withdraw":             true,
	"PUT /api/portal/engagements/{engagementId}/vault/{entryId}":                          true,
	"DELETE /api/portal/engagements/{engagementId}/vault/{entryId}":                       true,
	"GET /api/portal/engagements/{engagementId}/reports/{reportId}/content":               true,
	"GET /api/portal/engagements/{engagementId}/reports/{reportId}/docx":                  true,
}

// portalUnlimited are the portal routes that change something but are not
// counted, with the control that bounds them instead. A new changing route
// must be in one of the two lists (TestPortalChangesAreLimited).
var portalUnlimited = map[string]string{ //nolint:gosec // G101: route patterns and reasons, not credentials
	"POST /api/portal/session":                                           "sign-in: per-client limiter and account lockout",
	"DELETE /api/portal/session":                                         "sign-out deletes the caller's own session",
	"PUT /api/portal/session/password":                                   "account lockout on the current password",
	"POST /api/portal/session/reauthenticate":                            "account lockout",
	"POST /api/portal/session/mfa/verify":                                "account lockout",
	"POST /api/portal/session/mfa/webauthn/assertion-options":            "account lockout on the assertion",
	"POST /api/portal/session/mfa/totp/setup":                            "one pending set-up per account, replaced",
	"PUT /api/portal/session/mfa/totp":                                   "one factor per account; account lockout on the code",
	"POST /api/portal/session/mfa/webauthn/registration-options":         "one pending ceremony per account, replaced",
	"POST /api/portal/session/mfa/webauthn/credentials":                  "at most ten keys per account",
	"DELETE /api/portal/session/mfa/totp":                                "needs a recent re-authentication",
	"DELETE /api/portal/session/mfa/webauthn/credentials/{credentialId}": "needs a recent re-authentication",
	"POST /api/portal/session/mfa/recovery-codes":                        "needs a recent re-authentication",
	"POST /api/portal/invitation/inspect":                                "per-client attempt limit",
	"POST /api/portal/invitation/accept":                                 "per-client attempt limit; single use",
	"GET /api/portal/password-reset":                                     "public, reads a setting",
	"POST /api/portal/password-reset":                                    "per-client attempt limit",
	"POST /api/portal/password-reset/confirm":                            "per-client attempt limit; single use",
}

// limitPortal returns the wrapper that counts the portalLimited routes per
// signed-in account, after the route's policy and before any database work.
// A refusal is logged, not audited: an audit event per refusal would grow
// the log the limit protects.
func limitPortal(l *ratelimit.Limiter, log *slog.Logger) func(string, http.Handler) http.Handler {
	return func(pattern string, h http.Handler) http.Handler {
		if !portalLimited[pattern] {
			return h
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := current(r)
			if !ok { // the policy admits only signed-in portal users
				writeProblem(w, r, http.StatusUnauthorized, "Authentication required.")
				return
			}
			if ok, wait := l.Take(p.UserID.String()); !ok {
				w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
				log.WarnContext(r.Context(), "portal rate limit reached", "user_id", p.UserID.String(), "route", pattern)
				writeProblemCode(w, r, http.StatusTooManyRequests, "rate_limited",
					"Too many changes or downloads in a short time. Try again later.")
				return
			}
			h.ServeHTTP(w, r)
		})
	}
}
