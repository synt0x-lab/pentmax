// Package policy holds the authorization policies that every HTTP route must
// declare (deny by default).
//
// Policies read the principal that the session middleware placed in the
// request context (identity.FromContext); they never look at cookies or
// the database themselves.
//
// Surface policies admit a fully signed-in user whose role belongs to the
// surface. The admin policy narrows them to admins; the session policies
// also accept a partial session, limited to the pending step of the
// sign-in (password change or second factor). Alongside them are the
// query scope for engagement-bound objects (scope.go), the generated
// authorization matrix (internal/server) and a lint rule that keeps role
// checks inside this package.
//
// Route policies decide whether a caller may use a route at all; object
// access within a route is decided by the scoped query, never by checking
// roles in handlers.
package policy

import (
	"net/http"

	"github.com/synt0x-lab/pentmax/internal/identity"
)

// Decision is the outcome of a policy check.
type Decision int

const (
	// Deny is the zero value so that an uninitialized Decision fails closed.
	// It is answered with 404 to avoid acting as an existence oracle.
	Deny Decision = iota
	// Allow lets the request through to the handler.
	Allow
	// Unauthenticated denies the request because no valid session exists;
	// answered with 401.
	Unauthenticated
)

// Policy decides whether a request may reach a handler.
type Policy interface {
	// Name identifies the policy in route listings and tests.
	Name() string
	// Decide inspects the request and its principal and returns a decision.
	// It must not write to the response.
	Decide(r *http.Request) Decision
}

// Public allows every request. Only health endpoints, static SPA files and
// the session endpoints that establish or end a session may use it; a
// server test enforces the allow-list.
var Public Policy = public{}

// InternalUser requires a fully signed-in admin or pentester.
var InternalUser Policy = surfaceUser{surface: identity.SurfaceInternal, name: "internal-user"}

// PortalUser requires a fully signed-in client user.
var PortalUser Policy = surfaceUser{surface: identity.SurfacePortal, name: "portal-user"}

// Admin requires a fully signed-in admin (user administration).
// Other signed-in users get Deny (404): the routes do not exist for them.
var Admin Policy = admin{}

// InternalSession accepts any session of an admin or pentester, including
// a partial one at any step. Only reading the session may use it; a server
// test enforces the allow-list.
var InternalSession Policy = surfaceUser{surface: identity.SurfaceInternal, name: "internal-session", partial: anyStep}

// PortalSession is InternalSession for client users.
var PortalSession Policy = surfaceUser{surface: identity.SurfacePortal, name: "portal-session", partial: anyStep}

// InternalPasswordChange accepts a full session, or a partial one whose
// pending step is the password change.
var InternalPasswordChange Policy = surfaceUser{
	surface: identity.SurfaceInternal, name: "internal-password-change", partial: onlyStep(identity.StepPasswordChange),
}

// PortalPasswordChange is InternalPasswordChange for client users.
var PortalPasswordChange Policy = surfaceUser{
	surface: identity.SurfacePortal, name: "portal-password-change", partial: onlyStep(identity.StepPasswordChange),
}

// InternalMFAVerification accepts a partial session whose pending step is
// the second factor, and a full one (a security key challenge for
// re-authentication).
var InternalMFAVerification Policy = surfaceUser{
	surface: identity.SurfaceInternal, name: "internal-mfa-verification", partial: onlyStep(identity.StepMFAVerification),
}

// PortalMFAVerification is InternalMFAVerification for client users.
var PortalMFAVerification Policy = surfaceUser{
	surface: identity.SurfacePortal, name: "portal-mfa-verification", partial: onlyStep(identity.StepMFAVerification),
}

// InternalMFAEnrolment accepts a full session (managing the own factors,
// after a re-authentication checked by the handler), or a partial one whose
// pending step is setting up the first factor.
var InternalMFAEnrolment Policy = surfaceUser{
	surface: identity.SurfaceInternal, name: "internal-mfa-enrolment", partial: onlyStep(identity.StepMFAEnrolment),
}

// PortalMFAEnrolment is InternalMFAEnrolment for client users.
var PortalMFAEnrolment Policy = surfaceUser{
	surface: identity.SurfacePortal, name: "portal-mfa-enrolment", partial: onlyStep(identity.StepMFAEnrolment),
}

// InternalRead admits what InternalUser admits and, in addition, a personal
// API token of an admin or pentester with any scope. Only the
// reads a script needs use it: engagements, scope items, findings and
// evidence metadata.
var InternalRead Policy = tokenOrUser{need: identity.TokenRead, name: "internal-user+read-token"}

// InternalWrite admits what InternalUser admits and, in addition, a
// personal API token of an admin or pentester with the write scope.
// Only creating and changing draft findings and uploading
// evidence use it.
var InternalWrite Policy = tokenOrUser{need: identity.TokenWrite, name: "internal-user+write-token"}

// anyStep admits a partial session at every step.
func anyStep(identity.Step) bool { return true }

// onlyStep admits a partial session only at step s.
func onlyStep(s identity.Step) func(identity.Step) bool {
	return func(p identity.Step) bool { return p == s }
}

type public struct{}

func (public) Name() string                  { return "public" }
func (public) Decide(*http.Request) Decision { return Allow }

// surfaceUser allows signed-in users whose role belongs to surface: fully
// signed-in ones, and partially signed-in ones
// whose pending step partial admits (nil: none).
type surfaceUser struct {
	surface identity.Surface
	name    string
	partial func(identity.Step) bool
}

func (p surfaceUser) Name() string { return p.name }

func (p surfaceUser) Decide(r *http.Request) Decision {
	return decide(r, p.surface.Allows, p.partial)
}

type admin struct{}

func (admin) Name() string { return "admin" }

func (admin) Decide(r *http.Request) Decision {
	return decide(r, func(role identity.Role) bool { return role == identity.RoleAdmin }, nil)
}

// tokenOrUser admits fully signed-in internal users like InternalUser, and
// API tokens of internal users whose scope covers need.
type tokenOrUser struct {
	need identity.TokenScope
	name string
}

func (p tokenOrUser) Name() string { return p.name }

func (p tokenOrUser) Decide(r *http.Request) Decision {
	pr, ok := identity.FromContext(r.Context())
	if ok && pr.State == identity.StateToken {
		if pr.UserID.IsZero() || pr.TokenID.IsZero() || !identity.SurfaceInternal.Allows(pr.Role) || !pr.TokenScope.Covers(p.need) {
			return Deny
		}
		return Allow
	}
	return decide(r, identity.SurfaceInternal.Allows, nil)
}

// decide is the common order of checks:
//
//  1. no principal, or a session state this version does not know → 401;
//  2. an API token on a route that does not accept tokens → 404: the route
//     does not exist for scripts;
//  3. a role the route is not for → 404, whether the session is full or
//     partial, so that "this route does not exist for you" does not depend
//     on how far the sign-in got;
//  4. a partial session whose pending step the route does not serve → 401
//     (the client shows the pending step);
//  5. otherwise allow.
func decide(r *http.Request, roleAllowed func(identity.Role) bool, partial func(identity.Step) bool) Decision {
	pr, ok := identity.FromContext(r.Context())
	if !ok {
		return Unauthenticated
	}
	switch pr.State {
	case identity.StateFull, identity.StatePartial:
	case identity.StateToken:
		return Deny
	default:
		return Unauthenticated
	}
	if !roleAllowed(pr.Role) {
		return Deny
	}
	if pr.State == identity.StatePartial && (partial == nil || pr.PendingStep == identity.StepNone || !partial(pr.PendingStep)) {
		return Unauthenticated
	}
	return Allow
}
