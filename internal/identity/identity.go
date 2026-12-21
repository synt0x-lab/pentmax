// Package identity defines who is making a request: roles, the
// API surface a role may use and the authenticated principal that
// the session middleware stores in the request context.
//
// It has no dependencies on HTTP, sessions or the database, so that the
// policy package can depend on it without depending on how identities are
// established.
package identity

import (
	"context"
	"time"

	"github.com/synt0x-lab/pentmax/internal/id"
)

// Role is a user's role.
type Role string

// Roles. The values are stored in the database (users.role).
const (
	RoleAdmin     Role = "admin"
	RolePentester Role = "pentester"
	RoleClient    Role = "client"
)

// ParseRole accepts exactly the stored role values.
func ParseRole(s string) (Role, bool) {
	switch r := Role(s); r {
	case RoleAdmin, RolePentester, RoleClient:
		return r, true
	default:
		return "", false
	}
}

// Surface is one of the two API surfaces. Every role belongs to
// exactly one surface.
type Surface int

// Surfaces.
const (
	// SurfaceInternal is the internal application (/, /api/internal/).
	SurfaceInternal Surface = iota + 1
	// SurfacePortal is the client portal (/portal/, /api/portal/).
	SurfacePortal
)

// String implements fmt.Stringer.
func (s Surface) String() string {
	switch s {
	case SurfaceInternal:
		return "internal"
	case SurfacePortal:
		return "portal"
	default:
		return "unknown"
	}
}

// Allows reports whether users with role r may use surface s.
func (s Surface) Allows(r Role) bool {
	switch s {
	case SurfaceInternal:
		return r == RoleAdmin || r == RolePentester
	case SurfacePortal:
		return r == RoleClient
	default:
		return false
	}
}

// SessionState is the authentication state of a session.
type SessionState string

// Session states. The values are stored in the database (sessions.state).
const (
	// StatePartial: the password was verified, a further step is pending:
	// a required password change or MFA. Only the endpoints of
	// that step accept it.
	StatePartial SessionState = "partial"
	// StateFull: completely signed in.
	StateFull SessionState = "full"
	// StateToken: a request authenticated by a personal API token,
	// not a session; never stored in sessions.state. Only the
	// routes whose policy accepts tokens admit it, and it never counts as a
	// recent authentication.
	StateToken SessionState = "token"
)

// TokenScope is what a personal API token may do. The values are
// stored in the database (api_tokens.scope).
type TokenScope string

// Token scopes.
const (
	// TokenRead reads engagements, scope items, findings and evidence
	// metadata.
	TokenRead TokenScope = "read"
	// TokenWrite also creates and changes draft findings and uploads
	// evidence; it includes TokenRead.
	TokenWrite TokenScope = "write"
)

// ParseTokenScope accepts exactly the stored scope values.
func ParseTokenScope(s string) (TokenScope, bool) {
	switch v := TokenScope(s); v {
	case TokenRead, TokenWrite:
		return v, true
	default:
		return "", false
	}
}

// Covers reports whether a token of scope s may do what need requires.
func (s TokenScope) Covers(need TokenScope) bool {
	switch s {
	case TokenWrite:
		return need == TokenRead || need == TokenWrite
	case TokenRead:
		return need == TokenRead
	default:
		return false
	}
}

// Step is what a partial session still has to do before it becomes full.
type Step string

// Steps, in the order a sign-in meets them.
const (
	// StepNone: nothing pending; the session is (or becomes) full.
	StepNone Step = ""
	// StepMFAVerification: the user has a second factor and must present it.
	StepMFAVerification Step = "mfa_verification"
	// StepPasswordChange: an administrator chose the password; the user
	// must replace it.
	StepPasswordChange Step = "password_change"
	// StepMFAEnrolment: the user has no second factor yet and must set one
	// up (MFA is mandatory for every role).
	StepMFAEnrolment Step = "mfa_enrolment"
)

// NextStep returns the pending step of a sign-in: the second factor is
// verified first (before the user may set a new password), then a required
// password change, then a missing second factor is enrolled.
func NextStep(hasMFA, mfaVerified, mustChangePassword bool) Step {
	switch {
	case hasMFA && !mfaVerified:
		return StepMFAVerification
	case mustChangePassword:
		return StepPasswordChange
	case !hasMFA:
		return StepMFAEnrolment
	default:
		return StepNone
	}
}

// Principal is the authenticated user of a request.
type Principal struct {
	UserID      id.ID
	Email       string
	DisplayName string
	Role        Role
	State       SessionState
	// AuthenticatedAt is when the user last proved their identity (sign-in
	// or re-authentication).
	AuthenticatedAt time.Time
	// PasswordChangeRequired: an administrator chose the current password;
	// the session stays partial until the user replaces it.
	PasswordChangeRequired bool
	// HasMFA: the user has a confirmed second factor.
	HasMFA bool
	// MFAVerifiedAt is when the second factor was last verified in this
	// session; zero while it was not.
	MFAVerifiedAt time.Time
	// PendingStep is the step a partial session waits for; StepNone for a
	// full session.
	PendingStep Step
	// TokenID and TokenScope identify the personal API token of a
	// StateToken principal; zero for sessions.
	TokenID    id.ID
	TokenScope TokenScope
}

// RecentlyAuthenticated reports whether p proved their identity within
// window before now (re-authentication for sensitive actions).
// A token never counts: it proves possession of a secret, not the user's
// presence.
func (p Principal) RecentlyAuthenticated(now time.Time, window time.Duration) bool {
	if p.State != StateFull || p.AuthenticatedAt.IsZero() {
		return false
	}
	// A timestamp in the future (clock skew, tampering) never counts.
	age := now.Sub(p.AuthenticatedAt)
	return age >= 0 && age < window
}

type principalKey struct{}

// WithPrincipal returns a copy of ctx carrying p.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// FromContext returns the principal of ctx, if any.
func FromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}
