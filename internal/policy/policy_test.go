package policy

import (
	"net/http/httptest"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
)

func TestZeroDecisionDenies(t *testing.T) {
	t.Parallel()

	var d Decision
	if d != Deny {
		t.Errorf("zero Decision = %d, want Deny", d)
	}
}

func TestPolicies(t *testing.T) {
	t.Parallel()

	principal := func(role identity.Role, state identity.SessionState) *identity.Principal {
		p := &identity.Principal{Role: role, State: state}
		if state == identity.StatePartial {
			p.PendingStep = identity.StepPasswordChange
		}
		return p
	}
	at := func(role identity.Role, step identity.Step) *identity.Principal {
		return &identity.Principal{Role: role, State: identity.StatePartial, PendingStep: step}
	}
	uid, err := id.Parse("01900000-0000-7000-8000-0000000000aa")
	if err != nil {
		t.Fatal(err)
	}
	tid, err := id.Parse("01900000-0000-7000-8000-0000000000bb")
	if err != nil {
		t.Fatal(err)
	}
	token := func(role identity.Role, scope identity.TokenScope) *identity.Principal {
		return &identity.Principal{UserID: uid, Role: role, State: identity.StateToken, TokenID: tid, TokenScope: scope}
	}
	tests := []struct {
		name     string
		policy   Policy
		pr       *identity.Principal
		expected Decision
	}{
		{"public anonymous", Public, nil, Allow},
		{"internal anonymous", InternalUser, nil, Unauthenticated},
		{"internal admin", InternalUser, principal(identity.RoleAdmin, identity.StateFull), Allow},
		{"internal pentester", InternalUser, principal(identity.RolePentester, identity.StateFull), Allow},
		{"internal client is denied", InternalUser, principal(identity.RoleClient, identity.StateFull), Deny},
		{"internal partial session", InternalUser, principal(identity.RoleAdmin, identity.StatePartial), Unauthenticated},
		{"internal unknown state", InternalUser, principal(identity.RoleAdmin, "bogus"), Unauthenticated},
		{"internal unknown role", InternalUser, principal("root", identity.StateFull), Deny},
		{"portal anonymous", PortalUser, nil, Unauthenticated},
		{"portal client", PortalUser, principal(identity.RoleClient, identity.StateFull), Allow},
		{"portal admin is denied", PortalUser, principal(identity.RoleAdmin, identity.StateFull), Deny},
		{"portal pentester is denied", PortalUser, principal(identity.RolePentester, identity.StateFull), Deny},
		{"portal partial session", PortalUser, principal(identity.RoleClient, identity.StatePartial), Unauthenticated},

		{"admin anonymous", Admin, nil, Unauthenticated},
		{"admin admin", Admin, principal(identity.RoleAdmin, identity.StateFull), Allow},
		{"admin partial admin", Admin, principal(identity.RoleAdmin, identity.StatePartial), Unauthenticated},
		{"admin pentester is denied", Admin, principal(identity.RolePentester, identity.StateFull), Deny},
		{"admin client is denied", Admin, principal(identity.RoleClient, identity.StateFull), Deny},
		{"admin unknown state", Admin, principal(identity.RoleAdmin, "bogus"), Unauthenticated},
		{"admin unknown state pentester", Admin, principal(identity.RolePentester, "bogus"), Unauthenticated},

		// The role is checked before the session's completeness: a route
		// that is not for the role is 404 for partial sessions as well.
		{"admin partial pentester is denied", Admin, principal(identity.RolePentester, identity.StatePartial), Deny},
		{"internal partial client is denied", InternalUser, principal(identity.RoleClient, identity.StatePartial), Deny},
		{"portal partial admin is denied", PortalUser, principal(identity.RoleAdmin, identity.StatePartial), Deny},

		{"internal session anonymous", InternalSession, nil, Unauthenticated},
		{"internal session full", InternalSession, principal(identity.RolePentester, identity.StateFull), Allow},
		{"internal session partial", InternalSession, principal(identity.RolePentester, identity.StatePartial), Allow},
		{"internal session unknown state", InternalSession, principal(identity.RoleAdmin, "bogus"), Unauthenticated},
		{"internal session client is denied", InternalSession, principal(identity.RoleClient, identity.StatePartial), Deny},
		{"portal session partial", PortalSession, principal(identity.RoleClient, identity.StatePartial), Allow},
		{"portal session admin is denied", PortalSession, principal(identity.RoleAdmin, identity.StateFull), Deny},
		{"internal session partial without step", InternalSession, at(identity.RoleAdmin, identity.StepNone), Unauthenticated},

		// Partial sessions reach only the routes of their pending step.
		{"password change full", InternalPasswordChange, principal(identity.RoleAdmin, identity.StateFull), Allow},
		{"password change at its step", InternalPasswordChange, at(identity.RoleAdmin, identity.StepPasswordChange), Allow},
		{"password change before MFA", InternalPasswordChange, at(identity.RoleAdmin, identity.StepMFAVerification), Unauthenticated},
		{"password change at enrolment", InternalPasswordChange, at(identity.RoleAdmin, identity.StepMFAEnrolment), Unauthenticated},
		{"portal password change at its step", PortalPasswordChange, at(identity.RoleClient, identity.StepPasswordChange), Allow},
		{"portal password change admin", PortalPasswordChange, at(identity.RoleAdmin, identity.StepPasswordChange), Deny},
		{"verification at its step", InternalMFAVerification, at(identity.RolePentester, identity.StepMFAVerification), Allow},
		{"verification full", InternalMFAVerification, principal(identity.RolePentester, identity.StateFull), Allow},
		{"verification at enrolment", InternalMFAVerification, at(identity.RolePentester, identity.StepMFAEnrolment), Unauthenticated},
		{"verification at password change", InternalMFAVerification, at(identity.RolePentester, identity.StepPasswordChange), Unauthenticated},
		{"portal verification at its step", PortalMFAVerification, at(identity.RoleClient, identity.StepMFAVerification), Allow},
		{"enrolment at its step", InternalMFAEnrolment, at(identity.RoleAdmin, identity.StepMFAEnrolment), Allow},
		{"enrolment full", InternalMFAEnrolment, principal(identity.RoleAdmin, identity.StateFull), Allow},
		{"enrolment before MFA verification", InternalMFAEnrolment, at(identity.RoleAdmin, identity.StepMFAVerification), Unauthenticated},
		{"enrolment before password change", InternalMFAEnrolment, at(identity.RoleAdmin, identity.StepPasswordChange), Unauthenticated},
		{"portal enrolment at its step", PortalMFAEnrolment, at(identity.RoleClient, identity.StepMFAEnrolment), Allow},
		{"portal enrolment pentester", PortalMFAEnrolment, at(identity.RolePentester, identity.StepMFAEnrolment), Deny},
		{"user route at enrolment", InternalUser, at(identity.RoleAdmin, identity.StepMFAEnrolment), Unauthenticated},
		{"admin route at verification", Admin, at(identity.RoleAdmin, identity.StepMFAVerification), Unauthenticated},

		// API tokens: only the token policies admit them, and
		// only with a covering scope; everything else is 404 for them.
		{"read anonymous", InternalRead, nil, Unauthenticated},
		{"read full session", InternalRead, principal(identity.RolePentester, identity.StateFull), Allow},
		{"read partial session", InternalRead, principal(identity.RolePentester, identity.StatePartial), Unauthenticated},
		{"read client session", InternalRead, principal(identity.RoleClient, identity.StateFull), Deny},
		{"read unknown state", InternalRead, principal(identity.RoleAdmin, "bogus"), Unauthenticated},
		{"read with read token", InternalRead, token(identity.RolePentester, identity.TokenRead), Allow},
		{"read with write token", InternalRead, token(identity.RoleAdmin, identity.TokenWrite), Allow},
		{"read with client token", InternalRead, token(identity.RoleClient, identity.TokenWrite), Deny},
		{"read with unknown scope", InternalRead, token(identity.RoleAdmin, "admin"), Deny},
		{"read with token without id", InternalRead, &identity.Principal{
			UserID: uid, Role: identity.RoleAdmin, State: identity.StateToken, TokenScope: identity.TokenWrite,
		}, Deny},
		{"write full session", InternalWrite, principal(identity.RoleAdmin, identity.StateFull), Allow},
		{"write with write token", InternalWrite, token(identity.RolePentester, identity.TokenWrite), Allow},
		{"write with read token", InternalWrite, token(identity.RolePentester, identity.TokenRead), Deny},
		{"user route with token", InternalUser, token(identity.RoleAdmin, identity.TokenWrite), Deny},
		{"admin route with token", Admin, token(identity.RoleAdmin, identity.TokenWrite), Deny},
		{"session route with token", InternalSession, token(identity.RoleAdmin, identity.TokenWrite), Deny},
		{"portal route with token", PortalUser, token(identity.RoleClient, identity.TokenWrite), Deny},
		{"enrolment route with token", InternalMFAEnrolment, token(identity.RoleAdmin, identity.TokenWrite), Deny},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
			if tt.pr != nil {
				r = r.WithContext(identity.WithPrincipal(r.Context(), *tt.pr))
			}
			if got := tt.policy.Decide(r); got != tt.expected {
				t.Errorf("Decide = %d, want %d", got, tt.expected)
			}
		})
	}
}

func TestPolicyNamesUnique(t *testing.T) {
	t.Parallel()

	seen := map[string]bool{}
	for _, p := range []Policy{
		Public, InternalUser, PortalUser, Admin, InternalSession, PortalSession, InternalPasswordChange, PortalPasswordChange,
		InternalMFAVerification, PortalMFAVerification, InternalMFAEnrolment, PortalMFAEnrolment, InternalRead, InternalWrite,
	} {
		if p.Name() == "" || seen[p.Name()] {
			t.Errorf("policy name %q is empty or duplicated", p.Name())
		}
		seen[p.Name()] = true
	}
}
