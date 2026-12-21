//go:build integration

package auth

import (
	"errors"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/identity"
)

// TestTemporaryPasswordExpires covers temporary passwords: a password an administrator
// chose signs in until auth.temporary_password_ttl has passed, then fails
// like a wrong one (counted, audited as temporary_password_expired). A
// password the user chose never expires, and a lifetime of 0 turns the
// check off.
func TestTemporaryPasswordExpires(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newHasher(fastParams))
	e.svc.tempTTL = 7 * 24 * time.Hour
	tim, err := createUser(t.Context(), e.svc, NewUser{
		Email: "tim@example.test", DisplayName: "Tim", Role: identity.RolePentester,
		Password: alicePassword, MustChangePassword: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	e.clock.advance(7*24*time.Hour - time.Minute)
	res, err := e.signIn(t, "tim@example.test", alicePassword)
	if err != nil || !res.Principal.PasswordChangeRequired {
		t.Fatalf("within the lifetime: %+v, %v", res.Principal, err)
	}

	e.clock.advance(time.Minute)
	before := e.throttle(t, tim).FailedLogins
	if res, err := e.signIn(t, "tim@example.test", alicePassword); !errors.Is(err, ErrInvalidCredentials) || res.Token != "" {
		t.Fatalf("expired: %+v, %v", res, err)
	}
	ev := e.audit.last()
	if ev.Action != audit.ActionSignIn || ev.Outcome != audit.OutcomeDenied || ev.ActorID != tim ||
		ev.Details["reason"] != "temporary_password_expired" {
		t.Errorf("audit event = %+v", ev)
	}
	if after := e.throttle(t, tim).FailedLogins; after != before+1 {
		t.Errorf("failed logins %d → %d, want counted", before, after)
	}
	// A wrong password is still reported as wrong.
	if _, err := e.signIn(t, "tim@example.test", "not the password at all"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal(err)
	}
	if ev := e.audit.last(); ev.Details["reason"] != "wrong_password" {
		t.Errorf("reason = %q", ev.Details["reason"])
	}

	// A password the user chose does not expire.
	e.clock.advance(30 * 24 * time.Hour)
	if _, err := e.signIn(t, "alice@example.test", alicePassword); err != nil {
		t.Errorf("own password: %v", err)
	}

	// 0 keeps a temporary password usable until it is changed.
	e.svc.tempTTL = 0
	if _, err := e.signIn(t, "tim@example.test", alicePassword); err != nil {
		t.Errorf("lifetime 0: %v", err)
	}
}
