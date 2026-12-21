//go:build integration

package auth

import (
	"errors"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/mfa"
	"github.com/synt0x-lab/pentmax/internal/mfa/mfatest"
	"github.com/synt0x-lab/pentmax/internal/session"
)

// TestSecondFactorCompletesSignIn: the verified factor turns the partial
// session into a full one under a new token and ends the failure streak.
func TestSecondFactorCompletesSignIn(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newHasher(fastParams))
	ctx := t.Context()
	res, err := e.signIn(t, "alice@example.test", alicePassword)
	if err != nil {
		t.Fatal(err)
	}
	// While the second factor is pending, the right password neither ends
	// nor extends the failure streak.
	if th := e.throttle(t, e.alice); th.FailedLogins != 0 {
		t.Errorf("failed_logins = %d with the second factor pending, want 0", th.FailedLogins)
	}
	_, _ = e.signIn(t, "alice@example.test", "a wrong password")
	res, err = e.signIn(t, "alice@example.test", alicePassword)
	if err != nil {
		t.Fatal(err)
	}
	if th := e.throttle(t, e.alice); th.FailedLogins != 1 {
		t.Errorf("failed_logins = %d after a wrong and a right password, want 1", th.FailedLogins)
	}
	full, err := e.svc.VerifySecondFactor(ctx, res.Principal, res.Token, e.assertion(t, res.Principal, res.Token, "alice@example.test"), e.meta)
	if err != nil {
		t.Fatal(err)
	}
	if full.Token == res.Token || full.Principal.State != identity.StateFull || full.Principal.PendingStep != identity.StepNone {
		t.Fatalf("after the second factor: %+v", full)
	}
	if _, err := e.sessions.Authenticate(ctx, res.Token); !errors.Is(err, session.ErrNoSession) {
		t.Error("the partial token is still valid; the session ID must rotate")
	}
	if p, err := e.sessions.Authenticate(ctx, full.Token); err != nil || p.State != identity.StateFull || p.MFAVerifiedAt.IsZero() {
		t.Errorf("full session = %+v, %v", p, err)
	}
	if th := e.throttle(t, e.alice); th.FailedLogins != 0 {
		t.Errorf("failed_logins = %d after the second factor, want 0", th.FailedLogins)
	}
	if ev := e.audit.last(); ev.Action != audit.ActionMFAVerify || ev.Outcome != audit.OutcomeSuccess || ev.Details["method"] != "webauthn" {
		t.Errorf("audit event = %+v", ev)
	}
	// A full session has nothing left to verify.
	if _, err := e.svc.VerifySecondFactor(ctx, full.Principal, full.Token, mfa.Proof{Method: mfa.MethodTOTP, Code: "123456"}, e.meta); !errors.Is(err, ErrWrongStep) {
		t.Errorf("verify in a full session: %v", err)
	}
}

// TestSecondFactorLockout: wrong factors count towards the account lockout
// together with wrong passwords; the attempt that locks the account ends
// the partial session, so further guesses need the password again.
func TestSecondFactorLockout(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newHasher(fastParams))
	ctx := t.Context()
	res, err := e.signIn(t, "alice@example.test", alicePassword) // not counted
	if err != nil {
		t.Fatal(err)
	}
	wrong := mfa.Proof{Method: mfa.MethodRecoveryCode, Code: "AAAA-AAAA-AAAA-AAAA"}
	for i := range 3 { // MaxFailures
		if _, err := e.svc.VerifySecondFactor(ctx, res.Principal, res.Token, wrong, e.meta); !errors.Is(err, mfa.ErrInvalidProof) {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
	}
	if th := e.throttle(t, e.alice); th.FailedLogins != 3 || !th.LockedUntil.Valid {
		t.Fatalf("throttle = %+v, want locked", th)
	}
	if _, err := e.sessions.Authenticate(ctx, res.Token); !errors.Is(err, session.ErrNoSession) {
		t.Error("the partial session survived the lockout")
	}
	if ev := e.audit.last(); ev.Action != audit.ActionMFAVerify || ev.Outcome != audit.OutcomeFailure || ev.Details["reason"] != "invalid_code" {
		t.Errorf("audit event = %+v", ev)
	}
	// Even a right factor is refused while locked (the session is gone, too).
	if _, err := e.svc.VerifySecondFactor(ctx, res.Principal, res.Token,
		mfa.Proof{Method: mfa.MethodRecoveryCode, Code: e.recovery["alice@example.test"][0]}, e.meta); err == nil {
		t.Error("a factor was accepted while locked")
	}
	// The recovery code was not used up by the refused attempt, and after
	// the lockout the right password does not lock the account again.
	e.clock.advance(time.Hour)
	again, err := e.signIn(t, "alice@example.test", alicePassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.VerifySecondFactor(ctx, again.Principal, again.Token,
		mfa.Proof{Method: mfa.MethodRecoveryCode, Code: e.recovery["alice@example.test"][0]}, e.meta); err != nil {
		t.Errorf("recovery code after the lockout: %v", err)
	}
	if ev := e.audit.last(); ev.Details["method"] != "recovery_code" || ev.Details["recovery_codes_left"] != "9" {
		t.Errorf("audit event = %+v", ev)
	}
}

// TestSecondFactorBeforePasswordChange: a user with a factor and a password
// chosen by an administrator verifies the factor first (same session), then
// changes the password and continues with a full session.
func TestSecondFactorBeforePasswordChange(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newHasher(fastParams))
	ctx := t.Context()
	if _, err := e.svc.db.ExecContext(ctx, "UPDATE users SET must_change_password = TRUE WHERE id = ?", e.alice); err != nil {
		t.Fatal(err)
	}
	res, err := e.signIn(t, "alice@example.test", alicePassword)
	if err != nil || res.Principal.PendingStep != identity.StepMFAVerification {
		t.Fatalf("sign-in = %+v, %v", res.Principal, err)
	}
	// The password cannot be changed before the second factor.
	if _, err := e.svc.ChangeOwnPassword(ctx, res.Principal, res.Token, alicePassword, newPassword, e.meta); !errors.Is(err, ErrWrongStep) {
		t.Errorf("change before the factor: %v", err)
	}
	verified, err := e.svc.VerifySecondFactor(ctx, res.Principal, res.Token, e.assertion(t, res.Principal, res.Token, "alice@example.test"), e.meta)
	if err != nil {
		t.Fatal(err)
	}
	if verified.Token != res.Token || verified.Principal.State != identity.StatePartial || verified.Principal.PendingStep != identity.StepPasswordChange {
		t.Fatalf("after the factor: %+v", verified)
	}
	p, err := e.sessions.Authenticate(ctx, res.Token)
	if err != nil || p.PendingStep != identity.StepPasswordChange {
		t.Fatalf("stored session = %+v, %v", p, err)
	}
	changed, err := e.svc.ChangeOwnPassword(ctx, p, res.Token, alicePassword, newPassword, e.meta)
	if err != nil {
		t.Fatal(err)
	}
	if full, err := e.sessions.Authenticate(ctx, changed.Token); err != nil || full.State != identity.StateFull {
		t.Errorf("after the change: %+v, %v", full, err)
	}
}

// TestManageFactors: adding and removing factors in a full session, the
// last factor, and new recovery codes, all audited.
func TestManageFactors(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newHasher(fastParams))
	ctx := t.Context()
	res := e.signInFull(t)
	p := res.Principal

	st, err := e.svc.MFAStatus(ctx, p)
	if err != nil || st.TOTP != nil || len(st.WebAuthn) != 1 || st.RecoveryCodes != 10 {
		t.Fatalf("status = %+v, %v", st, err)
	}
	if err := e.svc.RemoveCredential(ctx, p, st.WebAuthn[0].ID, e.meta); !errors.Is(err, mfa.ErrLastFactor) {
		t.Errorf("removing the last factor: %v", err)
	}

	// Another user's key is a missing one.
	carol, err := e.svc.MFAStatus(ctx, identity.Principal{UserID: e.client})
	if err != nil || len(carol.WebAuthn) != 1 {
		t.Fatalf("carol's status = %+v, %v", carol, err)
	}
	if err := e.svc.RemoveCredential(ctx, p, carol.WebAuthn[0].ID, e.meta); !errors.Is(err, mfa.ErrNotFound) {
		t.Errorf("removing another user's key: %v", err)
	}

	// A second key, then the first one can go.
	second := e.registerKey(t, res, "Backup key")
	if second.Session != nil || len(second.RecoveryCodes) != 0 {
		t.Errorf("a further factor changed the session or the codes: %+v", second)
	}
	if err := e.svc.RemoveCredential(ctx, p, st.WebAuthn[0].ID, e.meta); err != nil {
		t.Fatal(err)
	}
	if ev := e.audit.last(); ev.Action != audit.ActionMFARemove || ev.Details["credential_id"] != st.WebAuthn[0].ID.String() {
		t.Errorf("audit event = %+v", ev)
	}

	codes, err := e.svc.NewRecoveryCodes(ctx, p, e.meta)
	if err != nil || len(codes) != 10 {
		t.Fatalf("new codes = %v, %v", codes, err)
	}
	if ev := e.audit.last(); ev.Action != audit.ActionMFARecoveryCodes {
		t.Errorf("audit event = %+v", ev)
	}
	// The old codes are gone.
	again, err := e.signIn(t, "alice@example.test", alicePassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.VerifySecondFactor(ctx, again.Principal, again.Token,
		mfa.Proof{Method: mfa.MethodRecoveryCode, Code: e.recovery["alice@example.test"][1]}, e.meta); err == nil {
		t.Error("an old recovery code was accepted")
	}

	// Factor changes are for full sessions (or the first set-up).
	partial := p
	partial.State, partial.PendingStep = identity.StatePartial, identity.StepMFAVerification
	if _, err := e.svc.BeginTOTP(ctx, partial); !errors.Is(err, ErrWrongStep) {
		t.Errorf("TOTP set-up before the second factor: %v", err)
	}
	if _, err := e.svc.NewRecoveryCodes(ctx, partial, e.meta); !errors.Is(err, ErrWrongStep) {
		t.Errorf("new codes before the second factor: %v", err)
	}
}

// registerKey registers another security key in the session of res.
func (e *env) registerKey(t *testing.T, res SignInResult, name string) EnrolResult {
	t.Helper()
	opts, err := e.svc.BeginRegistration(t.Context(), res.Principal, res.Token)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := mfatest.New(testRPID, testOrigin).Register(opts)
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := e.svc.FinishRegistration(t.Context(), res.Principal, res.Token, name, resp, e.meta)
	if err != nil {
		t.Fatal(err)
	}
	return enrolled
}
