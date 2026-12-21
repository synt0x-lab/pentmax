//go:build integration

package auth

import (
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/mfa"
	"github.com/synt0x-lab/pentmax/internal/session"
)

const newPassword = "copper heron sings 9 old tunes"

// TestTemporaryPasswordYieldsPartialSession: a password chosen by an
// administrator signs in to a partial session only; the password change
// moves it on to the set-up of a first factor, which completes the sign-in.
func TestTemporaryPasswordYieldsPartialSession(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newHasher(fastParams))
	uid, err := createUser(t.Context(), e.svc, NewUser{
		Email: "tom@example.test", DisplayName: "Tom", Role: identity.RolePentester,
		Password: alicePassword, MustChangePassword: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := e.signIn(t, "tom@example.test", alicePassword)
	if err != nil {
		t.Fatal(err)
	}
	if res.Principal.State != identity.StatePartial || !res.Principal.PasswordChangeRequired ||
		res.Principal.PendingStep != identity.StepPasswordChange {
		t.Fatalf("principal = %+v, want partial with password change required", res.Principal)
	}
	p, err := e.sessions.Authenticate(t.Context(), res.Token)
	if err != nil || p.State != identity.StatePartial || !p.PasswordChangeRequired {
		t.Fatalf("stored session = %+v, %v", p, err)
	}
	// The partial session is confined to its step.
	if _, err := e.svc.BeginTOTP(t.Context(), p); !errors.Is(err, ErrWrongStep) {
		t.Errorf("factor set-up before the password change: %v", err)
	}

	changed, err := e.svc.ChangeOwnPassword(t.Context(), p, res.Token, alicePassword, newPassword, e.meta)
	if err != nil {
		t.Fatal(err)
	}
	if changed.Token == res.Token || changed.Principal.State != identity.StatePartial || changed.Principal.PasswordChangeRequired ||
		changed.Principal.PendingStep != identity.StepMFAEnrolment {
		t.Errorf("after change: %+v", changed.Principal)
	}
	if _, err := e.sessions.Authenticate(t.Context(), res.Token); !errors.Is(err, session.ErrNoSession) {
		t.Error("partial session survived the password change")
	}
	p, err = e.sessions.Authenticate(t.Context(), changed.Token)
	if err != nil || p.PendingStep != identity.StepMFAEnrolment || p.UserID != uid {
		t.Fatalf("new session = %+v, %v", p, err)
	}

	// The first factor completes the sign-in.
	setup, err := e.svc.BeginTOTP(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := e.svc.ConfirmTOTP(t.Context(), p, changed.Token, mfa.TOTPCode(secret, mfa.TOTPStep(e.clock.now())), e.meta)
	if err != nil {
		t.Fatal(err)
	}
	if enrolled.Session == nil || enrolled.Session.Token == changed.Token || len(enrolled.RecoveryCodes) != 10 {
		t.Fatalf("enrolment = %+v", enrolled)
	}
	full, err := e.sessions.Authenticate(t.Context(), enrolled.Session.Token)
	if err != nil || full.State != identity.StateFull || full.PasswordChangeRequired || !full.HasMFA {
		t.Errorf("full session = %+v, %v", full, err)
	}
	if ev := e.audit.last(); ev.Action != audit.ActionMFAEnrol || ev.Details["method"] != "totp" || ev.Details["first"] != "true" {
		t.Errorf("audit event = %+v", ev)
	}

	// The next sign-in waits for the second factor.
	again, err := e.signIn(t, "tom@example.test", newPassword)
	if err != nil || again.Principal.PendingStep != identity.StepMFAVerification {
		t.Errorf("sign-in after change = %+v, %v", again.Principal, err)
	}
}

// TestChangeOwnPasswordRevokesOtherSessions covers the acceptance
// criterion: other sessions of the user end, the caller continues with a
// new token.
func TestChangeOwnPasswordRevokesOtherSessions(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newHasher(fastParams))
	laptop := e.signInFull(t)
	phone := e.signInFull(t)
	p, err := e.sessions.Authenticate(t.Context(), laptop.Token)
	if err != nil {
		t.Fatal(err)
	}
	// An API token ends with the sessions.
	now := time.Now().UTC()
	hash := sha256.Sum256([]byte("a token of alice"))
	tid, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.q.CreateAPIToken(t.Context(), store.CreateAPITokenParams{
		ID: tid, UserID: e.alice, TokenHash: hash[:], Name: "CI", Scope: "read", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	res, err := e.svc.ChangeOwnPassword(t.Context(), p, laptop.Token, alicePassword, newPassword, e.meta)
	if err != nil {
		t.Fatal(err)
	}
	for name, tok := range map[string]string{"laptop (old token)": laptop.Token, "phone": phone.Token} {
		if _, err := e.sessions.Authenticate(t.Context(), tok); !errors.Is(err, session.ErrNoSession) {
			t.Errorf("%s session still valid", name)
		}
	}
	// The caller's session stays full: its second factor was verified.
	if p, err := e.sessions.Authenticate(t.Context(), res.Token); err != nil || p.State != identity.StateFull {
		t.Errorf("new session = %+v, %v", p, err)
	}
	if _, err := e.signIn(t, "alice@example.test", alicePassword); !errors.Is(err, ErrInvalidCredentials) {
		t.Error("old password still accepted")
	}
	if _, err := e.signIn(t, "alice@example.test", newPassword); err != nil {
		t.Errorf("new password rejected: %v", err)
	}

	var found bool
	for _, ev := range e.audit.events() {
		if ev.Action == audit.ActionPasswordChange && ev.Outcome == audit.OutcomeSuccess && ev.ActorID == e.alice {
			found = ev.Details["sessions_revoked"] == "1" && ev.Details["tokens_revoked"] == "1"
		}
	}
	if !found {
		t.Errorf("no password change audit event with one revoked session and token: %+v", e.audit.events())
	}
}

func TestChangeOwnPasswordValidation(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newHasher(fastParams))
	partial, err := e.signIn(t, "alice@example.test", alicePassword)
	if err != nil {
		t.Fatal(err)
	}
	// Before the second factor the password cannot be changed.
	if _, err := e.svc.ChangeOwnPassword(t.Context(), partial.Principal, partial.Token, alicePassword, newPassword, e.meta); !errors.Is(err, ErrWrongStep) {
		t.Errorf("change before the second factor: %v", err)
	}
	res := e.signInFull(t)
	p := res.Principal

	var pe *PolicyError
	if _, err := e.svc.ChangeOwnPassword(t.Context(), p, res.Token, alicePassword, "short", e.meta); !errors.As(err, &pe) {
		t.Errorf("weak password: %v", err)
	}
	if _, err := e.svc.ChangeOwnPassword(t.Context(), p, res.Token, alicePassword, alicePassword, e.meta); !errors.Is(err, ErrSamePassword) {
		t.Errorf("same password: %v", err)
	}
	// Neither check costs an attempt.
	if th := e.throttle(t, e.alice); th.FailedLogins != 0 {
		t.Errorf("failed_logins = %d after policy rejections", th.FailedLogins)
	}
}

// TestWrongCurrentPasswordCountsTowardsLockout covers the acceptance
// criterion: failures of the own password change feed the same lockout as
// sign-in.
func TestWrongCurrentPasswordCountsTowardsLockout(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newHasher(fastParams))
	res := e.signInFull(t)
	p := res.Principal

	for i := range 3 { // MaxFailures = 3
		_, err := e.svc.ChangeOwnPassword(t.Context(), p, res.Token, "a wrong current password", newPassword, e.meta)
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
	}
	th := e.throttle(t, e.alice)
	if th.FailedLogins != 3 || !th.LockedUntil.Valid {
		t.Fatalf("throttle = %+v, want locked after 3 failures", th)
	}
	// Locked: even the right current password is refused, and sign-in too.
	if _, err := e.svc.ChangeOwnPassword(t.Context(), p, res.Token, alicePassword, newPassword, e.meta); !errors.Is(err, ErrAccountLocked) {
		t.Errorf("change while locked: %v", err)
	}
	if _, err := e.signIn(t, "alice@example.test", alicePassword); !errors.Is(err, ErrInvalidCredentials) {
		t.Error("sign-in succeeded while locked")
	}

	// The session idled out during the lockout: sign in again.
	e.clock.advance(time.Hour)
	res = e.signInFull(t)
	if _, err := e.svc.ChangeOwnPassword(t.Context(), res.Principal, res.Token, alicePassword, newPassword, e.meta); err != nil {
		t.Errorf("change after lockout: %v", err)
	}
	if th := e.throttle(t, e.alice); th.FailedLogins != 0 || th.LockedUntil.Valid {
		t.Errorf("throttle after successful change = %+v", th)
	}
}

// TestConcurrentPasswordChangesDoNotDeadlock: password changes revoke and
// create sessions in one transaction while other users sign in. Under
// REPEATABLE READ the gap locks of "DELETE … WHERE user_id" made such
// transactions deadlock (found by the e2e suite); the pool runs at READ
// COMMITTED.
func TestConcurrentPasswordChangesDoNotDeadlock(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newHasher(fastParams))
	const workers, rounds = 8, 4
	emails := make([]string, workers)
	for i := range workers {
		emails[i] = fmt.Sprintf("worker%d@example.test", i)
		if _, err := createUser(t.Context(), e.svc, NewUser{
			Email: emails[i], DisplayName: "Worker", Role: identity.RolePentester, Password: alicePassword,
		}); err != nil {
			t.Fatal(err)
		}
		e.enrol(t, identity.SurfaceInternal, emails[i], alicePassword)
	}

	var wg sync.WaitGroup
	errs := make(chan error, workers*rounds*3)
	for i := range workers {
		wg.Go(func() {
			current, next := alicePassword, newPassword
			for range rounds {
				res, err := e.svc.SignIn(t.Context(), identity.SurfaceInternal, emails[i], current, e.meta)
				if err != nil {
					errs <- fmt.Errorf("sign-in %s: %w", emails[i], err)
					return
				}
				if res, err = e.svc.VerifySecondFactor(t.Context(), res.Principal, res.Token,
					e.assertion(t, res.Principal, res.Token, emails[i]), e.meta); err != nil {
					errs <- fmt.Errorf("second factor %s: %w", emails[i], err)
					return
				}
				// A second session that the change must revoke.
				if _, err := e.svc.SignIn(t.Context(), identity.SurfaceInternal, emails[i], current, e.meta); err != nil {
					errs <- fmt.Errorf("second sign-in %s: %w", emails[i], err)
					return
				}
				if _, err := e.svc.ChangeOwnPassword(t.Context(), res.Principal, res.Token, current, next, e.meta); err != nil {
					errs <- fmt.Errorf("change %s: %w", emails[i], err)
					return
				}
				current, next = next, current
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// TestReauthenticate: a re-authentication needs the password and a second
// factor, not a recovery code. Both failures count towards the
// lockout.
func TestReauthenticate(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newHasher(fastParams))
	ctx := t.Context()
	res := e.signInFull(t)
	e.clock.advance(20 * time.Minute)
	totp := mfa.Proof{Method: mfa.MethodTOTP, Code: "123456"}

	if err := e.svc.Reauthenticate(ctx, res.Principal, res.Token, "wrong password here", totp, e.meta); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("wrong password: %v", err)
	}
	if th := e.throttle(t, e.alice); th.FailedLogins != 1 {
		t.Errorf("failed_logins = %d, want 1", th.FailedLogins)
	}
	// The right password with a wrong factor: refused, and counted.
	if err := e.svc.Reauthenticate(ctx, res.Principal, res.Token, alicePassword, totp, e.meta); !errors.Is(err, ErrInvalidSecondFactor) {
		t.Errorf("wrong second factor: %v", err)
	}
	if th := e.throttle(t, e.alice); th.FailedLogins != 2 {
		t.Errorf("failed_logins = %d after a wrong factor, want 2", th.FailedLogins)
	}
	if ev := e.audit.last(); ev.Action != audit.ActionReauthenticate || ev.Details["reason"] != "second_factor" {
		t.Errorf("audit event = %+v", ev)
	}
	// A recovery code is not a re-authentication; refused without counting.
	recovery := mfa.Proof{Method: mfa.MethodRecoveryCode, Code: e.recovery["alice@example.test"][0]}
	if err := e.svc.Reauthenticate(ctx, res.Principal, res.Token, alicePassword, recovery, e.meta); !errors.Is(err, ErrInvalidSecondFactor) {
		t.Errorf("recovery code: %v", err)
	}
	if th := e.throttle(t, e.alice); th.FailedLogins != 2 {
		t.Errorf("failed_logins = %d after a recovery code, want 2", th.FailedLogins)
	}

	if err := e.svc.Reauthenticate(ctx, res.Principal, res.Token, alicePassword,
		e.assertion(t, res.Principal, res.Token, "alice@example.test"), e.meta); err != nil {
		t.Fatal(err)
	}
	if th := e.throttle(t, e.alice); th.FailedLogins != 0 {
		t.Errorf("failed_logins = %d after success, want 0", th.FailedLogins)
	}
	p, err := e.sessions.Authenticate(ctx, res.Token)
	if err != nil {
		t.Fatal(err)
	}
	if !p.AuthenticatedAt.Equal(e.clock.now()) || !p.MFAVerifiedAt.Equal(e.clock.now()) {
		t.Errorf("authenticated_at = %v, mfa_verified_at = %v, want %v", p.AuthenticatedAt, p.MFAVerifiedAt, e.clock.now())
	}
	if !p.RecentlyAuthenticated(e.clock.now(), 5*time.Minute) {
		t.Error("session not recently authenticated after re-authentication")
	}

	partial := res.Principal
	partial.State = identity.StatePartial
	if err := e.svc.Reauthenticate(ctx, partial, res.Token, alicePassword, totp, e.meta); !errors.Is(err, ErrInvalidCredentials) {
		t.Error("partial session re-authenticated")
	}
}
