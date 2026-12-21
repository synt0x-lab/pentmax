package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/mfa"
	"github.com/synt0x-lab/pentmax/internal/session"
)

// The second-factor flows: verifying the factor while signing
// in, setting up and removing factors, and new recovery codes. The mfa
// package stores and checks the factors; this file adds what belongs to the
// sign-in: the session state, the account lockout and the audit log.

// ErrWrongStep is returned when the session is not at the step an
// operation completes (e.g. verifying a second factor in a full session).
var ErrWrongStep = errors.New("the session is not waiting for this step")

func mfaAccount(p identity.Principal) mfa.Account {
	return mfa.Account{ID: p.UserID, Email: p.Email, DisplayName: p.DisplayName}
}

func tokenHash(token string) ([]byte, error) {
	h, ok := session.HashToken(token)
	if !ok {
		return nil, session.ErrNoSession
	}
	return h, nil
}

// MFAStatus returns the factors of the signed-in user p.
func (s *Service) MFAStatus(ctx context.Context, p identity.Principal) (mfa.Status, error) {
	return s.mfa.Status(ctx, nil, p.UserID)
}

// VerifySecondFactor completes the second-factor step of a partial session.
// A TOTP code, a security key assertion or a recovery code is
// accepted. Every attempt is counted towards the account lockout before it
// is checked, like a password; a failure that locks the account
// also ends the partial session, so further guesses need the password
// again. On success the failure streak ends and the session moves on: to
// the password change if one is required, else to a new, full session (new
// token).
func (s *Service) VerifySecondFactor(ctx context.Context, p identity.Principal, token string, proof mfa.Proof, meta session.Meta) (SignInResult, error) {
	if p.State != identity.StatePartial || p.PendingStep != identity.StepMFAVerification {
		return SignInResult{}, ErrWrongStep
	}
	th, err := tokenHash(token)
	if err != nil {
		return SignInResult{}, err
	}
	locked, err := s.reserveUserAttempt(ctx, p.UserID)
	if err != nil {
		return SignInResult{}, err
	}
	if locked {
		s.recordMFAFailure(ctx, p, meta, proof.Method, "locked")
		return SignInResult{}, ErrAccountLocked
	}
	if err := s.mfa.Verify(ctx, th, mfaAccount(p), proof, true); err != nil {
		if !errors.Is(err, mfa.ErrInvalidProof) {
			return SignInResult{}, err
		}
		s.recordMFAFailure(ctx, p, meta, proof.Method, mfa.ProofReason(err))
		if now, lerr := s.isLocked(ctx, p.UserID); lerr == nil && now {
			// The lockout began with this attempt: the partial session ends.
			_ = s.sessions.Revoke(ctx, token)
		}
		return SignInResult{}, mfa.ErrInvalidProof
	}

	now := s.now().UTC()
	np := p
	np.MFAVerifiedAt = now
	np.PendingStep = identity.NextStep(true, true, p.PasswordChangeRequired)
	newToken := token
	err = s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		q := s.q.WithTx(tx)
		if err := q.RecordSignInSuccess(ctx, store.RecordSignInSuccessParams{
			LastLoginAt: sql.NullTime{Time: now, Valid: true}, ID: p.UserID,
		}); err != nil {
			return fmt.Errorf("recording sign-in: %w", err)
		}
		if np.PendingStep == identity.StepNone {
			// Privilege change: rotate the session ID.
			var err error
			if newToken, err = s.sessions.Replace(ctx, q, token, p.UserID, session.Full(now), meta); err != nil {
				return err
			}
			np.State = identity.StateFull
		} else if err := s.sessions.MarkMFAVerified(ctx, q, token); err != nil {
			return err
		}
		details := map[string]string{"method": string(proof.Method), "pending_step": string(np.PendingStep)}
		if proof.Method == mfa.MethodRecoveryCode {
			n, err := q.CountRecoveryCodes(ctx, p.UserID)
			if err != nil {
				return fmt.Errorf("counting recovery codes: %w", err)
			}
			details["recovery_codes_left"] = fmt.Sprint(n)
		}
		record(audit.Event{
			Action: audit.ActionMFAVerify, Outcome: audit.OutcomeSuccess, ActorID: p.UserID, ClientIP: meta.ClientIP,
			Details: details,
		})
		return nil
	})
	if err != nil {
		return SignInResult{}, err
	}
	if np.State == identity.StateFull {
		np.AuthenticatedAt = now
	}
	return SignInResult{Token: newToken, Principal: np}, nil
}

// reserveUserAttempt counts a second-factor attempt of a signed-in user in
// advance under the row lock, or reports that the account is
// locked.
func (s *Service) reserveUserAttempt(ctx context.Context, userID id.ID) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("beginning transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	q := s.q.WithTx(tx)
	row, err := q.LockUserThrottle(ctx, userID)
	if err != nil {
		return false, fmt.Errorf("reading throttle: %w", err)
	}
	now := s.now().UTC()
	if row.DeactivatedAt.Valid || (row.LockedUntil.Valid && row.LockedUntil.Time.After(now)) {
		return true, nil
	}
	failures := row.FailedLogins + 1
	if err := q.SetSignInThrottle(ctx, store.SetSignInThrottleParams{
		FailedLogins: failures, LockedUntil: s.lockedUntil(now, failures), ID: userID,
	}); err != nil {
		return false, fmt.Errorf("recording attempt: %w", err)
	}
	return false, tx.Commit()
}

func (s *Service) isLocked(ctx context.Context, userID id.ID) (bool, error) {
	row, err := s.q.GetUserThrottle(ctx, userID)
	if err != nil {
		return false, err
	}
	return row.LockedUntil.Valid && row.LockedUntil.Time.After(s.now().UTC()), nil
}

func (s *Service) recordMFAFailure(ctx context.Context, p identity.Principal, meta session.Meta, method mfa.Method, reason string) {
	outcome := audit.OutcomeFailure
	if reason == "locked" {
		outcome = audit.OutcomeDenied
	}
	s.audit.Record(ctx, audit.Event{
		Action: audit.ActionMFAVerify, Outcome: outcome, ActorID: p.UserID, ClientIP: meta.ClientIP,
		Details: map[string]string{"method": validMethod(method), "reason": reason},
	})
}

// validMethod keeps the audit detail to the known method names.
func validMethod(m mfa.Method) string {
	switch m {
	case mfa.MethodTOTP, mfa.MethodWebAuthn, mfa.MethodRecoveryCode:
		return string(m)
	default:
		return "unknown"
	}
}

// BeginAssertion starts a security key verification in the session of
// token: the second factor of a partial session, or the step-up of a full
// one.
func (s *Service) BeginAssertion(ctx context.Context, p identity.Principal, token string) (json.RawMessage, error) {
	th, err := tokenHash(token)
	if err != nil {
		return nil, err
	}
	return s.mfa.BeginAssertion(ctx, th, mfaAccount(p))
}

// canEnrol reports whether p may change factors: a full session (the
// caller checked a recent re-authentication), or a partial one setting up
// its first factor.
func canEnrol(p identity.Principal) bool {
	return p.State == identity.StateFull || (p.State == identity.StatePartial && p.PendingStep == identity.StepMFAEnrolment)
}

// BeginTOTP shows a new TOTP secret to p for confirmation.
func (s *Service) BeginTOTP(ctx context.Context, p identity.Principal) (mfa.TOTPSetup, error) {
	if !canEnrol(p) {
		return mfa.TOTPSetup{}, ErrWrongStep
	}
	return s.mfa.BeginTOTP(ctx, mfaAccount(p))
}

// BeginRegistration starts registering a security key for p.
func (s *Service) BeginRegistration(ctx context.Context, p identity.Principal, token string) (json.RawMessage, error) {
	if !canEnrol(p) {
		return nil, ErrWrongStep
	}
	th, err := tokenHash(token)
	if err != nil {
		return nil, err
	}
	return s.mfa.BeginRegistration(ctx, th, mfaAccount(p))
}

// EnrolResult is a confirmed factor.
type EnrolResult struct {
	// RecoveryCodes is the new set when this was the first factor; shown
	// once.
	RecoveryCodes []string
	// Session is set when the session changed: the first factor completed
	// the sign-in (new, full session).
	Session *SignInResult
	// CredentialID identifies a new security key.
	CredentialID id.ID
}

// ConfirmTOTP confirms the pending TOTP setup of p with a code.
func (s *Service) ConfirmTOTP(ctx context.Context, p identity.Principal, token, code string, meta session.Meta) (EnrolResult, error) {
	return s.enrol(ctx, p, token, meta, mfa.MethodTOTP, func(q *store.Queries) (mfa.Enrolled, error) {
		return s.mfa.ConfirmTOTP(ctx, q, p.UserID, code)
	})
}

// FinishRegistration stores the security key the browser registered.
func (s *Service) FinishRegistration(ctx context.Context, p identity.Principal, token, name string, response []byte, meta session.Meta) (EnrolResult, error) {
	th, err := tokenHash(token)
	if err != nil {
		return EnrolResult{}, err
	}
	return s.enrol(ctx, p, token, meta, mfa.MethodWebAuthn, func(q *store.Queries) (mfa.Enrolled, error) {
		return s.mfa.FinishRegistration(ctx, q, th, mfaAccount(p), name, response)
	})
}

// enrol stores a new factor and, when it is the user's first, creates the
// recovery codes and — in a partial session at the set-up step — completes
// the sign-in with a new, full session: the user just proved possession of
// the factor. All in one transaction with the audit event.
func (s *Service) enrol(ctx context.Context, p identity.Principal, token string, meta session.Meta, method mfa.Method,
	save func(q *store.Queries) (mfa.Enrolled, error),
) (EnrolResult, error) {
	if !canEnrol(p) {
		return EnrolResult{}, ErrWrongStep
	}
	var res EnrolResult
	now := s.now().UTC()
	err := s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		q := s.q.WithTx(tx)
		enrolled, err := save(q)
		if err != nil {
			return err
		}
		res.CredentialID = enrolled.CredentialID
		if enrolled.First {
			if res.RecoveryCodes, err = s.mfa.NewRecoveryCodes(ctx, q, p.UserID); err != nil {
				return err
			}
		}
		if p.State == identity.StatePartial {
			newToken, err := s.sessions.Replace(ctx, q, token, p.UserID, session.Full(now), meta)
			if err != nil {
				return err
			}
			np := p
			np.State, np.HasMFA, np.MFAVerifiedAt, np.PendingStep, np.AuthenticatedAt = identity.StateFull, true, now, identity.StepNone, now
			res.Session = &SignInResult{Token: newToken, Principal: np}
		}
		details := map[string]string{"method": string(method), "first": fmt.Sprint(enrolled.First)}
		if enrolled.Replaced {
			details["replaced"] = "true"
		}
		if !enrolled.CredentialID.IsZero() {
			details["credential_id"] = enrolled.CredentialID.String()
		}
		record(audit.Event{
			Action: audit.ActionMFAEnrol, Outcome: audit.OutcomeSuccess, ActorID: p.UserID, TargetID: p.UserID,
			ClientIP: meta.ClientIP, Details: details,
		})
		return nil
	})
	if err != nil {
		return EnrolResult{}, err
	}
	return res, nil
}

// RemoveTOTP removes the TOTP authenticator of p (full session; the caller
// checked a recent re-authentication). The last factor cannot be removed.
func (s *Service) RemoveTOTP(ctx context.Context, p identity.Principal, meta session.Meta) error {
	return s.removeFactor(ctx, p, meta, map[string]string{"method": string(mfa.MethodTOTP)}, func(q *store.Queries) error {
		return s.mfa.RemoveTOTP(ctx, q, p.UserID)
	})
}

// RemoveCredential removes a security key of p.
func (s *Service) RemoveCredential(ctx context.Context, p identity.Principal, credID id.ID, meta session.Meta) error {
	details := map[string]string{"method": string(mfa.MethodWebAuthn), "credential_id": credID.String()}
	return s.removeFactor(ctx, p, meta, details, func(q *store.Queries) error {
		return s.mfa.RemoveCredential(ctx, q, p.UserID, credID)
	})
}

func (s *Service) removeFactor(ctx context.Context, p identity.Principal, meta session.Meta, details map[string]string, remove func(*store.Queries) error) error {
	if p.State != identity.StateFull {
		return ErrWrongStep
	}
	return s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		if err := remove(s.q.WithTx(tx)); err != nil {
			return err
		}
		record(audit.Event{
			Action: audit.ActionMFARemove, Outcome: audit.OutcomeSuccess, ActorID: p.UserID, TargetID: p.UserID,
			ClientIP: meta.ClientIP, Details: details,
		})
		return nil
	})
}

// NewRecoveryCodes replaces the recovery codes of p (full session; the
// caller checked a recent re-authentication).
func (s *Service) NewRecoveryCodes(ctx context.Context, p identity.Principal, meta session.Meta) ([]string, error) {
	if p.State != identity.StateFull {
		return nil, ErrWrongStep
	}
	var codes []string
	err := s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		var err error
		if codes, err = s.mfa.NewRecoveryCodes(ctx, s.q.WithTx(tx), p.UserID); err != nil {
			return err
		}
		record(audit.Event{
			Action: audit.ActionMFARecoveryCodes, Outcome: audit.OutcomeSuccess, ActorID: p.UserID, TargetID: p.UserID,
			ClientIP: meta.ClientIP, Details: map[string]string{"count": fmt.Sprint(len(codes))},
		})
		return nil
	})
	return codes, err
}
