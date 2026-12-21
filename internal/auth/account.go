package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"

	"github.com/synt0x-lab/pentmax/internal/apitoken"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/mfa"
	"github.com/synt0x-lab/pentmax/internal/session"
)

// ErrAccountLocked is returned to a signed-in user whose account is locked
// by failed password attempts. Unlike sign-in, the caller already holds a
// session of this account, so the state is not an enumeration oracle.
var ErrAccountLocked = errors.New("account temporarily locked")

// ErrSamePassword is returned when the new password equals the current one.
var ErrSamePassword = errors.New("the new password must differ from the current one")

// ErrInvalidSecondFactor is returned when the password was right but the
// second factor of a re-authentication was not.
var ErrInvalidSecondFactor = errors.New("the second factor could not be verified")

// Reauthenticate verifies the password and a second factor of the
// signed-in user p and marks the session of token as freshly authenticated.
// A recovery code is not accepted: it is for signing
// in after losing a device, not for confirming sensitive actions. Failures
// count towards the account lockout exactly like failed sign-ins; a wrong
// factor after a right password leaves the attempt counted.
func (s *Service) Reauthenticate(ctx context.Context, p identity.Principal, token, password string, proof mfa.Proof, meta session.Meta) error {
	if p.State != identity.StateFull {
		return ErrInvalidCredentials
	}
	if proof.Method == mfa.MethodRecoveryCode {
		// Refused before anything is verified or counted.
		s.audit.Record(ctx, audit.Event{
			Action: audit.ActionReauthenticate, Outcome: audit.OutcomeFailure, ActorID: p.UserID, ClientIP: meta.ClientIP,
			Details: map[string]string{"reason": "second_factor", "method": string(proof.Method), "mfa_reason": "method_not_allowed"},
		})
		return ErrInvalidSecondFactor
	}
	if err := s.verifyCurrentPassword(ctx, p, password, meta, audit.ActionReauthenticate); err != nil {
		return err
	}
	tokenHash, _ := session.HashToken(token)
	if err := s.mfa.Verify(ctx, tokenHash, mfaAccount(p), proof, false); err != nil {
		if errors.Is(err, mfa.ErrInvalidProof) {
			s.audit.Record(ctx, audit.Event{
				Action: audit.ActionReauthenticate, Outcome: audit.OutcomeFailure, ActorID: p.UserID, ClientIP: meta.ClientIP,
				Details: map[string]string{"reason": "second_factor", "method": string(proof.Method), "mfa_reason": mfa.ProofReason(err)},
			})
			return ErrInvalidSecondFactor
		}
		return err
	}
	// The confirmation unlocks sensitive actions, so it is recorded
	// atomically with the session change.
	return s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		q := s.q.WithTx(tx)
		if err := q.ResetSignInThrottle(ctx, p.UserID); err != nil {
			return fmt.Errorf("resetting sign-in throttle: %w", err)
		}
		if err := s.sessions.Reauthenticate(ctx, q, token); err != nil {
			return err
		}
		record(audit.Event{
			Action: audit.ActionReauthenticate, Outcome: audit.OutcomeSuccess, ActorID: p.UserID, ClientIP: meta.ClientIP,
			Details: map[string]string{"method": string(proof.Method)},
		})
		return nil
	})
}

// ChangeOwnPassword replaces the password of the signed-in user p after
// verifying the current one. It revokes every session of the user and
// returns the token of a new session for the caller: other devices are
// signed out. A full session stays full; a partial one (required password
// change) moves on to its next step — full if the second factor was
// verified, the set-up of a first factor otherwise. Wrong current
// passwords count towards the account lockout.
func (s *Service) ChangeOwnPassword(ctx context.Context, p identity.Principal, token, current, next string, meta session.Meta) (SignInResult, error) {
	if p.State == identity.StatePartial && p.PendingStep != identity.StepPasswordChange {
		return SignInResult{}, ErrWrongStep // e.g. before the second factor
	}
	// Policy and "same password" first: they need no secret and must not
	// cost the user an attempt.
	if err := CheckPassword(next, p.Email); err != nil {
		return SignInResult{}, err
	}
	if normalizePassword(next) == normalizePassword(current) {
		return SignInResult{}, ErrSamePassword
	}
	if err := s.verifyCurrentPassword(ctx, p, current, meta, audit.ActionPasswordChange); err != nil {
		return SignInResult{}, err
	}
	hash, err := s.hasher.Hash(ctx, next)
	if err != nil {
		return SignInResult{}, err
	}

	now := s.now().UTC()
	var (
		newToken string
		attrs    session.Attrs
		step     identity.Step
	)
	err = s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		q := s.q.WithTx(tx)
		cur, err := s.sessions.Lock(ctx, q, token)
		if err != nil {
			return err
		}
		if cur.UserID != p.UserID {
			return session.ErrNoSession
		}
		step = identity.NextStep(p.HasMFA, !cur.MFAVerifiedAt.IsZero(), false)
		if step == identity.StepNone {
			attrs = session.Full(cur.MFAVerifiedAt)
		} else {
			attrs = session.Partial(cur.MFAVerifiedAt)
		}
		if err := q.SetPassword(ctx, store.SetPasswordParams{
			PasswordHash:       sql.NullString{String: hash, Valid: true},
			PasswordChangedAt:  sql.NullTime{Time: now, Valid: true},
			MustChangePassword: false,
			ID:                 p.UserID,
		}); err != nil {
			return fmt.Errorf("storing password: %w", err)
		}
		revoked, err := session.RevokeUser(ctx, q, p.UserID)
		if err != nil {
			return err
		}
		// API tokens end with the sessions.
		tokens, err := apitoken.RevokeUser(ctx, q, p.UserID)
		if err != nil {
			return err
		}
		if newToken, err = s.sessions.Create(ctx, q, p.UserID, attrs, meta); err != nil {
			return err
		}
		record(audit.Event{
			Action: audit.ActionPasswordChange, Outcome: audit.OutcomeSuccess, ActorID: p.UserID, ClientIP: meta.ClientIP,
			Details: map[string]string{
				"required":         fmt.Sprint(p.PasswordChangeRequired),
				"sessions_revoked": fmt.Sprint(max(revoked-1, 0)), // the caller's own session is replaced
				"tokens_revoked":   fmt.Sprint(tokens),
			},
		})
		return nil
	})
	if err != nil {
		return SignInResult{}, err
	}
	np := p
	np.State, np.PasswordChangeRequired, np.AuthenticatedAt = attrs.State, false, now
	np.MFAVerifiedAt, np.PendingStep = attrs.MFAVerifiedAt, step
	return SignInResult{Token: newToken, Principal: np}, nil
}

// verifyCurrentPassword checks password for the signed-in user p with the
// same reservation as sign-in: the attempt is counted under the
// row lock before the hash is verified. On success the caller resets the
// counter.
func (s *Service) verifyCurrentPassword(ctx context.Context, p identity.Principal, password string, meta session.Meta, action string) error {
	if len(password) > maxPasswordBytes {
		s.hasher.VerifyDummy(ctx, password)
		s.recordAccountFailure(ctx, meta, p, action, "invalid_input")
		return ErrInvalidCredentials
	}
	acct, reason, err := s.reserveAttempt(ctx, p.Email)
	if err != nil {
		return err
	}
	if reason == "" && acct.id != p.UserID {
		reason = "account_mismatch" // e-mail reassigned; fail closed
	}
	if reason != "" {
		s.hasher.VerifyDummy(ctx, password)
		s.recordAccountFailure(ctx, meta, p, action, reason)
		if reason == "locked" {
			return ErrAccountLocked
		}
		return ErrInvalidCredentials
	}
	ok, _, err := s.hasher.Verify(ctx, password, acct.hash)
	if err != nil {
		if errors.Is(err, ErrMalformedHash) {
			s.log.ErrorContext(ctx, "stored password hash is malformed", slog.String("user_id", acct.id.String()))
			s.recordAccountFailure(ctx, meta, p, action, "malformed_hash")
			return ErrInvalidCredentials
		}
		return err
	}
	if !ok {
		s.recordAccountFailure(ctx, meta, p, action, "wrong_password")
		return ErrInvalidCredentials
	}
	return nil
}

func (s *Service) recordAccountFailure(ctx context.Context, meta session.Meta, p identity.Principal, action, reason string) {
	outcome := audit.OutcomeFailure
	if reason == "locked" {
		outcome = audit.OutcomeDenied
	}
	s.audit.Record(ctx, audit.Event{
		Action: action, Outcome: outcome, ActorID: p.UserID, ClientIP: meta.ClientIP,
		Details: map[string]string{"reason": reason},
	})
}
