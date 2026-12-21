package useradmin

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/synt0x-lab/pentmax/internal/apitoken"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/mfa"
	"github.com/synt0x-lab/pentmax/internal/session"
)

// RemovedDisplayName replaces the name of a removed account. Pages that show
// who did something (timeline, findings, comments) show it instead.
const RemovedDisplayName = "Removed user"

var (
	// ErrActive means an account must be deactivated before it is removed:
	// removal is irreversible, deactivation is the reversible step that ends
	// access first.
	ErrActive = errors.New("the account must be deactivated before it is removed")
	// ErrConfirmation means the typed e-mail address does not match the
	// account.
	ErrConfirmation = errors.New("the confirmation does not match the account")
	// ErrOwnsEngagements means the account owns engagements that are not
	// purged; another owner must be chosen first.
	ErrOwnsEngagements = errors.New("the account owns engagements")
	// ErrPortalAccount means a portal account is removed by revoking its
	// portal access at its contact, which unlinks it in the same
	// step.
	ErrPortalAccount = errors.New("portal accounts are removed by revoking their portal access")
)

// Removed counts what an anonymization deleted.
type Removed struct {
	MFA         mfa.Removed
	Sessions    int64
	Tokens      int64
	Assignments int64
}

// Details is the audit detail of a removal: counts only.
func (r Removed) Details() map[string]string {
	return map[string]string{
		"totp": fmt.Sprint(r.MFA.TOTP), "webauthn": fmt.Sprint(r.MFA.WebAuthn),
		"recovery_codes": fmt.Sprint(r.MFA.RecoveryCodes), "sessions_revoked": fmt.Sprint(r.Sessions),
		"tokens_revoked": fmt.Sprint(r.Tokens), "assignments_removed": fmt.Sprint(r.Assignments),
	}
}

// RemovedEmail is the address a removed account keeps: unique (it contains
// the account ID), normalized, and in the reserved .invalid domain (RFC
// 2606), so it never reaches anybody and never matches a typed address.
func RemovedEmail(uid id.ID) string {
	return "removed-" + strings.ToLower(uid.String()) + "@removed.invalid"
}

// Anonymize removes the account uid for good, using q (bound to the
// caller's transaction, which locked the account and records the audit
// event). The row stays, because audit events and authored content refer
// to its ID; its address, name, password, second factors and
// sessions, API tokens and pending password reset links are gone, it is
// deactivated and taken off every engagement team.
// The audit chain is not touched: events hold IDs, never addresses or names.
func Anonymize(ctx context.Context, q *store.Queries, uid id.ID, now time.Time) (Removed, error) {
	var r Removed
	var err error
	if r.MFA, err = mfa.Reset(ctx, q, uid); err != nil {
		return Removed{}, err
	}
	if r.Sessions, err = session.RevokeUser(ctx, q, uid); err != nil {
		return Removed{}, err
	}
	if r.Tokens, err = apitoken.RevokeUser(ctx, q, uid); err != nil {
		return Removed{}, err
	}
	if r.Assignments, err = q.DeleteUserAssignments(ctx, uid); err != nil {
		return Removed{}, fmt.Errorf("removing assignments: %w", err)
	}
	if _, err := q.DeleteUserPasswordResets(ctx, uid); err != nil {
		return Removed{}, fmt.Errorf("dropping password resets: %w", err)
	}
	if err := q.AnonymizeUser(ctx, store.AnonymizeUserParams{
		Email: RemovedEmail(uid), DisplayName: RemovedDisplayName,
		RemovedAt: sql.NullTime{Time: now.UTC(), Valid: true}, ID: uid,
	}); err != nil {
		return Removed{}, fmt.Errorf("anonymizing user: %w", err)
	}
	return r, nil
}

// Remove removes an internal account for good. confirmEmail must
// be the account's current address, typed by the administrator. The
// account must be deactivated and must not own an engagement that is not
// purged; it is taken off every team. Portal accounts are removed by
// revoking their portal access instead (ErrPortalAccount), and an
// administrator cannot remove their own account (they cannot deactivate it
// either). Removal cannot be undone.
func (s *Service) Remove(ctx context.Context, a Actor, uid id.ID, confirmEmail string) (User, error) {
	if uid == a.UserID {
		s.recordDenied(ctx, a, audit.ActionUserRemove, uid, map[string]string{"reason": "self"})
		return User{}, ErrSelf
	}
	confirm, okConfirm := auth.NormalizeEmail(confirmEmail)
	var denied string
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		row, err := s.lockTarget(ctx, q, uid, false)
		if err != nil {
			return err
		}
		switch {
		case !okConfirm || confirm != row.Email:
			denied = "confirmation"
			return ErrConfirmation
		// The account's surface decides how it is removed: a data invariant
		// of the target, not an access decision about the caller.
		case !identity.SurfaceInternal.Allows(identity.Role(row.Role)): // nosemgrep: pentmax.go.permission-check-outside-policy
			denied = "portal_account"
			return ErrPortalAccount
		case !row.DeactivatedAt.Valid:
			denied = "active"
			return ErrActive
		}
		owned, err := q.CountOwnedEngagements(ctx, uid)
		if err != nil {
			return fmt.Errorf("checking owned engagements: %w", err)
		}
		if owned > 0 {
			denied = "owns_engagements"
			return ErrOwnsEngagements
		}
		removed, err := Anonymize(ctx, q, uid, s.now())
		if err != nil {
			return err
		}
		record(s.event(a, audit.ActionUserRemove, audit.OutcomeSuccess, uid, removed.Details()))
		return nil
	})
	if err != nil {
		if denied != "" {
			s.recordDenied(ctx, a, audit.ActionUserRemove, uid, map[string]string{"reason": denied})
		}
		return User{}, err
	}
	return s.Get(ctx, uid)
}
