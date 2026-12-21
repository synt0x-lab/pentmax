// Package useradmin implements user administration:
// creating accounts, changing names and roles, deactivation, passwords set
// by an administrator, and unlocking. It is used by the admin API and by
// `pentmax admin`.
//
// Invariants enforced here, not in the callers:
//   - There is always at least one active admin (last-admin protection,
//     race-free: every change that could remove an admin locks all active
//     admins first).
//   - An administrator cannot deactivate, demote or set the password of
//     their own account; the own password is changed with the current one
//     (auth.Service.ChangeOwnPassword).
//   - Administrators create internal accounts only, and a role change stays
//     within its surface: portal accounts come from client
//     contacts.
//   - Deactivation, role changes, passwords set by an administrator and
//     MFA resets revoke all sessions of the user in the same transaction.
//   - Every change is audited in the same transaction (no change without
//     its record); denied attempts are audited best-effort.
//
// Authorization (who may call these functions) is the caller's job: the
// admin policy and re-authentication on HTTP, container access for the CLI.
package useradmin

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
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

// MaxUsers bounds List. Pentmax targets small teams; a larger
// user base needs pagination first.
const MaxUsers = 1000

var (
	// ErrNotFound means there is no user with this ID or e-mail address.
	ErrNotFound = errors.New("user not found")
	// ErrLastAdmin means the change would leave no active admin.
	ErrLastAdmin = errors.New("the last active admin cannot be deactivated or demoted")
	// ErrSelf means administrators cannot apply this change to their own account.
	ErrSelf = errors.New("this change cannot be applied to your own account")
	// ErrInvalidRole means the role is not admin, pentester or client.
	ErrInvalidRole = errors.New("invalid role")
	// ErrPortalRole means an administrator tried to create a portal (client)
	// account. Portal accounts are created from client contacts by
	// invitation, so that each belongs to a client.
	ErrPortalRole = errors.New("portal accounts are created from client contacts")
	// ErrSurfaceChange means a role change would move an account between the
	// internal application and the portal.
	ErrSurfaceChange = errors.New("a role change cannot move an account between the internal application and the portal")
	// ErrConflict means the user was changed concurrently; retry with fresh data.
	ErrConflict = errors.New("the user was changed concurrently")
	// ErrRemoved means the account was removed for good; nothing
	// about it can change any more.
	ErrRemoved = errors.New("the account was removed")
)

// Actor is who performs an administrative action: the acting admin (zero
// for the CLI), the source and the client address.
type Actor = audit.Actor

// User is an account as administrators see it. It never contains the
// password hash.
type User struct {
	ID                 id.ID
	Email              string
	DisplayName        string
	Role               identity.Role
	HasPassword        bool
	MustChangePassword bool
	FailedLogins       uint32
	// LockedUntil is set while the account is locked by failed sign-ins.
	LockedUntil   *time.Time
	LastLoginAt   *time.Time
	DeactivatedAt *time.Time
	// RemovedAt is set for an account removed for good.
	RemovedAt *time.Time
	CreatedAt time.Time
	// HasMFA: the user has a confirmed second factor.
	HasMFA bool
}

// Active reports whether the account is not deactivated.
func (u User) Active() bool { return u.DeactivatedAt == nil }

// Service administers users.
type Service struct {
	db    *sql.DB
	q     *store.Queries
	auth  *auth.Service
	audit audit.Auditor
	now   func() time.Time
}

// Options are the dependencies of a Service.
type Options struct {
	DB *sql.DB
	// Auth validates and hashes passwords and creates accounts.
	Auth *auth.Service
	// Audit records every change in the change's transaction and denied
	// attempts best-effort.
	Audit audit.Auditor
	// Now defaults to time.Now.
	Now func() time.Time
}

// New returns a user administration service.
func New(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Service{db: o.DB, q: store.New(o.DB), auth: o.Auth, audit: o.Audit, now: o.Now}
}

// List returns all users ordered by e-mail address (at most MaxUsers).
func (s *Service) List(ctx context.Context) ([]User, error) {
	rows, err := s.q.ListUsers(ctx, MaxUsers)
	if err != nil {
		return nil, fmt.Errorf("listing users: %w", err)
	}
	out := make([]User, 0, len(rows))
	now := s.now()
	for _, r := range rows {
		out = append(out, toUser(store.GetUserRow(r), now))
	}
	return out, nil
}

// Get returns one user.
func (s *Service) Get(ctx context.Context, uid id.ID) (User, error) {
	row, err := s.q.GetUser(ctx, uid)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("reading user: %w", err)
	}
	return toUser(row, s.now()), nil
}

// IDByEmail resolves an e-mail address (CLI).
func (s *Service) IDByEmail(ctx context.Context, email string) (id.ID, error) {
	normalized, ok := auth.NormalizeEmail(email)
	if !ok {
		return id.ID{}, auth.ErrInvalidEmail
	}
	uid, err := s.q.GetUserIDByEmail(ctx, normalized)
	if errors.Is(err, sql.ErrNoRows) {
		return id.ID{}, ErrNotFound
	}
	if err != nil {
		return id.ID{}, fmt.Errorf("reading user: %w", err)
	}
	return uid, nil
}

// NewUser describes an account an administrator creates.
type NewUser struct {
	Email       string
	DisplayName string
	Role        identity.Role
	Password    string
	// Temporary: the user must replace the password at the next sign-in.
	// The admin API always sets it (the admin knows the password); the CLI
	// sets it on request.
	Temporary bool
}

// Create creates an internal account (admin or pentester).
func (s *Service) Create(ctx context.Context, a Actor, u NewUser) (User, error) {
	if _, ok := identity.ParseRole(string(u.Role)); !ok {
		return User{}, ErrInvalidRole
	}
	// Portal accounts come from client contacts: a data
	// invariant, not an access decision (the route policy authorized a).
	if !identity.SurfaceInternal.Allows(u.Role) { // nosemgrep: pentmax.go.permission-check-outside-policy
		return User{}, ErrPortalRole
	}
	prepared, err := s.auth.PrepareUser(ctx, auth.NewUser{
		Email: u.Email, DisplayName: u.DisplayName, Role: u.Role, Password: u.Password,
		MustChangePassword: u.Temporary,
	})
	if err != nil {
		return User{}, err
	}
	uid := prepared.ID()
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := auth.InsertUser(ctx, q, prepared); err != nil {
			return err
		}
		record(s.event(a, audit.ActionUserCreate, audit.OutcomeSuccess, uid, map[string]string{
			"role": string(u.Role), "temporary_password": fmt.Sprint(u.Temporary),
		}))
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return s.Get(ctx, uid)
}

// Update describes a profile change; nil fields stay unchanged.
type Update struct {
	DisplayName *string
	Role        *identity.Role
}

// RoleChange reports whether u changes the role of current.
func (u Update) RoleChange(current identity.Role) bool {
	return u.Role != nil && *u.Role != current
}

// Update changes the display name and/or role of a user. A role change
// revokes the user's sessions and is subject to the last-admin protection.
func (s *Service) Update(ctx context.Context, a Actor, uid id.ID, u Update) (User, error) {
	before, err := s.Get(ctx, uid)
	if err != nil {
		return User{}, err
	}
	name := before.DisplayName
	if u.DisplayName != nil {
		if name, err = auth.NormalizeDisplayName(*u.DisplayName); err != nil {
			return User{}, err
		}
	}
	role := before.Role
	if u.Role != nil {
		if _, ok := identity.ParseRole(string(*u.Role)); !ok {
			return User{}, ErrInvalidRole
		}
		role = *u.Role
	}
	roleChange := role != before.Role
	if roleChange && uid == a.UserID {
		s.recordDenied(ctx, a, audit.ActionUserUpdate, uid, map[string]string{"reason": "self"})
		return User{}, ErrSelf
	}
	// Roles change only within a surface: an internal account never becomes
	// a portal account or the other way round. A data invariant
	// of the target, not an access decision about the caller.
	if roleChange && identity.SurfaceInternal.Allows(role) != identity.SurfaceInternal.Allows(before.Role) { // nosemgrep: pentmax.go.permission-check-outside-policy
		s.recordDenied(ctx, a, audit.ActionUserUpdate, uid, map[string]string{"reason": "surface_change"})
		return User{}, ErrSurfaceChange
	}

	details := map[string]string{}
	if name != before.DisplayName {
		details["display_name_changed"] = "true"
	}
	if roleChange {
		details["role_from"], details["role_to"] = string(before.Role), string(role)
	}
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		// Demoting an admin may remove the last one; lock admins first. A data
		// invariant (an active admin must exist), not an access
		// decision: the caller was authorized by the route policy.
		row, err := s.lockTarget(ctx, q, uid, roleChange && before.Role == identity.RoleAdmin) // nosemgrep: pentmax.go.permission-check-outside-policy
		if err != nil {
			return err
		}
		if roleChange && row.Role != string(before.Role) {
			// Changed concurrently since we read it; let the admin retry.
			return ErrConflict
		}
		if err := q.UpdateUserProfile(ctx, store.UpdateUserProfileParams{DisplayName: name, Role: string(role), ID: uid}); err != nil {
			return fmt.Errorf("updating user: %w", err)
		}
		if roleChange {
			// Sessions carry the role implicitly (the session lookup joins
			// users), but a privilege change ends every session anyway
			// (rotation on privilege change).
			if _, err := session.RevokeUser(ctx, q, uid); err != nil {
				return err
			}
			tokens, err := apitoken.RevokeUser(ctx, q, uid)
			if err != nil {
				return err
			}
			details["tokens_revoked"] = fmt.Sprint(tokens)
		}
		record(s.event(a, audit.ActionUserUpdate, audit.OutcomeSuccess, uid, details))
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrLastAdmin) {
			s.recordDenied(ctx, a, audit.ActionUserUpdate, uid, map[string]string{"reason": "last_admin"})
		}
		return User{}, err
	}
	return s.Get(ctx, uid)
}

// Deactivate disables an account and revokes its sessions.
func (s *Service) Deactivate(ctx context.Context, a Actor, uid id.ID) (User, error) {
	if uid == a.UserID {
		s.recordDenied(ctx, a, audit.ActionUserDeactivate, uid, map[string]string{"reason": "self"})
		return User{}, ErrSelf
	}
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		row, err := s.lockTarget(ctx, q, uid, true)
		if err != nil {
			return err
		}
		revoked, tokens := int64(0), int64(0)
		if !row.DeactivatedAt.Valid { // idempotent: already deactivated changes nothing
			if err := q.SetUserDeactivated(ctx, store.SetUserDeactivatedParams{
				DeactivatedAt: sql.NullTime{Time: s.now().UTC(), Valid: true}, ID: uid,
			}); err != nil {
				return fmt.Errorf("deactivating user: %w", err)
			}
			if revoked, err = session.RevokeUser(ctx, q, uid); err != nil {
				return err
			}
			if tokens, err = apitoken.RevokeUser(ctx, q, uid); err != nil {
				return err
			}
			// A pending reset link must not outlive the account's access;
			// the reset checks the state as well.
			if _, err := q.DeleteUserPasswordResets(ctx, uid); err != nil {
				return fmt.Errorf("dropping password resets: %w", err)
			}
		}
		record(s.event(a, audit.ActionUserDeactivate, audit.OutcomeSuccess, uid, map[string]string{
			"sessions_revoked": fmt.Sprint(revoked), "tokens_revoked": fmt.Sprint(tokens),
		}))
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrLastAdmin) {
			s.recordDenied(ctx, a, audit.ActionUserDeactivate, uid, map[string]string{"reason": "last_admin"})
		}
		return User{}, err
	}
	return s.Get(ctx, uid)
}

// Reactivate enables a deactivated account. Sign-in attempts against a
// deactivated account are counted like any others; the
// reactivated user starts without that lockout.
func (s *Service) Reactivate(ctx context.Context, a Actor, uid id.ID) (User, error) {
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if _, err := s.lockTarget(ctx, q, uid, false); err != nil {
			return err
		}
		if err := q.SetUserDeactivated(ctx, store.SetUserDeactivatedParams{ID: uid}); err != nil {
			return fmt.Errorf("reactivating user: %w", err)
		}
		if err := q.UnlockUser(ctx, uid); err != nil {
			return fmt.Errorf("resetting sign-in throttle: %w", err)
		}
		record(s.event(a, audit.ActionUserReactivate, audit.OutcomeSuccess, uid, nil))
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return s.Get(ctx, uid)
}

// SetPassword sets the password of another user, clears the lockout and
// revokes all of the user's sessions. temporary: the user must replace it
// at the next sign-in (always set by the admin API).
func (s *Service) SetPassword(ctx context.Context, a Actor, uid id.ID, password string, temporary bool) (User, error) {
	if uid == a.UserID {
		s.recordDenied(ctx, a, audit.ActionUserSetPassword, uid, map[string]string{"reason": "self"})
		return User{}, ErrSelf
	}
	target, err := s.Get(ctx, uid)
	if err != nil {
		return User{}, err
	}
	// Policy check and hashing before the transaction: hashing is slow.
	hash, err := s.auth.HashNewPassword(ctx, password, target.Email)
	if err != nil {
		return User{}, err
	}
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if _, err := s.lockTarget(ctx, q, uid, false); err != nil {
			return err
		}
		if err := q.SetPassword(ctx, store.SetPasswordParams{
			PasswordHash:       sql.NullString{String: hash, Valid: true},
			PasswordChangedAt:  sql.NullTime{Time: s.now().UTC(), Valid: true},
			MustChangePassword: temporary,
			ID:                 uid,
		}); err != nil {
			return fmt.Errorf("storing password: %w", err)
		}
		revoked, err := session.RevokeUser(ctx, q, uid)
		if err != nil {
			return err
		}
		tokens, err := apitoken.RevokeUser(ctx, q, uid)
		if err != nil {
			return err
		}
		record(s.event(a, audit.ActionUserSetPassword, audit.OutcomeSuccess, uid, map[string]string{
			"temporary": fmt.Sprint(temporary), "sessions_revoked": fmt.Sprint(revoked), "tokens_revoked": fmt.Sprint(tokens),
		}))
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return s.Get(ctx, uid)
}

// ResetMFA deletes every second factor and recovery code of another user
// and revokes all of the user's sessions: at the next sign-in the
// user sets up a new factor. For a lost device without recovery codes. An
// administrator cannot reset their own factors over the API — they manage
// them with a re-authentication; the CLI (no acting user) can reset any
// account, including the only admin's.
func (s *Service) ResetMFA(ctx context.Context, a Actor, uid id.ID) (User, error) {
	if uid == a.UserID {
		s.recordDenied(ctx, a, audit.ActionUserMFAReset, uid, map[string]string{"reason": "self"})
		return User{}, ErrSelf
	}
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if _, err := s.lockTarget(ctx, q, uid, false); err != nil {
			return err
		}
		removed, err := mfa.Reset(ctx, q, uid)
		if err != nil {
			return err
		}
		revoked, err := session.RevokeUser(ctx, q, uid)
		if err != nil {
			return err
		}
		tokens, err := apitoken.RevokeUser(ctx, q, uid)
		if err != nil {
			return err
		}
		record(s.event(a, audit.ActionUserMFAReset, audit.OutcomeSuccess, uid, map[string]string{
			"totp": fmt.Sprint(removed.TOTP), "webauthn": fmt.Sprint(removed.WebAuthn),
			"recovery_codes": fmt.Sprint(removed.RecoveryCodes), "sessions_revoked": fmt.Sprint(revoked),
			"tokens_revoked": fmt.Sprint(tokens),
		}))
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return s.Get(ctx, uid)
}

// Unlock clears the failed sign-in counter and lockout of a user.
func (s *Service) Unlock(ctx context.Context, a Actor, uid id.ID) (User, error) {
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if _, err := s.lockTarget(ctx, q, uid, false); err != nil {
			return err
		}
		if err := q.UnlockUser(ctx, uid); err != nil {
			return fmt.Errorf("unlocking user: %w", err)
		}
		record(s.event(a, audit.ActionUserUnlock, audit.OutcomeSuccess, uid, nil))
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return s.Get(ctx, uid)
}

// lockTarget locks the target row. With adminCheck, it first locks every
// active admin (in id order, so concurrent changes serialize without
// deadlocks) and fails with ErrLastAdmin if the target is the only one.
func (s *Service) lockTarget(ctx context.Context, q *store.Queries, uid id.ID, adminCheck bool) (store.LockUserRow, error) {
	var admins []id.ID
	if adminCheck {
		var err error
		if admins, err = q.LockActiveAdmins(ctx); err != nil {
			return store.LockUserRow{}, fmt.Errorf("locking admins: %w", err)
		}
	}
	row, err := q.LockUser(ctx, uid)
	if errors.Is(err, sql.ErrNoRows) {
		return store.LockUserRow{}, ErrNotFound
	}
	if err != nil {
		return store.LockUserRow{}, fmt.Errorf("locking user: %w", err)
	}
	if row.RemovedAt.Valid {
		return store.LockUserRow{}, ErrRemoved
	}
	// The last-admin invariant inspects the target's role; this is
	// not an access decision about the caller.
	if adminCheck && row.Role == string(identity.RoleAdmin) && !row.DeactivatedAt.Valid && len(admins) <= 1 { // nosemgrep: pentmax.go.permission-check-outside-policy
		return store.LockUserRow{}, ErrLastAdmin
	}
	return row, nil
}

// inTx runs a change and its audit events in one transaction:
// if the audit write fails, the change is rolled back.
func (s *Service) inTx(ctx context.Context, fn func(q *store.Queries, record func(audit.Event)) error) error {
	return s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		return fn(s.q.WithTx(tx), record)
	})
}

// recordDenied writes a denied attempt: an event that is not part of a
// change, recorded best-effort.
func (s *Service) recordDenied(ctx context.Context, a Actor, action string, target id.ID, details map[string]string) {
	s.audit.Record(ctx, s.event(a, action, audit.OutcomeDenied, target, details))
}

func (s *Service) event(a Actor, action, outcome string, target id.ID, details map[string]string) audit.Event {
	return a.Event(action, outcome, target, details)
}

func toUser(r store.GetUserRow, now time.Time) User {
	u := User{
		ID: r.ID, Email: r.Email, DisplayName: r.DisplayName, Role: identity.Role(r.Role),
		HasPassword: r.HasPassword, MustChangePassword: r.MustChangePassword,
		FailedLogins: r.FailedLogins, CreatedAt: r.CreatedAt,
		LastLoginAt: timePtr(r.LastLoginAt), DeactivatedAt: timePtr(r.DeactivatedAt), RemovedAt: timePtr(r.RemovedAt),
		HasMFA: r.HasMfa != 0,
	}
	if r.LockedUntil.Valid && r.LockedUntil.Time.After(now) {
		u.LockedUntil = &r.LockedUntil.Time
	}
	return u
}

func timePtr(t sql.NullTime) *time.Time {
	if !t.Valid {
		return nil
	}
	return &t.Time
}
