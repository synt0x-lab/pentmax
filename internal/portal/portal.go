// Package portal manages access to the client portal:
// invitations of client contacts, their acceptance, which creates the
// portal account and its contact link, the revocation of portal access, and
// the portal's own reads through the portal query scope.
//
// Invariants enforced here, not in the callers:
//
//   - A portal account exists only while it is linked to its contact:
//     the invitation creates the account and the link in one
//     transaction, and revoking access unlinks the contact and removes the
//     account for good (useradmin.Anonymize) in one transaction.
//
//   - An invitation token is 32 random bytes, shown once; the database keeps
//     its SHA-256. A contact has at most one invitation, which expires
//     (portal.invitation_ttl), is used up by its acceptance, and is dropped
//     when the contact's address changes or its portal access is revoked.
//
//   - Every way an invitation can be unusable — unknown, expired, used,
//     revoked, its contact gone or re-addressed — answers the same
//     ErrInvalidInvitation.
//
//   - Every change is audited in its transaction; events hold
//     identifiers, never the token, the address or the name.
//
// Authorization: the route policies decide who may call which function
// (invitations and revocation: admins; acceptance: anybody with a token;
// reads: portal users). Reads take the caller's PortalScope.
package portal

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/mail"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/session"
	"github.com/synt0x-lab/pentmax/internal/useradmin"
)

const (
	// tokenBytes is the entropy of an invitation token.
	tokenBytes = 32
	// MaxEngagements bounds the portal's engagement list.
	MaxEngagements = 1000
)

// tokenLength is the length of an encoded token.
var tokenLength = base64.RawURLEncoding.EncodedLen(tokenBytes)

var (
	// ErrNotFound means there is no such contact at this client, or the
	// client is outside the caller's scope.
	ErrNotFound = errors.New("contact not found")
	// ErrNoEmail means the contact has no e-mail address to sign in with.
	ErrNoEmail = errors.New("the contact has no e-mail address")
	// ErrPortalAccess means the contact already has a portal account.
	ErrPortalAccess = errors.New("the contact already has portal access")
	// ErrNoPortalAccess means the contact has no portal account to revoke.
	ErrNoPortalAccess = errors.New("the contact has no portal access")
	// ErrEmailTaken means an account with the contact's address exists.
	ErrEmailTaken = errors.New("an account with this e-mail address exists")
	// ErrNoInvitation means the contact has no pending invitation.
	ErrNoInvitation = errors.New("the contact has no pending invitation")
	// ErrInvalidInvitation means an invitation token cannot be used, for
	// whatever reason.
	ErrInvalidInvitation = errors.New("the invitation is not valid")
	// ErrNoClient means a portal user belongs to no client (its contact link
	// is gone); it has nothing to see.
	ErrNoClient = errors.New("the portal user belongs to no client")
	// ErrMailUnavailable means an invitation was to be e-mailed, but outbound
	// mail is not configured.
	ErrMailUnavailable = errors.New("outbound mail is not configured")
)

// Invitation is a new invitation. Token is shown once, and only when the
// invitation was not e-mailed: then it exists only in the message.
type Invitation struct {
	Token     string
	ExpiresAt time.Time
	Emailed   bool
}

// InvitationInfo is what the holder of a token learns about it: the address
// the account will have and the contact's name as the suggested display
// name.
type InvitationInfo struct {
	Email     string
	Name      string
	ExpiresAt time.Time
}

// Engagement is an engagement as the portal shows it: a dedicated, minimal
// view. Notes, team and everything internal stay out.
type Engagement struct {
	ID             id.ID
	Name           string
	State          lifecycle.State
	StateChangedAt *time.Time
}

// Service manages portal access.
type Service struct {
	db       *sql.DB
	q        *store.Queries
	audit    audit.Auditor
	auth     *auth.Service
	sessions *session.Manager
	mail     *mail.Service
	ttl      time.Duration
	log      *slog.Logger
	now      func() time.Time
}

// Options are the dependencies of a Service.
type Options struct {
	DB    *sql.DB
	Audit audit.Auditor
	// Auth checks the password policy and hashes the password of a new
	// account.
	Auth *auth.Service
	// Sessions starts the session of an accepted invitation.
	Sessions *session.Manager
	// Mail e-mails invitations; nil: links are shown only.
	Mail *mail.Service
	// TTL is portal.invitation_ttl.
	TTL time.Duration
	Log *slog.Logger
	// Now defaults to time.Now.
	Now func() time.Time
}

// New returns a portal access service.
func New(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	return &Service{
		db: o.DB, q: store.New(o.DB), audit: o.Audit, auth: o.Auth, sessions: o.Sessions, mail: o.Mail,
		ttl: o.TTL, log: o.Log, now: o.Now,
	}
}

// MailEnabled reports whether invitations can be e-mailed.
func (s *Service) MailEnabled() bool { return s.mail.Enabled() }

// Invite creates an invitation for contact kid of client cid, replacing a
// pending one. The contact needs an e-mail address that no account has yet,
// and no portal access. With send, the link is e-mailed to the contact in
// the same transaction and not returned.
func (s *Service) Invite(ctx context.Context, sc policy.InternalScope, a audit.Actor, cid, kid id.ID, send bool) (Invitation, error) {
	if send && !s.mail.Enabled() {
		return Invitation{}, ErrMailUnavailable
	}
	token, hash, err := newToken()
	if err != nil {
		return Invitation{}, err
	}
	now := s.now().UTC()
	inv := Invitation{Token: token, ExpiresAt: now.Add(s.ttl)}
	var denied string
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		k, err := lockContact(ctx, q, sc, cid, kid)
		if err != nil {
			return err
		}
		switch {
		case !k.Email.Valid:
			denied = "no_email"
			return ErrNoEmail
		case k.UserID.Valid:
			denied = "portal_access"
			return ErrPortalAccess
		}
		if _, err := q.GetUserIDByEmail(ctx, k.Email.String); err == nil {
			denied = "email_taken"
			return ErrEmailTaken
		} else if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("checking accounts: %w", err)
		}
		replaced, err := q.DeletePortalInvitation(ctx, kid)
		if err != nil {
			return fmt.Errorf("replacing invitation: %w", err)
		}
		if err := q.PutPortalInvitation(ctx, store.PutPortalInvitationParams{
			ContactID: kid, TokenHash: hash, Email: k.Email.String, CreatedBy: a.UserID,
			CreatedAt: now, ExpiresAt: inv.ExpiresAt,
		}); err != nil {
			return fmt.Errorf("storing invitation: %w", err)
		}
		delivery := "link"
		if send {
			if err := s.mail.EnqueueInvitation(ctx, q, k.Email.String, token, inv.ExpiresAt); err != nil {
				return err
			}
			delivery = "email"
		}
		record(a.Event(audit.ActionPortalInvite, audit.OutcomeSuccess, kid, map[string]string{
			"client_id": cid.String(), "replaced": fmt.Sprint(replaced > 0), "expires_at": inv.ExpiresAt.Format(time.RFC3339),
			"delivery": delivery,
		}))
		return nil
	})
	if denied != "" {
		s.audit.Record(ctx, a.Event(audit.ActionPortalInvite, audit.OutcomeDenied, kid,
			map[string]string{"client_id": cid.String(), "reason": denied}))
	}
	if err != nil {
		return Invitation{}, err
	}
	if send {
		inv.Token, inv.Emailed = "", true
	}
	return inv, nil
}

// RevokeInvitation deletes the pending invitation of contact kid.
func (s *Service) RevokeInvitation(ctx context.Context, sc policy.InternalScope, a audit.Actor, cid, kid id.ID) error {
	return s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if _, err := lockContact(ctx, q, sc, cid, kid); err != nil {
			return err
		}
		n, err := q.DeletePortalInvitation(ctx, kid)
		if err != nil {
			return fmt.Errorf("deleting invitation: %w", err)
		}
		if n == 0 {
			return ErrNoInvitation
		}
		record(a.Event(audit.ActionPortalInvitationRevoke, audit.OutcomeSuccess, kid, map[string]string{"client_id": cid.String()}))
		return nil
	})
}

// RevokeAccess ends the portal access of contact kid in one transaction:
// the contact is unlinked from its portal account, the account is removed
// for good (deactivated, sessions revoked, second factors deleted,
// anonymized) and a pending invitation is dropped. Afterwards the
// contact and its client can be deleted, and the contact can be invited
// again, which creates a new account.
func (s *Service) RevokeAccess(ctx context.Context, sc policy.InternalScope, a audit.Actor, cid, kid id.ID) error {
	return s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		k, err := lockContact(ctx, q, sc, cid, kid)
		if err != nil {
			return err
		}
		if !k.UserID.Valid {
			return ErrNoPortalAccess
		}
		uid := k.UserID.ID
		u, err := q.LockUser(ctx, uid)
		if err != nil {
			return fmt.Errorf("locking portal account: %w", err)
		}
		// The link exists only for portal accounts; anything else
		// is a broken invariant, not a request to remove an internal account.
		if identity.Role(u.Role) != identity.RoleClient { // nosemgrep: pentmax.go.permission-check-outside-policy
			return fmt.Errorf("contact %s is linked to a non-portal account", kid)
		}
		if n, err := q.UnlinkContactUser(ctx, store.UnlinkContactUserParams{ID: kid, UserID: k.UserID}); err != nil {
			return fmt.Errorf("unlinking contact: %w", err)
		} else if n != 1 {
			return fmt.Errorf("unlinking contact %s: %d rows", kid, n)
		}
		if _, err := q.DeletePortalInvitation(ctx, kid); err != nil {
			return fmt.Errorf("deleting invitation: %w", err)
		}
		removed, err := useradmin.Anonymize(ctx, q, uid, s.now())
		if err != nil {
			return err
		}
		details := removed.Details()
		details["client_id"], details["user_id"] = cid.String(), uid.String()
		record(a.Event(audit.ActionPortalAccessRevoke, audit.OutcomeSuccess, kid, details))
		return nil
	})
}

// Inspect returns what the holder of token needs to accept the invitation.
func (s *Service) Inspect(ctx context.Context, token string) (InvitationInfo, error) {
	hash, ok := hashToken(token)
	if !ok {
		return InvitationInfo{}, ErrInvalidInvitation
	}
	row, err := s.q.GetPortalInvitation(ctx, hash)
	if errors.Is(err, sql.ErrNoRows) {
		return InvitationInfo{}, ErrInvalidInvitation
	}
	if err != nil {
		return InvitationInfo{}, fmt.Errorf("reading invitation: %w", err)
	}
	if !s.usable(row.ExpiresAt, row.Email, row.ContactEmail, row.UserID) {
		return InvitationInfo{}, ErrInvalidInvitation
	}
	return InvitationInfo{Email: row.Email, Name: row.Name, ExpiresAt: row.ExpiresAt}, nil
}

// usable reports whether an invitation can still be accepted: not expired,
// its contact still has the invited address and no portal account.
func (s *Service) usable(expires time.Time, invited string, contact sql.NullString, user id.NullID) bool {
	return s.now().Before(expires) && contact.Valid && contact.String == invited && !user.Valid
}

// Accept uses the invitation of token: it creates the portal account with
// the invited address, password and displayName, links it to the contact,
// deletes the invitation and starts a partial session whose next step is
// the set-up of a first second factor — all in one transaction,
// so that the token works exactly once.
func (s *Service) Accept(ctx context.Context, token, password, displayName string, meta session.Meta) (auth.SignInResult, error) {
	info, err := s.Inspect(ctx, token)
	if err != nil {
		s.recordFailedAccept(ctx, meta, "invalid")
		return auth.SignInResult{}, err
	}
	hash, _ := hashToken(token)
	// Policy check and hashing before the transaction: hashing is slow. The
	// policy compares the password with the address. An invitation
	// creates a portal account by definition: the role of the new
	// account, not an access decision.
	prepared, err := s.auth.PrepareUser(ctx, auth.NewUser{
		Email: info.Email, DisplayName: displayName, Password: password,
		Role: identity.RoleClient, // nosemgrep: pentmax.go.permission-check-outside-policy
	})
	if err != nil {
		return auth.SignInResult{}, err
	}
	uid := prepared.ID()
	var res auth.SignInResult
	var failed string
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		inv, err := q.LockPortalInvitation(ctx, hash)
		if errors.Is(err, sql.ErrNoRows) {
			failed = "invalid"
			return ErrInvalidInvitation
		}
		if err != nil {
			return fmt.Errorf("locking invitation: %w", err)
		}
		k, err := q.LockContactForPortal(ctx, inv.ContactID)
		if err != nil {
			return fmt.Errorf("locking contact: %w", err)
		}
		if !s.usable(inv.ExpiresAt, inv.Email, k.Email, k.UserID) || inv.Email != info.Email {
			failed = "invalid"
			return ErrInvalidInvitation
		}
		if err := auth.InsertUser(ctx, q, prepared); err != nil {
			if errors.Is(err, auth.ErrEmailTaken) {
				failed = "email_taken"
				return ErrEmailTaken
			}
			return err
		}
		if n, err := q.LinkContactUser(ctx, store.LinkContactUserParams{UserID: id.NullID{ID: uid, Valid: true}, ID: k.ID}); err != nil {
			return fmt.Errorf("linking contact: %w", err)
		} else if n != 1 {
			return fmt.Errorf("linking contact %s: %d rows", k.ID, n)
		}
		if _, err := q.DeletePortalInvitation(ctx, k.ID); err != nil {
			return fmt.Errorf("using up invitation: %w", err)
		}
		tok, err := s.sessions.Create(ctx, q, uid, session.Partial(time.Time{}), meta)
		if err != nil {
			return err
		}
		step := identity.NextStep(false, false, false)
		record(audit.Event{
			Action: audit.ActionPortalInvitationAccept, Outcome: audit.OutcomeSuccess, ActorID: uid, TargetID: k.ID,
			ClientIP: meta.ClientIP, Details: map[string]string{"client_id": k.ClientID.String(), "user_id": uid.String()},
		})
		record(audit.Event{
			Action: audit.ActionSignIn, Outcome: audit.OutcomeSuccess, ActorID: uid, ClientIP: meta.ClientIP,
			Details: map[string]string{
				"surface": identity.SurfacePortal.String(), "session_state": string(identity.StatePartial),
				"pending_step": string(step), "via": "invitation",
			},
		})
		// The new account's role (see above), not an access decision.
		res = auth.SignInResult{Token: tok, Principal: identity.Principal{
			UserID: uid, Email: info.Email, DisplayName: prepared.DisplayName(),
			Role:  identity.RoleClient, // nosemgrep: pentmax.go.permission-check-outside-policy
			State: identity.StatePartial, AuthenticatedAt: s.sessions.Now(), PendingStep: step,
		}}
		return nil
	})
	if failed != "" {
		s.recordFailedAccept(ctx, meta, failed)
	}
	if err != nil {
		return auth.SignInResult{}, err
	}
	return res, nil
}

// recordFailedAccept records a refused acceptance best-effort, without the
// token.
func (s *Service) recordFailedAccept(ctx context.Context, meta session.Meta, reason string) {
	s.audit.Record(ctx, audit.Event{
		Action: audit.ActionPortalInvitationAccept, Outcome: audit.OutcomeFailure, ClientIP: meta.ClientIP,
		Details: map[string]string{"reason": reason},
	})
}

// DeleteExpired removes invitations that can no longer be accepted.
func (s *Service) DeleteExpired(ctx context.Context) (int64, error) {
	n, err := s.q.DeleteExpiredPortalInvitations(ctx, s.now().UTC())
	if err != nil {
		return 0, fmt.Errorf("deleting expired invitations: %w", err)
	}
	return n, nil
}

// RunCleanup calls DeleteExpired every interval until ctx ends.
func (s *Service) RunCleanup(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n, err := s.DeleteExpired(ctx); err != nil && ctx.Err() == nil {
				s.log.WarnContext(ctx, "invitation cleanup failed", slog.String("error", err.Error()))
			} else if n > 0 {
				s.log.DebugContext(ctx, "expired invitations deleted", slog.Int64("count", n))
			}
		}
	}
}

// Scope resolves the portal query scope of p from its contact link.
func (s *Service) Scope(ctx context.Context, p identity.Principal) (policy.PortalScope, error) {
	cid, err := s.q.GetPortalClient(ctx, id.NullID{ID: p.UserID, Valid: !p.UserID.IsZero()})
	if errors.Is(err, sql.ErrNoRows) {
		return policy.PortalScope{}, ErrNoClient
	}
	if err != nil {
		return policy.PortalScope{}, fmt.Errorf("reading portal client: %w", err)
	}
	sc, ok := policy.PortalScopeFor(p, cid)
	if !ok {
		return policy.PortalScope{}, ErrNoClient
	}
	return sc, nil
}

// Engagements lists the engagements of the scope's client that the portal
// shows: every state except draft and purged.
func (s *Service) Engagements(ctx context.Context, sc policy.PortalScope) ([]Engagement, error) {
	rows, err := s.q.PortalListEngagements(ctx, store.PortalListEngagementsParams{
		PortalClientID: id.NullID{ID: sc.ClientID(), Valid: true}, Limit: MaxEngagements,
	})
	if err != nil {
		return nil, fmt.Errorf("listing engagements: %w", err)
	}
	out := make([]Engagement, 0, len(rows))
	for _, r := range rows {
		out = append(out, engagement(store.PortalGetEngagementRow(r)))
	}
	return out, nil
}

// Engagement returns one engagement of the scope's client; another
// client's engagement is not found, like a missing one.
func (s *Service) Engagement(ctx context.Context, sc policy.PortalScope, eid id.ID) (Engagement, error) {
	r, err := s.q.PortalGetEngagement(ctx, store.PortalGetEngagementParams{
		ID: eid, PortalClientID: id.NullID{ID: sc.ClientID(), Valid: true},
	})
	if errors.Is(err, sql.ErrNoRows) {
		return Engagement{}, ErrNotFound
	}
	if err != nil {
		return Engagement{}, fmt.Errorf("reading engagement: %w", err)
	}
	return engagement(r), nil
}

func engagement(r store.PortalGetEngagementRow) Engagement {
	e := Engagement{ID: r.ID, Name: r.Name, State: lifecycle.State(r.State)}
	if r.StateChangedAt.Valid {
		at := r.StateChangedAt.Time
		e.StateChangedAt = &at
	}
	return e
}

// lockContact locks client cid within the scope and its contact kid. A
// contact of another client is not found.
func lockContact(ctx context.Context, q *store.Queries, sc policy.InternalScope, cid, kid id.ID) (store.LockContactForPortalRow, error) {
	if _, err := q.LockClient(ctx, cid); errors.Is(err, sql.ErrNoRows) {
		return store.LockContactForPortalRow{}, ErrNotFound
	} else if err != nil {
		return store.LockContactForPortalRow{}, fmt.Errorf("locking client: %w", err)
	}
	if _, err := q.GetClient(ctx, store.GetClientParams{ID: cid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID}); errors.Is(err, sql.ErrNoRows) {
		return store.LockContactForPortalRow{}, ErrNotFound
	} else if err != nil {
		return store.LockContactForPortalRow{}, fmt.Errorf("reading client: %w", err)
	}
	k, err := q.LockContactForPortal(ctx, kid)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && k.ClientID != cid) {
		return store.LockContactForPortalRow{}, ErrNotFound
	}
	if err != nil {
		return store.LockContactForPortalRow{}, fmt.Errorf("locking contact: %w", err)
	}
	return k, nil
}

func (s *Service) inTx(ctx context.Context, fn func(q *store.Queries, record func(audit.Event)) error) error {
	return s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		return fn(s.q.WithTx(tx), record)
	})
}

// newToken returns a random invitation token and its storage hash.
func newToken() (string, []byte, error) {
	b := make([]byte, tokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", nil, fmt.Errorf("generating invitation token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(token))
	return token, sum[:], nil
}

// hashToken returns the storage hash of a well-formed token, or false for
// malformed tokens (rejected without a database query).
func hashToken(token string) ([]byte, bool) {
	if len(token) != tokenLength {
		return nil, false
	}
	if _, err := base64.RawURLEncoding.Strict().DecodeString(token); err != nil {
		return nil, false
	}
	sum := sha256.Sum256([]byte(token))
	return sum[:], true
}
