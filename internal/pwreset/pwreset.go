// Package pwreset is the self-service password reset of
// both surfaces.
//
// Invariants enforced here, not in the callers:
//
//   - A request is answered the same way for every address: Request checks
//     the address's shape, seals it and queues a job, whatever the address.
//     Whether an account exists is decided by the worker, after the answer,
//     so neither the response nor its timing can tell (tested).
//
//   - A link goes to an active account of the request's surface only, at
//     most once per resendInterval, so nobody can flood a mailbox.
//
//   - The token is 32 random bytes in the link's fragment; the database keeps
//     its SHA-256. An account has at most one pending link, which expires
//     (auth.password_reset_ttl), works once, and is dropped by a newer one.
//
//   - A reset sets the password, clears the lockout, ends every session and
//     API token of the account and uses up the link, in one transaction with
//     its audit event. It never touches second factors: signing in still
//     needs one.
//
//   - Every request and every reset is audited; events never hold the token,
//     the link or the address.
package pwreset

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/synt0x-lab/pentmax/internal/apitoken"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/jobs"
	"github.com/synt0x-lab/pentmax/internal/mail"
	"github.com/synt0x-lab/pentmax/internal/session"
)

// JobKind is the job of one request.
const JobKind = "auth.password_reset_request"

const (
	// tokenBytes is the entropy of a reset token.
	tokenBytes = 32
	// resendInterval is the least time between two links to one account.
	resendInterval = 5 * time.Minute
	// requestAttempts bounds the attempts of a request job: it only touches
	// the database.
	requestAttempts = 3
	// sealDomain binds sealed requests to this job kind.
	sealDomain = "pentmax-password-reset-request-v1"
)

// tokenLength is the length of an encoded token.
var tokenLength = base64.RawURLEncoding.EncodedLen(tokenBytes)

var (
	// ErrUnavailable means outbound mail is not configured.
	ErrUnavailable = errors.New("password reset is not available")
	// ErrInvalidEmail means the address is not an e-mail address at all.
	ErrInvalidEmail = errors.New("not an e-mail address")
	// ErrInvalidToken means a link cannot be used, for whatever reason:
	// unknown, expired, used, replaced, of the other surface, or its account
	// deactivated.
	ErrInvalidToken = errors.New("the password reset link is not valid")
)

// Service handles password reset requests and resets.
type Service struct {
	db    *sql.DB
	q     *store.Queries
	audit audit.Auditor
	auth  *auth.Service
	mail  *mail.Service
	ttl   time.Duration
	log   *slog.Logger
	now   func() time.Time
}

// Options are the dependencies of a Service.
type Options struct {
	DB    *sql.DB
	Audit audit.Auditor
	// Auth checks the password policy and hashes the new password.
	Auth *auth.Service
	// Mail sends the links; nil means password reset is not available.
	Mail *mail.Service
	// TTL is auth.password_reset_ttl.
	TTL time.Duration
	Log *slog.Logger
	// Now defaults to time.Now.
	Now func() time.Time
}

// New returns a password reset service.
func New(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	return &Service{
		db: o.DB, q: store.New(o.DB), audit: o.Audit, auth: o.Auth, mail: o.Mail, ttl: o.TTL, log: o.Log, now: o.Now,
	}
}

// Available reports whether password reset is offered (mail is configured).
func (s *Service) Available() bool { return s.mail.Enabled() }

// request is the sealed payload of a request job.
type request struct {
	Email    string `json:"email"`
	Surface  string `json:"surface"`
	ClientIP string `json:"client_ip,omitempty"`
}

// payload is the job payload: the request, sealed, so that the
// address typed into the form does not rest in the jobs table.
type payload struct {
	Sealed string `json:"sealed"`
}

// Request queues a reset request for email on surface. It does the same
// work for every well-formed address; ErrInvalidEmail only for what cannot
// be an address.
func (s *Service) Request(ctx context.Context, surface identity.Surface, email string, meta session.Meta) error {
	if !s.Available() {
		return ErrUnavailable
	}
	normalized, ok := auth.NormalizeEmail(email)
	if !ok {
		return ErrInvalidEmail
	}
	sealed, err := s.mail.Seal(sealDomain, request{Email: normalized, Surface: surface.String(), ClientIP: meta.ClientIP})
	if err != nil {
		return err
	}
	if _, err := jobs.Enqueue(ctx, s.q, JobKind, payload{Sealed: sealed}, jobs.EnqueueOptions{MaxAttempts: requestAttempts}); err != nil {
		return fmt.Errorf("queueing the reset request: %w", err)
	}
	return nil
}

// result is what a finished request job stores: nothing about the address.
type result struct {
	Handled bool `json:"handled"`
}

// HandleRequest is the job handler of JobKind: it sends a link if the
// address belongs to an active account of the surface that has not been
// sent one within resendInterval.
func (s *Service) HandleRequest(ctx context.Context, j jobs.Claimed) (any, error) {
	if !s.Available() {
		return nil, jobs.Permanent(jobs.Coded(mail.CodeDisabled, ErrUnavailable))
	}
	var p payload
	if err := json.Unmarshal(j.Payload, &p); err != nil {
		return nil, jobs.Permanent(jobs.Coded(mail.CodeInvalidPayload, err))
	}
	var r request
	if err := s.mail.Open(sealDomain, p.Sealed, &r); err != nil {
		// Queued before a restart: the user asks again.
		return nil, jobs.Permanent(jobs.Coded(mail.CodeSealed, err))
	}
	surface := identity.SurfaceInternal
	if r.Surface == identity.SurfacePortal.String() {
		surface = identity.SurfacePortal
	}
	token, hash, err := newToken()
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	expires := now.Add(s.ttl)
	err = s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		q := s.q.WithTx(tx)
		event := audit.Event{
			Action: audit.ActionPasswordResetRequest, Source: audit.SourceJob, ClientIP: r.ClientIP,
			Details: map[string]string{"surface": surface.String()},
		}
		u, err := q.GetUserForSignIn(ctx, r.Email)
		if errors.Is(err, sql.ErrNoRows) {
			event.Outcome = audit.OutcomeDenied
			event.Details["reason"] = "unknown_account"
			event.Details["email_sha256"] = auth.EmailDigest(r.Email)
			record(event)
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading account: %w", err)
		}
		event.ActorID, event.TargetID = u.ID, u.ID
		if reason, err := s.refusal(ctx, q, surface, u, now); err != nil {
			return err
		} else if reason != "" {
			event.Outcome = audit.OutcomeDenied
			event.Details["reason"] = reason
			record(event)
			return nil
		}
		if err := q.PutPasswordReset(ctx, store.PutPasswordResetParams{
			UserID: u.ID, TokenHash: hash, Surface: surface.String(), CreatedAt: now, ExpiresAt: expires,
		}); err != nil {
			return fmt.Errorf("storing the reset: %w", err)
		}
		if err := s.mail.EnqueuePasswordReset(ctx, q, surface.String(), u.Email, token, expires); err != nil {
			return err
		}
		event.Outcome = audit.OutcomeSuccess
		event.Details["expires_at"] = expires.Format(time.RFC3339)
		record(event)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result{Handled: true}, nil
}

// refusal returns why no link goes to account u, or "".
func (s *Service) refusal(ctx context.Context, q *store.Queries, surface identity.Surface, u store.GetUserForSignInRow, now time.Time) (string, error) {
	role, okRole := identity.ParseRole(u.Role)
	switch {
	case u.DeactivatedAt.Valid:
		return "deactivated", nil
	case !okRole || !surface.Allows(role):
		return "wrong_surface", nil
	// A portal account without its contact belongs to no client;
	// an account-state check like "deactivated", not an access decision.
	case surface == identity.SurfacePortal && u.HasContact == 0: // nosemgrep: pentmax.go.permission-check-outside-policy
		return "no_client", nil
	case !u.PasswordHash.Valid:
		return "no_password", nil
	}
	last, err := q.GetPasswordResetCreatedAt(ctx, u.ID)
	switch {
	case err == nil && now.Sub(last) < resendInterval:
		return "recently_sent", nil
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return "", fmt.Errorf("reading the pending reset: %w", err)
	}
	return "", nil
}

// Reset sets the password of the account of token on surface: the link is
// used up, the lockout cleared, every session and API token ended.
func (s *Service) Reset(ctx context.Context, surface identity.Surface, token, password string, meta session.Meta) error {
	hash, ok := hashToken(token)
	if !ok {
		s.recordFailure(ctx, surface, meta, "invalid")
		return ErrInvalidToken
	}
	row, err := s.q.GetPasswordResetByToken(ctx, hash)
	if errors.Is(err, sql.ErrNoRows) {
		s.recordFailure(ctx, surface, meta, "invalid")
		return ErrInvalidToken
	}
	if err != nil {
		return fmt.Errorf("reading the reset: %w", err)
	}
	if !s.usable(surface, row.Surface, row.ExpiresAt, row.Role, row.DeactivatedAt, row.HasContact) {
		s.recordFailure(ctx, surface, meta, "invalid")
		return ErrInvalidToken
	}
	// Policy check and hashing before the transaction: hashing is slow. The
	// policy compares the password with the address.
	newHash, err := s.auth.HashNewPassword(ctx, password, row.Email)
	if err != nil {
		return err
	}
	var failed string
	err = s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		q := s.q.WithTx(tx)
		r, err := q.LockPasswordResetByToken(ctx, hash)
		if errors.Is(err, sql.ErrNoRows) {
			failed = "invalid"
			return ErrInvalidToken
		}
		if err != nil {
			return fmt.Errorf("locking the reset: %w", err)
		}
		u, err := q.LockUser(ctx, r.UserID)
		if err != nil {
			return fmt.Errorf("locking the account: %w", err)
		}
		hasContact := row.HasContact
		if r.UserID != row.UserID || !s.usable(surface, r.Surface, r.ExpiresAt, u.Role, u.DeactivatedAt, hasContact) {
			failed = "invalid"
			return ErrInvalidToken
		}
		now := s.now().UTC()
		if err := q.SetPassword(ctx, store.SetPasswordParams{
			PasswordHash:      sql.NullString{String: newHash, Valid: true},
			PasswordChangedAt: sql.NullTime{Time: now, Valid: true},
			ID:                r.UserID,
		}); err != nil {
			return fmt.Errorf("setting the password: %w", err)
		}
		if _, err := q.DeleteUserPasswordResets(ctx, r.UserID); err != nil {
			return fmt.Errorf("using up the reset: %w", err)
		}
		sessions, err := session.RevokeUser(ctx, q, r.UserID)
		if err != nil {
			return err
		}
		tokens, err := apitoken.RevokeUser(ctx, q, r.UserID)
		if err != nil {
			return err
		}
		record(audit.Event{
			Action: audit.ActionPasswordReset, Outcome: audit.OutcomeSuccess, ActorID: r.UserID, TargetID: r.UserID,
			ClientIP: meta.ClientIP, Details: map[string]string{
				"surface": surface.String(), "sessions_revoked": strconv.FormatInt(sessions, 10),
				"tokens_revoked": strconv.FormatInt(tokens, 10),
			},
		})
		return nil
	})
	if failed != "" {
		s.recordFailure(ctx, surface, meta, failed)
	}
	return err
}

// usable reports whether a reset can be used on surface: made for it, not
// expired, its account active and still of that surface.
func (s *Service) usable(surface identity.Surface, made string, expires time.Time, roleName string, deactivated sql.NullTime, hasContact int64) bool {
	role, ok := identity.ParseRole(roleName)
	return made == surface.String() && s.now().Before(expires) && ok && surface.Allows(role) && !deactivated.Valid &&
		(surface != identity.SurfacePortal || hasContact != 0) // nosemgrep: pentmax.go.permission-check-outside-policy
}

// recordFailure records a refused reset best-effort, without the token.
func (s *Service) recordFailure(ctx context.Context, surface identity.Surface, meta session.Meta, reason string) {
	s.audit.Record(ctx, audit.Event{
		Action: audit.ActionPasswordReset, Outcome: audit.OutcomeFailure, ClientIP: meta.ClientIP,
		Details: map[string]string{"surface": surface.String(), "reason": reason},
	})
}

// DeleteExpired removes resets that can no longer be used.
func (s *Service) DeleteExpired(ctx context.Context) (int64, error) {
	n, err := s.q.DeleteExpiredPasswordResets(ctx, s.now().UTC())
	if err != nil {
		return 0, fmt.Errorf("deleting expired password resets: %w", err)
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
				s.log.WarnContext(ctx, "password reset cleanup failed", slog.String("error", err.Error()))
			} else if n > 0 {
				s.log.DebugContext(ctx, "expired password resets deleted", slog.Int64("count", n))
			}
		}
	}
}

func newToken() (string, []byte, error) {
	b := make([]byte, tokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	token := base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(token))
	return token, sum[:], nil
}

// hashToken returns the SHA-256 of a well-formed token.
func hashToken(token string) ([]byte, bool) {
	if len(token) != tokenLength {
		return nil, false
	}
	if _, err := base64.RawURLEncoding.DecodeString(token); err != nil {
		return nil, false
	}
	sum := sha256.Sum256([]byte(token))
	return sum[:], true
}
