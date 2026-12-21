package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/mfa"
	"github.com/synt0x-lab/pentmax/internal/session"
)

// maxEmailLength is the maximum length of an e-mail address (RFC 5321
// path limit minus the angle brackets).
const maxEmailLength = 254

// ErrInvalidCredentials is the only error a failed sign-in reports to the
// caller, whatever the reason (unknown account, wrong password, locked or
// deactivated account, account of the other surface), so that responses do
// not reveal which accounts exist or their state.
var ErrInvalidCredentials = errors.New("invalid credentials")

// ThrottleConfig configures the per-account lockout (config.Auth).
type ThrottleConfig struct {
	MaxFailures int
	Lockout     time.Duration
	LockoutMax  time.Duration
}

// Service implements sign-in and sign-out.
type Service struct {
	db       *sql.DB
	q        *store.Queries
	hasher   *Hasher
	sessions *session.Manager
	throttle ThrottleConfig
	tempTTL  time.Duration
	audit    audit.Auditor
	mfa      *mfa.Service
	log      *slog.Logger
	now      func() time.Time
	// unknownKey keys unknownMAC; random per process.
	unknownKey []byte
}

// Options are the dependencies of a Service.
type Options struct {
	DB       *sql.DB
	Hasher   *Hasher
	Sessions *session.Manager
	Throttle ThrottleConfig
	// TemporaryPasswordTTL is how long a password chosen by someone else
	// (must_change_password) signs in after it was set; 0 means until it is
	// changed (config.Auth).
	TemporaryPasswordTTL time.Duration
	// Audit records sign-ins and password events. State changes (successful
	// sign-in, password change, re-authentication) are recorded in the same
	// transaction; failures best-effort.
	Audit audit.Auditor
	// MFA stores and verifies second factors.
	MFA *mfa.Service
	Log *slog.Logger
	// Now defaults to time.Now.
	Now func() time.Time
}

// NewService returns a sign-in service.
func NewService(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key) // never fails on supported platforms
	return &Service{
		db: o.DB, q: store.New(o.DB), hasher: o.Hasher, sessions: o.Sessions,
		throttle: o.Throttle, tempTTL: o.TemporaryPasswordTTL, audit: o.Audit, mfa: o.MFA, log: o.Log, now: o.Now, unknownKey: key,
	}
}

// SignInResult is a successful sign-in.
type SignInResult struct {
	// Token is the new session token for the cookie.
	Token     string
	Principal identity.Principal
}

// account is the part of the user row the sign-in flow needs.
type account struct {
	id          id.ID
	email       string
	displayName string
	role        identity.Role
	hash        string
	mustChange  bool
	hasMFA      bool
	// changedAt is when the password was set (password_changed_at).
	changedAt sql.NullTime
	// failedBefore and lockedBefore are the throttle state before this
	// attempt was counted (see complete).
	failedBefore uint32
	lockedBefore sql.NullTime
}

// SignIn verifies the credentials of a user of surface and creates a new
// session (a new token: the session ID always changes on sign-in).
//
// Every failure returns ErrInvalidCredentials after a full Argon2id
// verification, real or dummy, so that response content and timing are the
// same for unknown, locked, deactivated and existing accounts.
//
// Throttling: the failed-login counter is incremented *before*
// the password is verified, inside a transaction that locks the account
// row. Parallel guesses against one account are therefore counted one
// after another and cannot overtake the lockout. A correct password resets
// the counter.
func (s *Service) SignIn(ctx context.Context, surface identity.Surface, email, password string, meta session.Meta) (SignInResult, error) {
	normalized, okEmail := NormalizeEmail(email)
	if !okEmail || len(password) > maxPasswordBytes {
		s.hasher.VerifyDummy(ctx, password)
		s.recordFailure(ctx, meta, id.ID{}, "invalid_input", map[string]string{"email_sha256": emailDigest(email)})
		return SignInResult{}, ErrInvalidCredentials
	}

	acct, reason, err := s.reserveAttempt(ctx, normalized)
	if err != nil {
		return SignInResult{}, err
	}
	if reason != "" {
		s.hasher.VerifyDummy(ctx, password)
		details := map[string]string{}
		if acct.id.IsZero() {
			// Unknown account: log only a digest of what was typed, which
			// may be a mistyped password.
			details["email_sha256"] = emailDigest(normalized)
		}
		s.recordFailure(ctx, meta, acct.id, reason, details)
		return SignInResult{}, ErrInvalidCredentials
	}

	ok, rehash, err := s.hasher.Verify(ctx, password, acct.hash)
	if err != nil {
		if errors.Is(err, ErrMalformedHash) {
			s.log.ErrorContext(ctx, "stored password hash is malformed", slog.String("user_id", acct.id.String()))
			s.recordFailure(ctx, meta, acct.id, "malformed_hash", nil)
			return SignInResult{}, ErrInvalidCredentials
		}
		return SignInResult{}, err
	}
	if !ok {
		s.recordFailure(ctx, meta, acct.id, "wrong_password", nil)
		return SignInResult{}, ErrInvalidCredentials
	}
	if s.temporaryExpired(acct) {
		// The right password, but one an administrator chose and nobody
		// changed in time. It fails like a wrong one, after the
		// same verification, and stays counted; the audit event says why.
		s.recordFailure(ctx, meta, acct.id, "temporary_password_expired", nil)
		return SignInResult{}, ErrInvalidCredentials
	}

	var newHash string
	if rehash {
		if newHash, err = s.hasher.Hash(ctx, password); err != nil {
			return SignInResult{}, err
		}
	}

	return s.complete(ctx, surface, acct, newHash, meta)
}

// reserveAttempt locks the throttle state of email, rejects locked
// identifiers, and otherwise counts the attempt as a failure in advance. It
// returns a non-empty reason when the attempt must fail without checking
// the password.
//
// Every path runs the same database work, so that response times do not
// reveal whether an account exists or what state it is in:
//
//  1. read the account row (locking);
//  2. read the throttle row of addresses without an account (locking),
//     also for existing accounts;
//  3. unless the identifier is locked: count the failure in the account
//     row, or in the unknown-address row, and commit.
//
// Deactivated accounts, accounts without a password, accounts with an
// unknown role and portal accounts without a client contact are counted and
// locked like any other account; their reason is reported after the commit.
func (s *Service) reserveAttempt(ctx context.Context, email string) (account, string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return account{}, "", fmt.Errorf("beginning transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	q := s.q.WithTx(tx)
	now := s.now().UTC()

	row, err := q.GetUserForSignIn(ctx, email)
	known := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return account{}, "", fmt.Errorf("reading account: %w", err)
	}
	mac := s.unknownMAC(email)
	unknown, err := q.GetUnknownSignInThrottle(ctx, mac)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return account{}, "", fmt.Errorf("reading sign-in throttle: %w", err)
	}

	if !known {
		if unknown.LockedUntil.Valid && unknown.LockedUntil.Time.After(now) {
			return account{}, "unknown_account", nil
		}
		failures := unknown.FailedLogins + 1
		if err := q.SetUnknownSignInThrottle(ctx, store.SetUnknownSignInThrottleParams{
			EmailMac: mac, FailedLogins: failures, LockedUntil: s.lockedUntil(now, failures), UpdatedAt: now,
		}); err != nil {
			return account{}, "", fmt.Errorf("recording sign-in attempt: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return account{}, "", fmt.Errorf("committing sign-in attempt: %w", err)
		}
		return account{}, "unknown_account", nil
	}

	acct := account{id: row.ID, email: row.Email, displayName: row.DisplayName}
	role, okRole := identity.ParseRole(row.Role)
	var unusable string
	switch {
	case row.DeactivatedAt.Valid:
		unusable = "deactivated"
	case !row.PasswordHash.Valid:
		unusable = "no_password"
	case !okRole:
		unusable = "invalid_role"
	// A portal account belongs to a client through its contact; without one
	// it has no client and nothing to see. An account-state check
	// like "deactivated", not a route or object access decision.
	case identity.SurfacePortal.Allows(role) && row.HasContact == 0: // nosemgrep: pentmax.go.permission-check-outside-policy
		unusable = "no_client"
	}
	if row.LockedUntil.Valid && row.LockedUntil.Time.After(now) {
		if unusable != "" {
			return acct, unusable, nil
		}
		return acct, "locked", nil
	}

	failures := row.FailedLogins + 1
	if err := q.SetSignInThrottle(ctx, store.SetSignInThrottleParams{
		FailedLogins: failures, LockedUntil: s.lockedUntil(now, failures), ID: row.ID,
	}); err != nil {
		return account{}, "", fmt.Errorf("recording sign-in attempt: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return account{}, "", fmt.Errorf("committing sign-in attempt: %w", err)
	}
	if unusable != "" {
		return acct, unusable, nil
	}
	acct.role, acct.hash, acct.mustChange, acct.hasMFA = role, row.PasswordHash.String, row.MustChangePassword, row.HasMfa != 0
	acct.changedAt = row.PasswordChangedAt
	acct.failedBefore, acct.lockedBefore = row.FailedLogins, row.LockedUntil
	return acct, "", nil
}

// temporaryExpired reports whether acct signs in with a password chosen by
// someone else that is older than the configured lifetime. Every path that
// sets such a password records when (password_changed_at); a row without
// that time is treated as expired.
func (s *Service) temporaryExpired(acct account) bool {
	if !acct.mustChange || s.tempTTL <= 0 {
		return false
	}
	return !acct.changedAt.Valid || !s.now().Before(acct.changedAt.Time.Add(s.tempTTL))
}

// uncountAttempt takes back the attempt that reserveAttempt counted for
// acct. Failures counted concurrently in between stay counted.
func (s *Service) uncountAttempt(ctx context.Context, q *store.Queries, acct account, now time.Time) error {
	row, err := q.LockUserThrottle(ctx, acct.id)
	if err != nil {
		return fmt.Errorf("reading throttle: %w", err)
	}
	failures, locked := acct.failedBefore, acct.lockedBefore
	if row.FailedLogins > acct.failedBefore+1 {
		failures = row.FailedLogins - 1
		locked = s.lockedUntil(now, failures)
	}
	if err := q.SetSignInThrottle(ctx, store.SetSignInThrottleParams{FailedLogins: failures, LockedUntil: locked, ID: acct.id}); err != nil {
		return fmt.Errorf("taking back the sign-in attempt: %w", err)
	}
	return nil
}

// lockedUntil returns the lockout end after failures consecutive failures,
// or NULL below the threshold.
func (s *Service) lockedUntil(now time.Time, failures uint32) sql.NullTime {
	if int(failures) < s.throttle.MaxFailures {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: now.Add(s.lockoutFor(failures)), Valid: true}
}

// unknownMAC identifies an address in signin_unknown_attempts: an HMAC with
// a random per-process key, so the table never holds what was typed and
// cannot be brute-forced offline. The input is already
// normalized.
func (s *Service) unknownMAC(email string) []byte {
	mac := hmac.New(sha256.New, s.unknownKey)
	_, _ = mac.Write([]byte(unknownMACDomain))
	_, _ = mac.Write([]byte(email))
	return mac.Sum(nil)
}

// unknownMACDomain separates unknownMAC from any other use of the key.
const unknownMACDomain = "pentmax-signin-unknown-v1\x00"

// unknownRetention is how long the throttle state of an address without an
// account is kept after its last attempt (and after its lockout ended). It
// is far longer than any lockout, so the state behaves like an account's
// for every attack within that window.
const unknownRetention = 24 * time.Hour

// DeleteStaleUnknownAttempts removes throttle rows of addresses without an
// account whose last attempt and lockout are older than unknownRetention.
func (s *Service) DeleteStaleUnknownAttempts(ctx context.Context) (int64, error) {
	now := s.now().UTC()
	n, err := s.q.DeleteStaleUnknownSignInAttempts(ctx, store.DeleteStaleUnknownSignInAttemptsParams{
		Cutoff: now.Add(-unknownRetention), Now: sql.NullTime{Time: now, Valid: true},
	})
	if err != nil {
		return 0, fmt.Errorf("deleting stale sign-in throttle rows: %w", err)
	}
	return n, nil
}

// RunCleanup calls DeleteStaleUnknownAttempts every interval until ctx ends.
func (s *Service) RunCleanup(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n, err := s.DeleteStaleUnknownAttempts(ctx)
			switch {
			case err != nil && ctx.Err() == nil:
				s.log.WarnContext(ctx, "sign-in throttle cleanup failed", slog.String("error", err.Error()))
			case n > 0:
				s.log.DebugContext(ctx, "stale sign-in throttle rows deleted", slog.Int64("count", n))
			}
		}
	}
}

// complete runs after a correct password: it upgrades the hash if needed,
// creates the session and records the sign-in, all in one transaction.
//
// The sign-in state machine: the password alone never yields a
// full session. The partial session waits for the second factor,
// a password change chosen by an administrator, or the set-up of
// a first factor, in that order (identity.NextStep).
//
// While a second factor is pending, the right password neither ends nor
// extends the failure streak: the attempt counted by reserveAttempt is
// taken back, and only the verified factor resets the counter. Otherwise
// knowing the password would reset the lockout before every round of code
// guesses — or, counted, lock the account again after every lockout.
func (s *Service) complete(ctx context.Context, surface identity.Surface, acct account, newHash string, meta session.Meta) (SignInResult, error) {
	now := s.now().UTC()
	step := identity.NextStep(acct.hasMFA, false, acct.mustChange)
	var token string
	wrongSurface := !surface.Allows(acct.role)

	err := s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		q := s.q.WithTx(tx)
		if step != identity.StepMFAVerification || wrongSurface {
			if err := q.RecordSignInSuccess(ctx, store.RecordSignInSuccessParams{
				LastLoginAt: sql.NullTime{Time: now, Valid: true}, ID: acct.id,
			}); err != nil {
				return fmt.Errorf("recording sign-in: %w", err)
			}
		} else if err := s.uncountAttempt(ctx, q, acct, now); err != nil {
			return err
		}
		if newHash != "" {
			if err := q.UpdatePasswordHash(ctx, store.UpdatePasswordHashParams{
				NewHash: sql.NullString{String: newHash, Valid: true},
				ID:      acct.id,
				OldHash: sql.NullString{String: acct.hash, Valid: true},
			}); err != nil {
				return fmt.Errorf("upgrading password hash: %w", err)
			}
		}
		if wrongSurface {
			// Correct password, but the account belongs to the other surface.
			// The counter reset is kept (the password was right); no session.
			record(signInFailure(meta, acct.id, "wrong_surface", map[string]string{"surface": surface.String()}))
			return nil
		}
		var err error
		if token, err = s.sessions.Create(ctx, q, acct.id, session.Partial(time.Time{}), meta); err != nil {
			return err
		}
		record(audit.Event{
			Action: audit.ActionSignIn, Outcome: audit.OutcomeSuccess, ActorID: acct.id, ClientIP: meta.ClientIP,
			Details: map[string]string{
				"surface": surface.String(), "session_state": string(identity.StatePartial), "pending_step": string(step),
			},
		})
		return nil
	})
	if err != nil {
		return SignInResult{}, err
	}
	if wrongSurface {
		return SignInResult{}, ErrInvalidCredentials
	}
	return SignInResult{
		Token: token,
		Principal: identity.Principal{
			UserID: acct.id, Email: acct.email, DisplayName: acct.displayName,
			Role: acct.role, State: identity.StatePartial, AuthenticatedAt: now,
			PasswordChangeRequired: acct.mustChange, HasMFA: acct.hasMFA, PendingStep: step,
		},
	}, nil
}

// SignOut ends the session of token. It is idempotent. The sign-out is
// recorded best-effort: an audit failure must not keep a user signed in.
func (s *Service) SignOut(ctx context.Context, token string, p *identity.Principal, meta session.Meta) error {
	if err := s.sessions.Revoke(ctx, token); err != nil {
		return err
	}
	if p != nil {
		s.audit.Record(ctx, audit.Event{
			Action: audit.ActionSignOut, Outcome: audit.OutcomeSuccess, ActorID: p.UserID, ClientIP: meta.ClientIP,
		})
	}
	return nil
}

// lockoutFor returns the lockout after the given number of consecutive
// failures: Lockout at MaxFailures, doubling per further failure, capped at
// LockoutMax.
func (s *Service) lockoutFor(failures uint32) time.Duration {
	d := s.throttle.Lockout
	for i := s.throttle.MaxFailures; i < int(failures) && d < s.throttle.LockoutMax; i++ {
		d *= 2
	}
	return min(d, s.throttle.LockoutMax)
}

func (s *Service) recordFailure(ctx context.Context, meta session.Meta, actor id.ID, reason string, details map[string]string) {
	s.audit.Record(ctx, signInFailure(meta, actor, reason, details))
}

func signInFailure(meta session.Meta, actor id.ID, reason string, details map[string]string) audit.Event {
	if details == nil {
		details = map[string]string{}
	}
	details["reason"] = reason
	outcome := audit.OutcomeFailure
	if reason == "locked" || reason == "deactivated" || reason == "wrong_surface" || reason == "no_client" ||
		reason == "temporary_password_expired" {
		outcome = audit.OutcomeDenied
	}
	return audit.Event{
		Action: audit.ActionSignIn, Outcome: outcome, ActorID: actor, ClientIP: meta.ClientIP, Details: details,
	}
}

// NormalizeEmail trims and lower-cases an e-mail address and checks its
// basic shape. Full RFC 5322 validation is deliberately not attempted; the
// address is an identifier, verified by use.
func NormalizeEmail(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) < 3 || len(s) > maxEmailLength {
		return "", false
	}
	local, domain, ok := strings.Cut(s, "@")
	if !ok || local == "" || domain == "" || strings.Contains(domain, "@") ||
		strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return "", false
	}
	if strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return "", false
	}
	return s, true
}

// emailDigestKey is a random per-process key for emailDigest.
var emailDigestKey = func() []byte {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return k
}()

// EmailDigest is emailDigest for other packages that record attempts with
// unknown addresses (password reset requests).
func EmailDigest(s string) string { return emailDigest(s) }

// emailDigest identifies an attempted, unknown e-mail address in audit
// records without storing what was typed, which may be a password entered
// into the wrong field. It is an HMAC with a random per-process key: equal
// inputs can be correlated within one server run (credential stuffing), but
// the digest cannot be brute-forced offline from the logs.
func emailDigest(s string) string {
	mac := hmac.New(sha256.New, emailDigestKey)
	_, _ = mac.Write([]byte(strings.ToLower(strings.TrimSpace(s))))
	return hex.EncodeToString(mac.Sum(nil)[:12])
}
