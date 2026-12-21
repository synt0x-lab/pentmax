// Package session implements server-side browser sessions.
//
// A session token is 32 random bytes, sent to the browser only in the
// session cookie. The database stores the token's SHA-256, so read access to
// the sessions table does not allow session hijacking. Sessions are rows
// with a user_id, so all sessions of a user can be revoked with one
// statement.
package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
)

const (
	// CookieName uses the __Host- prefix: the browser accepts it only with
	// Secure, Path=/ and no Domain, so it cannot be set or overwritten by a
	// sibling subdomain or over plain HTTP.
	CookieName = "__Host-pentmax_session"

	// PartialLifetime bounds a partially authenticated session: verifying
	// the second factor, a required password change, or setting up the
	// first factor (which may mean installing an authenticator app).
	PartialLifetime = 10 * time.Minute

	// touchInterval: last_seen_at is written at most this often, so that
	// not every request causes a write.
	touchInterval = time.Minute

	tokenBytes = 32
	// maxUserAgent is the stored length of the User-Agent header.
	maxUserAgent = 255
)

// tokenLength is the length of an encoded token.
var tokenLength = base64.RawURLEncoding.EncodedLen(tokenBytes)

// ErrNoSession is returned when a token is missing, malformed, unknown,
// expired, idle for too long, or belongs to a deactivated user. Callers
// cannot and should not distinguish these cases.
var ErrNoSession = errors.New("no valid session")

// Config holds the session lifetimes (config.Session).
type Config struct {
	IdleTimeout     time.Duration
	AbsoluteTimeout time.Duration
}

// Meta describes the client that created a session.
type Meta struct {
	ClientIP  string
	UserAgent string
}

// Manager creates, validates and revokes sessions.
type Manager struct {
	db  *sql.DB
	q   *store.Queries
	cfg Config
	now func() time.Time
}

// NewManager returns a manager using pool. now may be nil (time.Now).
func NewManager(pool *sql.DB, cfg Config, now func() time.Time) *Manager {
	if now == nil {
		now = time.Now
	}
	return &Manager{db: pool, q: store.New(pool), cfg: cfg, now: now}
}

// Now returns the manager's current time (UTC).
func (m *Manager) Now() time.Time {
	return m.now().UTC()
}

// Attrs describe a new session.
type Attrs struct {
	State identity.SessionState
	// MFAVerifiedAt is when the second factor was verified; required for a
	// full session, zero for a partial one that has not verified
	// it yet.
	MFAVerifiedAt time.Time
}

// Full returns the attributes of a full session whose second factor was
// verified at mfaAt.
func Full(mfaAt time.Time) Attrs {
	return Attrs{State: identity.StateFull, MFAVerifiedAt: mfaAt}
}

// Partial returns the attributes of a partial session; mfaAt is zero
// unless the second factor was already verified.
func Partial(mfaAt time.Time) Attrs {
	return Attrs{State: identity.StatePartial, MFAVerifiedAt: mfaAt}
}

// ErrFullWithoutMFA refuses to create a full session without a verified
// second factor.
var ErrFullWithoutMFA = errors.New("session: a full session needs a verified second factor")

// Create stores a new session for userID and returns its token. q may be
// bound to a transaction, so that the session is created together with
// other changes (e.g. resetting the failed-login counter).
func (m *Manager) Create(ctx context.Context, q *store.Queries, userID id.ID, a Attrs, meta Meta) (string, error) {
	now := m.Now()
	expires := now.Add(m.cfg.AbsoluteTimeout)
	switch a.State {
	case identity.StateFull:
		if a.MFAVerifiedAt.IsZero() {
			return "", ErrFullWithoutMFA
		}
	case identity.StatePartial:
		expires = now.Add(PartialLifetime)
	default:
		return "", fmt.Errorf("unknown session state %q", a.State)
	}
	var mfaAt sql.NullTime
	if !a.MFAVerifiedAt.IsZero() {
		mfaAt = sql.NullTime{Time: a.MFAVerifiedAt.UTC(), Valid: true}
	}

	token, hash := newToken()
	err := q.CreateSession(ctx, store.CreateSessionParams{
		TokenHash:       hash,
		UserID:          userID,
		State:           string(a.State),
		CreatedAt:       now,
		AuthenticatedAt: now,
		MfaVerifiedAt:   mfaAt,
		LastSeenAt:      now,
		ExpiresAt:       expires,
		ClientIp:        meta.ClientIP,
		UserAgent:       truncateUserAgent(meta.UserAgent),
	})
	if err != nil {
		return "", fmt.Errorf("creating session: %w", err)
	}
	return token, nil
}

// Authenticate returns the principal of a valid session token. It refreshes
// the idle timer at most once per touchInterval.
func (m *Manager) Authenticate(ctx context.Context, token string) (identity.Principal, error) {
	hash, ok := hashToken(token)
	if !ok {
		return identity.Principal{}, ErrNoSession
	}
	now := m.Now()
	row, err := m.q.GetActiveSession(ctx, store.GetActiveSessionParams{
		TokenHash:  hash,
		Now:        now,
		IdleCutoff: now.Add(-m.cfg.IdleTimeout),
	})
	if errors.Is(err, sql.ErrNoRows) {
		return identity.Principal{}, ErrNoSession
	}
	if err != nil {
		return identity.Principal{}, fmt.Errorf("reading session: %w", err)
	}

	role, okRole := identity.ParseRole(row.Role)
	state := identity.SessionState(row.State)
	if !okRole || (state != identity.StateFull && state != identity.StatePartial) {
		// Prevented by CHECK constraints; fail closed if they were bypassed.
		return identity.Principal{}, ErrNoSession
	}
	// A full session has nothing pending, a partial one has a step left.
	// Anything else — a full session of a user without a second
	// factor, a partial one whose step was completed elsewhere — is not
	// trusted: the user signs in again.
	step := identity.NextStep(row.HasMfa != 0, row.MfaVerifiedAt.Valid, row.MustChangePassword)
	if (state == identity.StateFull) != (step == identity.StepNone) {
		return identity.Principal{}, ErrNoSession
	}

	if now.Sub(row.LastSeenAt) >= touchInterval {
		if err := m.q.TouchSession(ctx, store.TouchSessionParams{LastSeenAt: now, TokenHash: hash}); err != nil {
			return identity.Principal{}, fmt.Errorf("updating session activity: %w", err)
		}
	}

	return identity.Principal{
		UserID:                 row.UserID,
		Email:                  row.Email,
		DisplayName:            row.DisplayName,
		Role:                   role,
		State:                  state,
		AuthenticatedAt:        row.AuthenticatedAt,
		PasswordChangeRequired: row.MustChangePassword,
		HasMFA:                 row.HasMfa != 0,
		MFAVerifiedAt:          nullTime(row.MfaVerifiedAt),
		PendingStep:            step,
	}, nil
}

func nullTime(t sql.NullTime) time.Time {
	if !t.Valid {
		return time.Time{}
	}
	return t.Time.UTC()
}

// HashToken returns the storage hash of a well-formed token, the key of
// state kept per session (e.g. a pending WebAuthn ceremony).
func HashToken(token string) ([]byte, bool) {
	return hashToken(token)
}

// Locked is a session row locked for an update.
type Locked struct {
	UserID        id.ID
	State         identity.SessionState
	MFAVerifiedAt time.Time
}

// Lock locks the session of token in q's transaction. It returns
// ErrNoSession when it does not exist.
func (m *Manager) Lock(ctx context.Context, q *store.Queries, token string) (Locked, error) {
	hash, ok := hashToken(token)
	if !ok {
		return Locked{}, ErrNoSession
	}
	row, err := q.GetSessionForUpdate(ctx, hash)
	if errors.Is(err, sql.ErrNoRows) {
		return Locked{}, ErrNoSession
	}
	if err != nil {
		return Locked{}, fmt.Errorf("locking session: %w", err)
	}
	return Locked{UserID: row.UserID, State: identity.SessionState(row.State), MFAVerifiedAt: nullTime(row.MfaVerifiedAt)}, nil
}

// MarkMFAVerified records in a partial session that its second factor was
// verified now, while a further step (password change) is pending.
func (m *Manager) MarkMFAVerified(ctx context.Context, q *store.Queries, token string) error {
	hash, ok := hashToken(token)
	if !ok {
		return ErrNoSession
	}
	n, err := q.SetSessionMFAVerified(ctx, store.SetSessionMFAVerifiedParams{
		MfaVerifiedAt: sql.NullTime{Time: m.Now(), Valid: true}, TokenHash: hash,
	})
	if err != nil {
		return fmt.Errorf("recording second factor: %w", err)
	}
	if n != 1 {
		return ErrNoSession
	}
	return nil
}

// Reauthenticate records that the user of the full session token proved
// their identity again now with password and second factor, using q (bound to the caller's transaction, which also records
// the audit event). The token is not rotated: the privilege level of the
// session does not change, only how recently it was confirmed.
func (m *Manager) Reauthenticate(ctx context.Context, q *store.Queries, token string) error {
	hash, ok := hashToken(token)
	if !ok {
		return ErrNoSession
	}
	now := m.Now()
	n, err := q.SetSessionAuthenticated(ctx, store.SetSessionAuthenticatedParams{
		AuthenticatedAt: now, MfaVerifiedAt: sql.NullTime{Time: now, Valid: true}, TokenHash: hash,
	})
	if err != nil {
		return fmt.Errorf("recording re-authentication: %w", err)
	}
	if n != 1 {
		return ErrNoSession
	}
	return nil
}

// Replace deletes the session of token and creates a new one for userID
// with attributes a, using q (bound to the caller's transaction). It
// returns the new token. Used when the session's privileges change, e.g. a
// partial session becomes full after its last step (session ID rotation).
func (m *Manager) Replace(ctx context.Context, q *store.Queries, token string, userID id.ID, a Attrs, meta Meta) (string, error) {
	hash, ok := hashToken(token)
	if !ok {
		return "", ErrNoSession
	}
	n, err := q.DeleteSession(ctx, hash)
	if err != nil {
		return "", fmt.Errorf("deleting session: %w", err)
	}
	if n != 1 {
		return "", ErrNoSession // revoked or used concurrently
	}
	return m.Create(ctx, q, userID, a, meta)
}

// Revoke deletes the session of token. Unknown or malformed tokens are not
// an error (logout is idempotent).
func (m *Manager) Revoke(ctx context.Context, token string) error {
	hash, ok := hashToken(token)
	if !ok {
		return nil
	}
	if _, err := m.q.DeleteSession(ctx, hash); err != nil {
		return fmt.Errorf("deleting session: %w", err)
	}
	return nil
}

// RevokeUser deletes every session of userID (password change by an
// administrator, deactivation, role change). q may be bound to the
// transaction that makes the change.
func RevokeUser(ctx context.Context, q *store.Queries, userID id.ID) (int64, error) {
	n, err := q.DeleteUserSessions(ctx, userID)
	if err != nil {
		return 0, fmt.Errorf("revoking sessions: %w", err)
	}
	return n, nil
}

// RevokeAll deletes every session of every account: the operator's
// emergency stop after a suspected compromise. Everyone signs in
// again.
func RevokeAll(ctx context.Context, q *store.Queries) (int64, error) {
	n, err := q.DeleteAllSessions(ctx)
	if err != nil {
		return 0, fmt.Errorf("revoking all sessions: %w", err)
	}
	return n, nil
}

// DeleteExpired removes sessions that can no longer be used.
func (m *Manager) DeleteExpired(ctx context.Context) (int64, error) {
	now := m.Now()
	n, err := m.q.DeleteExpiredSessions(ctx, store.DeleteExpiredSessionsParams{
		Now:        now,
		IdleCutoff: now.Add(-m.cfg.IdleTimeout),
	})
	if err != nil {
		return 0, fmt.Errorf("deleting expired sessions: %w", err)
	}
	return n, nil
}

// RunCleanup deletes expired sessions every interval until ctx ends.
func (m *Manager) RunCleanup(ctx context.Context, interval time.Duration, log *slog.Logger) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n, err := m.DeleteExpired(ctx)
			switch {
			case err != nil && ctx.Err() == nil:
				log.WarnContext(ctx, "session cleanup failed", slog.String("error", err.Error()))
			case n > 0:
				log.DebugContext(ctx, "expired sessions deleted", slog.Int64("count", n))
			}
		}
	}
}

// TokenFromRequest returns the session token from the request cookie, or "".
func TokenFromRequest(r *http.Request) string {
	c, err := r.Cookie(CookieName)
	if err != nil {
		return ""
	}
	return c.Value
}

// SetCookie sends the session cookie. It has no Expires/Max-Age (a browser
// session cookie); lifetimes are enforced by the server.
func SetCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    token,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearCookie tells the browser to delete the session cookie.
func ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// newToken returns a random token and its storage hash.
func newToken() (string, []byte) {
	b := make([]byte, tokenBytes)
	_, _ = rand.Read(b) // never fails on supported platforms
	token := base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(token))
	return token, sum[:]
}

// hashToken returns the storage hash of a client-supplied token, or false
// for malformed tokens (rejected without a database query).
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

// truncateUserAgent shortens s to at most maxUserAgent bytes without
// splitting a UTF-8 sequence, and replaces invalid UTF-8.
func truncateUserAgent(s string) string {
	s = strings.ToValidUTF8(s, "�")
	if len(s) <= maxUserAgent {
		return s
	}
	s = s[:maxUserAgent]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
