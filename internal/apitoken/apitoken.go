// Package apitoken manages personal API tokens :
// scoped, expiring credentials with which internal users' scripts and the
// pentmax-cli client call a narrow part of the internal API.
//
//   - A token is "pmx_" followed by 256 random bits in base64url. Only its
//     SHA-256 is stored; the token is shown once, when it is created.
//   - Every token expires; revocation deletes it. Every event that ends all
//     of a user's sessions (password change, password reset, MFA reset,
//     deactivation, role change, removal) deletes the user's tokens too
//     (RevokeUser).
//   - A token authenticates as its user in the state identity.StateToken:
//     the route policies admit it only where they say so
//     (policy.InternalRead, policy.InternalWrite), the query scope is its
//     user's, and it never counts as a recent authentication.
//   - Only admins and pentesters have tokens. Creating one needs a recent
//     re-authentication of a session (the server checks it); a token cannot
//     manage tokens.
package apitoken

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
)

const (
	// Prefix starts every token, so that secret scanners recognize a leaked
	// one (the gitleaks rule pentmax-api-token).
	Prefix = "pmx_"
	// secretBytes is the random part of a token: 256 bits.
	secretBytes = 32
	// Length is the length of a token: the prefix and 43 base64url
	// characters.
	Length = len(Prefix) + (secretBytes*8+5)/6

	// MaxName is the length of a token's name in characters.
	MaxName = 100
	// touchInterval is how often last_used_at is updated at most.
	touchInterval = time.Minute
)

// Errors.
var (
	// ErrInvalidToken: the token is malformed, unknown, expired, revoked,
	// or its user is deactivated or no longer an internal user. Callers
	// answer 401 without saying which.
	ErrInvalidToken = errors.New("apitoken: invalid token")
	// ErrNotFound: no such token of the user, or no such user.
	ErrNotFound = errors.New("apitoken: not found")
	// ErrTooMany: the user has Config.MaxPerUser unexpired tokens.
	ErrTooMany = errors.New("apitoken: too many tokens")
	// ErrNotAllowed: the user may not have tokens (a client, a deactivated
	// or removed account).
	ErrNotAllowed = errors.New("apitoken: not allowed for this user")
)

// FieldError is invalid input: the field and why.
type FieldError struct {
	Field, Reason string
}

func (e *FieldError) Error() string { return "apitoken: invalid " + e.Field + ": " + e.Reason }

// Reasons of FieldError.
const (
	ReasonRequired = "required"
	ReasonTooLong  = "too_long"
	ReasonInvalid  = "invalid"
	ReasonRange    = "out_of_range"
)

// Config is the tokens section of the configuration.
type Config struct {
	// DefaultLifetime is used when a request names none.
	DefaultLifetime time.Duration
	// MaxLifetime is the longest lifetime a token may have.
	MaxLifetime time.Duration
	// MaxPerUser bounds the unexpired tokens of a user.
	MaxPerUser int
}

// DefaultDays and MaxDays are the lifetimes in whole days, as the API takes
// them.
func (c Config) DefaultDays() int { return int(c.DefaultLifetime / (24 * time.Hour)) }

// MaxDays is the longest lifetime in whole days.
func (c Config) MaxDays() int { return int(c.MaxLifetime / (24 * time.Hour)) }

// Token is a token as its owner and admins see it: never the secret.
type Token struct {
	ID        id.ID
	Name      string
	Scope     identity.TokenScope
	CreatedAt time.Time
	ExpiresAt time.Time
	// LastUsedAt is nil for a token that was never used; precise to a
	// minute.
	LastUsedAt *time.Time
}

// Created is a new token with its secret, which exists only in this value.
type Created struct {
	Token
	Secret string
}

// Input is a request for a new token.
type Input struct {
	Name  string
	Scope identity.TokenScope
	// Days is the lifetime in days; 0 is Config.DefaultLifetime.
	Days int
}

// Service manages and checks tokens.
type Service struct {
	db    *sql.DB
	q     *store.Queries
	audit audit.Auditor
	cfg   Config
	now   func() time.Time
	// rand fills the secret (tests); nil is crypto/rand.
	rand func([]byte)
}

// Options are the dependencies of a Service.
type Options struct {
	DB     *sql.DB
	Audit  audit.Auditor
	Config Config
	// Now defaults to time.Now.
	Now func() time.Time
}

// New returns a token service. Configuration validation guarantees a
// sensible Config; New only refuses a missing database or auditor.
func New(o Options) *Service {
	if o.DB == nil || o.Audit == nil {
		panic("apitoken: New needs a database and an auditor")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Service{db: o.DB, q: store.New(o.DB), audit: o.Audit, cfg: o.Config, now: o.Now}
}

// Config returns the service's configuration (lifetimes for the UI).
func (s *Service) Config() Config { return s.cfg }

// Create makes a token for the principal p (a full session of an admin or
// pentester; the caller checked the recent re-authentication).
func (s *Service) Create(ctx context.Context, a audit.Actor, p identity.Principal, in Input) (Created, error) {
	// Defence in depth: the route policy admits only these principals already;
	// tokens exist for internal users only.
	if p.State != identity.StateFull || !identity.SurfaceInternal.Allows(p.Role) || p.UserID.IsZero() { // nosemgrep: pentmax.go.permission-check-outside-policy
		return Created{}, ErrNotAllowed
	}
	if !ValidName(in.Name) {
		reason := ReasonInvalid
		switch n := utf8.RuneCountInString(in.Name); {
		case strings.TrimSpace(in.Name) == "":
			reason = ReasonRequired
		case n > MaxName:
			reason = ReasonTooLong
		}
		return Created{}, &FieldError{Field: "name", Reason: reason}
	}
	if _, ok := identity.ParseTokenScope(string(in.Scope)); !ok {
		return Created{}, &FieldError{Field: "scope", Reason: ReasonInvalid}
	}
	lifetime := s.cfg.DefaultLifetime
	if in.Days != 0 {
		if in.Days < 1 || in.Days > s.cfg.MaxDays() {
			return Created{}, &FieldError{Field: "expires_in_days", Reason: ReasonRange}
		}
		lifetime = time.Duration(in.Days) * 24 * time.Hour
	}

	secret, hash, err := s.generate()
	if err != nil {
		return Created{}, err
	}
	tid, err := id.New()
	if err != nil {
		return Created{}, fmt.Errorf("token id: %w", err)
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	out := Created{
		Token:  Token{ID: tid, Name: in.Name, Scope: in.Scope, CreatedAt: now, ExpiresAt: now.Add(lifetime)},
		Secret: secret,
	}
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		// The lock serializes token creation per user (the limit) and with
		// deactivation and role changes, which lock the same row.
		u, err := q.LockUser(ctx, p.UserID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotAllowed
		}
		if err != nil {
			return fmt.Errorf("locking user: %w", err)
		}
		// Eligibility of the account under its lock, not a permission check of
		// the request: a concurrent demotion or deactivation must win.
		if u.DeactivatedAt.Valid || u.RemovedAt.Valid || !identity.SurfaceInternal.Allows(identity.Role(u.Role)) { // nosemgrep: pentmax.go.permission-check-outside-policy
			return ErrNotAllowed
		}
		n, err := q.CountActiveAPITokens(ctx, store.CountActiveAPITokensParams{UserID: p.UserID, Now: now})
		if err != nil {
			return fmt.Errorf("counting tokens: %w", err)
		}
		if n >= int64(s.cfg.MaxPerUser) {
			return ErrTooMany
		}
		if err := q.CreateAPIToken(ctx, store.CreateAPITokenParams{
			ID: tid, UserID: p.UserID, TokenHash: hash, Name: in.Name, Scope: string(in.Scope),
			CreatedAt: now, ExpiresAt: out.ExpiresAt,
		}); err != nil {
			return fmt.Errorf("storing token: %w", err)
		}
		record(a.Event(audit.ActionTokenCreate, audit.OutcomeSuccess, p.UserID, map[string]string{
			audit.DetailTokenID: tid.String(), "scope": string(in.Scope),
			"expires_at": out.ExpiresAt.Format(time.RFC3339), "lifetime_days": strconv.Itoa(int(lifetime / (24 * time.Hour))),
		}))
		return nil
	})
	if err != nil {
		return Created{}, err
	}
	return out, nil
}

// List returns the unexpired tokens of owner, newest first. An unknown user
// is ErrNotFound.
func (s *Service) List(ctx context.Context, owner id.ID) ([]Token, error) {
	if _, err := s.q.GetUser(ctx, owner); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("reading user: %w", err)
	}
	rows, err := s.q.ListActiveAPITokens(ctx, store.ListActiveAPITokensParams{UserID: owner, Now: s.now().UTC()})
	if err != nil {
		return nil, fmt.Errorf("listing tokens: %w", err)
	}
	out := make([]Token, 0, len(rows))
	for _, r := range rows {
		t := Token{
			ID: r.ID, Name: r.Name, Scope: identity.TokenScope(r.Scope),
			CreatedAt: r.CreatedAt.UTC(), ExpiresAt: r.ExpiresAt.UTC(),
		}
		if r.LastUsedAt.Valid {
			at := r.LastUsedAt.Time.UTC()
			t.LastUsedAt = &at
		}
		out = append(out, t)
	}
	return out, nil
}

// Revoke deletes the token tokenID of owner: by the owner, or by an admin
// for any user. A token of another user is ErrNotFound.
func (s *Service) Revoke(ctx context.Context, a audit.Actor, owner, tokenID id.ID) error {
	return s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		n, err := q.DeleteAPIToken(ctx, store.DeleteAPITokenParams{ID: tokenID, UserID: owner})
		if err != nil {
			return fmt.Errorf("revoking token: %w", err)
		}
		if n == 0 {
			return ErrNotFound
		}
		details := map[string]string{audit.DetailTokenID: tokenID.String()}
		if a.UserID != owner {
			details["by_admin"] = "true"
		}
		record(a.Event(audit.ActionTokenRevoke, audit.OutcomeSuccess, owner, details))
		return nil
	})
}

// Authenticate resolves a token presented in a request to its user's
// principal in state identity.StateToken. Every failure that the caller
// could cause is ErrInvalidToken; other errors are the database's.
func (s *Service) Authenticate(ctx context.Context, token string) (identity.Principal, error) {
	hash, ok := Hash(token)
	if !ok {
		return identity.Principal{}, ErrInvalidToken
	}
	now := s.now().UTC()
	row, err := s.q.GetActiveAPIToken(ctx, store.GetActiveAPITokenParams{TokenHash: hash, Now: now})
	if errors.Is(err, sql.ErrNoRows) {
		return identity.Principal{}, ErrInvalidToken
	}
	if err != nil {
		return identity.Principal{}, fmt.Errorf("looking up token: %w", err)
	}
	role, okRole := identity.ParseRole(row.Role)
	scope, okScope := identity.ParseTokenScope(row.Scope)
	// Whether the stored token still belongs to an internal account (a role
	// change revokes the tokens; this is the second line). What the request
	// may do is decided by the policy package.
	if !okRole || !okScope || !identity.SurfaceInternal.Allows(role) { // nosemgrep: pentmax.go.permission-check-outside-policy
		return identity.Principal{}, ErrInvalidToken
	}
	if !row.LastUsedAt.Valid || now.Sub(row.LastUsedAt.Time) >= touchInterval {
		// Best-effort and coarse: a failed update must not fail the request.
		_ = s.q.TouchAPIToken(ctx, store.TouchAPITokenParams{
			LastUsedAt: sql.NullTime{Time: now.Truncate(touchInterval), Valid: true}, ID: row.ID,
		})
	}
	return identity.Principal{
		UserID: row.UserID, Email: row.Email, DisplayName: row.DisplayName, Role: role,
		State: identity.StateToken, HasMFA: true, TokenID: row.ID, TokenScope: scope,
	}, nil
}

// DeleteExpired removes tokens that can no longer be used.
func (s *Service) DeleteExpired(ctx context.Context) (int64, error) {
	n, err := s.q.DeleteExpiredAPITokens(ctx, s.now().UTC())
	if err != nil {
		return 0, fmt.Errorf("deleting expired tokens: %w", err)
	}
	return n, nil
}

// RunCleanup deletes expired tokens every interval until ctx ends.
func (s *Service) RunCleanup(ctx context.Context, interval time.Duration, log *slog.Logger) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n, err := s.DeleteExpired(ctx)
			switch {
			case err != nil && ctx.Err() == nil:
				log.WarnContext(ctx, "API token cleanup failed", slog.String("error", err.Error()))
			case n > 0:
				log.DebugContext(ctx, "expired API tokens deleted", slog.Int64("count", n))
			}
		}
	}
}

// RevokeUser deletes every token of userID, with q bound to the transaction
// that also ends the user's sessions (session.RevokeUser).
func RevokeUser(ctx context.Context, q *store.Queries, userID id.ID) (int64, error) {
	n, err := q.DeleteUserAPITokens(ctx, userID)
	if err != nil {
		return 0, fmt.Errorf("revoking API tokens: %w", err)
	}
	return n, nil
}

// RevokeAll deletes every API token of every account.
func RevokeAll(ctx context.Context, q *store.Queries) (int64, error) {
	n, err := q.DeleteAllAPITokens(ctx)
	if err != nil {
		return 0, fmt.Errorf("revoking all API tokens: %w", err)
	}
	return n, nil
}

// ValidName checks the name of a token: 1–MaxName characters, trimmed, no
// control or formatting characters.
func ValidName(name string) bool {
	n := utf8.RuneCountInString(name)
	return utf8.ValidString(name) && n >= 1 && n <= MaxName && strings.TrimSpace(name) == name &&
		strings.IndexFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) < 0
}

// Hash returns the stored form of a well-formed token: the SHA-256 of the
// whole token. It reports false for anything that is not a token.
func Hash(token string) ([]byte, bool) {
	if len(token) != Length || subtle.ConstantTimeCompare([]byte(token[:len(Prefix)]), []byte(Prefix)) != 1 {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token[len(Prefix):])
	if err != nil || len(raw) != secretBytes {
		return nil, false
	}
	sum := sha256.Sum256([]byte(token))
	return sum[:], true
}

// generate returns a new token and its hash.
func (s *Service) generate() (string, []byte, error) {
	raw := make([]byte, secretBytes)
	if s.rand != nil {
		s.rand(raw)
	} else if _, err := rand.Read(raw); err != nil {
		return "", nil, fmt.Errorf("generating token: %w", err)
	}
	token := Prefix + base64.RawURLEncoding.EncodeToString(raw)
	hash, ok := Hash(token)
	if !ok {
		return "", nil, errors.New("apitoken: generated token is malformed")
	}
	return token, hash, nil
}

func (s *Service) inTx(ctx context.Context, fn func(q *store.Queries, record func(audit.Event)) error) error {
	return s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		return fn(s.q.WithTx(tx), record)
	})
}
