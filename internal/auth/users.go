package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/go-sql-driver/mysql"

	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
)

// maxDisplayName is the length limit of display names (characters).
const maxDisplayName = 200

// mysqlDuplicateEntry is ER_DUP_ENTRY.
const mysqlDuplicateEntry = 1062

// ErrEmailTaken is returned when an account with the e-mail address exists.
var ErrEmailTaken = errors.New("e-mail address already in use")

// NewUser describes an account to create.
type NewUser struct {
	Email       string
	DisplayName string
	Role        identity.Role
	// Password is checked against the policy and stored as an Argon2id hash.
	Password string
	// MustChangePassword: the password was chosen by someone else (an
	// administrator); the user must replace it at the next sign-in.
	MustChangePassword bool
}

// ErrInvalidDisplayName is returned for empty or overlong display names or
// names with control characters.
var ErrInvalidDisplayName = fmt.Errorf("display name must be 1–%d characters without control characters", maxDisplayName)

// ErrInvalidEmail is returned for addresses NormalizeEmail rejects.
var ErrInvalidEmail = errors.New("invalid e-mail address")

// NormalizeDisplayName trims a display name and checks its length and
// characters.
func NormalizeDisplayName(s string) (string, error) {
	name := strings.TrimSpace(s)
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > maxDisplayName ||
		strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return "", ErrInvalidDisplayName
	}
	return name, nil
}

// HashNewPassword checks password against the policy for the account with
// email and returns its Argon2id hash. Hashing is slow, so callers do it
// before they open a transaction.
func (s *Service) HashNewPassword(ctx context.Context, password, email string) (string, error) {
	if err := CheckPassword(password, email); err != nil {
		return "", err
	}
	return s.hasher.Hash(ctx, password)
}

// PreparedUser is a validated account with its password already hashed,
// ready to be inserted inside a transaction.
type PreparedUser struct {
	params store.CreateUserParams
}

// ID is the identifier the account will have.
func (p PreparedUser) ID() id.ID { return p.params.ID }

// DisplayName is the normalized display name the account will have.
func (p PreparedUser) DisplayName() string { return p.params.DisplayName }

// PrepareUser validates u, hashes its password and assigns an ID. Hashing is
// slow, so it happens before the caller opens a transaction.
func (s *Service) PrepareUser(ctx context.Context, u NewUser) (PreparedUser, error) {
	email, ok := NormalizeEmail(u.Email)
	if !ok {
		return PreparedUser{}, ErrInvalidEmail
	}
	name, err := NormalizeDisplayName(u.DisplayName)
	if err != nil {
		return PreparedUser{}, err
	}
	if _, ok := identity.ParseRole(string(u.Role)); !ok {
		return PreparedUser{}, fmt.Errorf("invalid role %q", u.Role)
	}
	hash, err := s.HashNewPassword(ctx, u.Password, email)
	if err != nil {
		return PreparedUser{}, err
	}
	uid, err := id.New()
	if err != nil {
		return PreparedUser{}, err
	}
	return PreparedUser{params: store.CreateUserParams{
		ID:                 uid,
		Email:              email,
		DisplayName:        name,
		Role:               string(u.Role),
		PasswordHash:       sql.NullString{String: hash, Valid: true},
		PasswordChangedAt:  sql.NullTime{Time: s.now().UTC(), Valid: true},
		MustChangePassword: u.MustChangePassword,
	}}, nil
}

// InsertUser stores a prepared account using q, which the caller binds to
// the transaction that also records the audit event
// (useradmin.Service.Create). There is deliberately no unaudited
// "create user" shortcut.
func InsertUser(ctx context.Context, q *store.Queries, p PreparedUser) error {
	if p.params.ID.IsZero() {
		return errors.New("auth: user not prepared")
	}
	err := q.CreateUser(ctx, p.params)
	var me *mysql.MySQLError
	if errors.As(err, &me) && me.Number == mysqlDuplicateEntry {
		return ErrEmailTaken
	}
	if err != nil {
		return fmt.Errorf("creating user: %w", err)
	}
	return nil
}
