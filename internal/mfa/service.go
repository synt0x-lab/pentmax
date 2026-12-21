package mfa

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
)

// totpEnrolmentLifetime is how long a shown TOTP secret can be confirmed.
const totpEnrolmentLifetime = 10 * time.Minute

// Method is a kind of second-factor proof.
type Method string

// Methods.
const (
	MethodTOTP         Method = "totp"
	MethodWebAuthn     Method = "webauthn"
	MethodRecoveryCode Method = "recovery_code"
)

var (
	// ErrInvalidProof is the only error a failed verification reports to
	// the user; ProofError carries the reason for the audit log.
	ErrInvalidProof = errors.New("mfa: the second factor could not be verified")
	// ErrNoEnrolment means there is no pending TOTP enrolment, or it expired.
	ErrNoEnrolment = errors.New("mfa: no pending TOTP setup")
	// ErrNoCeremony means there is no pending WebAuthn ceremony of the
	// expected kind for the session, or it expired.
	ErrNoCeremony = errors.New("mfa: no pending security key request")
	// ErrLastFactor refuses to remove the only remaining factor.
	ErrLastFactor = errors.New("mfa: the last second factor cannot be removed")
	// ErrNotFound means the factor to remove does not exist.
	ErrNotFound = errors.New("mfa: no such factor")
	// ErrTooManyCredentials refuses more than MaxCredentials keys.
	ErrTooManyCredentials = errors.New("mfa: too many security keys")
	// ErrInvalidName rejects a security key name.
	ErrInvalidName = errors.New("mfa: invalid security key name")
	// ErrRegistration means the browser's registration response failed
	// verification (origin, RP ID, challenge, format) or names a key that
	// is already registered.
	ErrRegistration = errors.New("mfa: the security key could not be registered")
	// ErrNoCredentials means the user has no security key to sign in with.
	ErrNoCredentials = errors.New("mfa: no security key registered")
)

// ProofError is a failed verification with its audit reason. It matches
// ErrInvalidProof.
type ProofError struct {
	// Reason is a stable code: invalid_code, code_used, no_totp, no_ceremony,
	// unknown_credential, webauthn_invalid, clone_warning, key_unavailable.
	Reason string
}

func (e *ProofError) Error() string { return "mfa: verification failed: " + e.Reason }

// Is makes every ProofError match ErrInvalidProof.
func (e *ProofError) Is(target error) bool { return target == ErrInvalidProof }

func invalid(reason string) error { return &ProofError{Reason: reason} }

// ProofReason returns the audit reason of a verification error.
func ProofReason(err error) string {
	var pe *ProofError
	if errors.As(err, &pe) {
		return pe.Reason
	}
	return "error"
}

// Account is the user a factor belongs to.
type Account struct {
	ID          id.ID
	Email       string
	DisplayName string
}

// Proof is what the user presents as second factor.
type Proof struct {
	Method Method
	// Code is the TOTP or recovery code.
	Code string
	// Credential is the browser's assertion response (WebAuthn).
	Credential json.RawMessage
}

// Options are the dependencies of a Service.
type Options struct {
	DB   *sql.DB
	Keys *Keyring
	// Issuer names the installation in authenticator apps and as WebAuthn
	// relying party name.
	Issuer string
	// RPID and Origins configure WebAuthn (config.MFA).
	RPID    string
	Origins []string
	// Now defaults to time.Now.
	Now func() time.Time
}

// Service stores and verifies second factors.
type Service struct {
	db     *sql.DB
	q      *store.Queries
	keys   *Keyring
	issuer string
	wa     *webauthn.WebAuthn
	now    func() time.Time
}

// NewService returns a Service.
func NewService(o Options) (*Service, error) {
	if o.Keys == nil {
		return nil, errors.New("mfa: no key ring")
	}
	wa, err := newWebAuthn(o.Issuer, o.RPID, o.Origins)
	if err != nil {
		return nil, err
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Service{db: o.DB, q: store.New(o.DB), keys: o.Keys, issuer: o.Issuer, wa: wa, now: o.Now}, nil
}

func (s *Service) nowUTC() time.Time { return s.now().UTC() }

// Status is a summary of a user's factors.
type Status struct {
	TOTP          *TOTPInfo
	WebAuthn      []CredentialInfo
	RecoveryCodes int
}

// HasFactor reports whether at least one second factor is confirmed.
func (st Status) HasFactor() bool { return st.TOTP != nil || len(st.WebAuthn) > 0 }

// TOTPInfo describes the confirmed TOTP authenticator.
type TOTPInfo struct {
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

// CredentialInfo describes a registered security key.
type CredentialInfo struct {
	ID         id.ID
	Name       string
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

// Status returns the factors of userID, reading through q (nil: the pool).
func (s *Service) Status(ctx context.Context, q *store.Queries, userID id.ID) (Status, error) {
	if q == nil {
		q = s.q
	}
	var st Status
	t, err := q.GetTOTP(ctx, userID)
	switch {
	case err == nil:
		st.TOTP = &TOTPInfo{CreatedAt: t.CreatedAt.UTC(), LastUsedAt: nullTime(t.LastUsedAt)}
	case !errors.Is(err, sql.ErrNoRows):
		return Status{}, fmt.Errorf("reading TOTP: %w", err)
	}
	creds, err := q.ListWebAuthnCredentials(ctx, userID)
	if err != nil {
		return Status{}, fmt.Errorf("reading security keys: %w", err)
	}
	for _, c := range creds {
		st.WebAuthn = append(st.WebAuthn, CredentialInfo{
			ID: c.ID, Name: c.Name, CreatedAt: c.CreatedAt.UTC(), LastUsedAt: nullTime(c.LastUsedAt),
		})
	}
	n, err := q.CountRecoveryCodes(ctx, userID)
	if err != nil {
		return Status{}, fmt.Errorf("counting recovery codes: %w", err)
	}
	st.RecoveryCodes = int(n)
	return st, nil
}

func nullTime(t sql.NullTime) *time.Time {
	if !t.Valid {
		return nil
	}
	u := t.Time.UTC()
	return &u
}

// TOTPSetup is a new TOTP secret shown to the user for confirmation.
type TOTPSetup struct {
	// Secret is the base32 secret for manual entry.
	Secret string
	// URI is the otpauth URI, also encoded in QR.
	URI       string
	QR        QR
	ExpiresAt time.Time
}

// BeginTOTP creates a new secret for acct and keeps it, sealed, until it is
// confirmed with a code or expires. A previous pending setup is replaced; a
// confirmed authenticator stays active until the new one is confirmed.
func (s *Service) BeginTOTP(ctx context.Context, acct Account) (TOTPSetup, error) {
	secret := NewTOTPSecret()
	sealed, kid := s.keys.seal(secret, totpAAD(acct.ID))
	expires := s.nowUTC().Add(totpEnrolmentLifetime)
	if err := s.q.SetTOTPEnrolment(ctx, store.SetTOTPEnrolmentParams{
		UserID: acct.ID, KeyID: kid, SecretSealed: sealed, ExpiresAt: expires,
	}); err != nil {
		return TOTPSetup{}, fmt.Errorf("storing TOTP setup: %w", err)
	}
	uri := TOTPURI(s.issuer, acct.Email, secret)
	code, err := NewQR(uri)
	if err != nil {
		return TOTPSetup{}, fmt.Errorf("encoding QR code: %w", err)
	}
	return TOTPSetup{Secret: EncodeTOTPSecret(secret), URI: uri, QR: code, ExpiresAt: expires}, nil
}

// Enrolled is the result of confirming a factor.
type Enrolled struct {
	// First: the user had no confirmed factor before.
	First bool
	// Replaced: an existing TOTP authenticator was replaced.
	Replaced bool
	// CredentialID identifies a new security key.
	CredentialID id.ID
}

// ConfirmTOTP confirms the pending setup of userID with a code of the new
// secret, through q (the caller's transaction). The code's time step is used
// up. It returns ErrNoEnrolment or ErrInvalidProof.
func (s *Service) ConfirmTOTP(ctx context.Context, q *store.Queries, userID id.ID, code string) (Enrolled, error) {
	if _, err := q.LockUser(ctx, userID); err != nil {
		return Enrolled{}, fmt.Errorf("locking user: %w", err)
	}
	before, err := s.Status(ctx, q, userID)
	if err != nil {
		return Enrolled{}, err
	}
	e, err := q.GetTOTPEnrolment(ctx, userID)
	if errors.Is(err, sql.ErrNoRows) {
		return Enrolled{}, ErrNoEnrolment
	}
	if err != nil {
		return Enrolled{}, fmt.Errorf("reading TOTP setup: %w", err)
	}
	if !e.ExpiresAt.After(s.nowUTC()) {
		return Enrolled{}, ErrNoEnrolment
	}
	secret, err := s.keys.open(e.KeyID, e.SecretSealed, totpAAD(userID))
	if err != nil {
		return Enrolled{}, fmt.Errorf("opening TOTP setup: %w", err)
	}
	step, ok := MatchTOTP(secret, code, s.nowUTC())
	if !ok {
		return Enrolled{}, invalid("invalid_code")
	}
	if err := q.UpsertTOTP(ctx, store.UpsertTOTPParams{
		UserID: userID, KeyID: e.KeyID, SecretSealed: e.SecretSealed, LastStep: step, CreatedAt: s.nowUTC(),
	}); err != nil {
		return Enrolled{}, fmt.Errorf("storing TOTP: %w", err)
	}
	if _, err := q.DeleteTOTPEnrolment(ctx, userID); err != nil {
		return Enrolled{}, fmt.Errorf("deleting TOTP setup: %w", err)
	}
	return Enrolled{First: !before.HasFactor(), Replaced: before.TOTP != nil}, nil
}

// RemoveTOTP removes the TOTP authenticator of userID through q, unless it
// is the last factor.
func (s *Service) RemoveTOTP(ctx context.Context, q *store.Queries, userID id.ID) error {
	st, err := s.lockedStatus(ctx, q, userID)
	if err != nil {
		return err
	}
	if st.TOTP == nil {
		return ErrNotFound
	}
	if len(st.WebAuthn) == 0 {
		return ErrLastFactor
	}
	if _, err := q.DeleteTOTP(ctx, userID); err != nil {
		return fmt.Errorf("deleting TOTP: %w", err)
	}
	return nil
}

// RemoveCredential removes a security key of userID through q, unless it
// is the last factor.
func (s *Service) RemoveCredential(ctx context.Context, q *store.Queries, userID, credID id.ID) error {
	st, err := s.lockedStatus(ctx, q, userID)
	if err != nil {
		return err
	}
	found := false
	for _, c := range st.WebAuthn {
		found = found || c.ID == credID
	}
	if !found {
		return ErrNotFound
	}
	if st.TOTP == nil && len(st.WebAuthn) == 1 {
		return ErrLastFactor
	}
	if _, err := q.DeleteWebAuthnCredential(ctx, store.DeleteWebAuthnCredentialParams{ID: credID, UserID: userID}); err != nil {
		return fmt.Errorf("deleting security key: %w", err)
	}
	return nil
}

func (s *Service) lockedStatus(ctx context.Context, q *store.Queries, userID id.ID) (Status, error) {
	if _, err := q.LockUser(ctx, userID); err != nil {
		return Status{}, fmt.Errorf("locking user: %w", err)
	}
	return s.Status(ctx, q, userID)
}

// NewRecoveryCodes replaces the recovery codes of userID through q and
// returns the new set. It is shown once; only hashes are stored.
func (s *Service) NewRecoveryCodes(ctx context.Context, q *store.Queries, userID id.ID) ([]string, error) {
	if _, err := q.DeleteRecoveryCodes(ctx, userID); err != nil {
		return nil, fmt.Errorf("deleting recovery codes: %w", err)
	}
	codes, hashes := NewRecoveryCodes(userID)
	now := s.nowUTC()
	for _, h := range hashes {
		if err := q.InsertRecoveryCode(ctx, store.InsertRecoveryCodeParams{UserID: userID, CodeHash: h, CreatedAt: now}); err != nil {
			return nil, fmt.Errorf("storing recovery code: %w", err)
		}
	}
	return codes, nil
}

// Removed counts what Reset deleted.
type Removed struct {
	TOTP          int64
	WebAuthn      int64
	RecoveryCodes int64
}

// Reset deletes every factor and recovery code of userID through q
// (administrator's MFA reset). The caller revokes the user's sessions. It
// needs no keys, so `pentmax admin` can run it with the operator
// configuration.
func Reset(ctx context.Context, q *store.Queries, userID id.ID) (Removed, error) {
	var r Removed
	var err error
	if r.TOTP, err = q.DeleteTOTP(ctx, userID); err != nil {
		return Removed{}, fmt.Errorf("deleting TOTP: %w", err)
	}
	if _, err = q.DeleteTOTPEnrolment(ctx, userID); err != nil {
		return Removed{}, fmt.Errorf("deleting TOTP setup: %w", err)
	}
	if r.WebAuthn, err = q.DeleteUserWebAuthnCredentials(ctx, userID); err != nil {
		return Removed{}, fmt.Errorf("deleting security keys: %w", err)
	}
	if r.RecoveryCodes, err = q.DeleteRecoveryCodes(ctx, userID); err != nil {
		return Removed{}, fmt.Errorf("deleting recovery codes: %w", err)
	}
	return r, nil
}

// ValidCredentialName checks the name a user gives a security key.
func ValidCredentialName(name string) bool {
	n := utf8.RuneCountInString(name)
	return utf8.ValidString(name) && n >= 1 && n <= MaxCredentialName && strings.TrimSpace(name) == name &&
		strings.IndexFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) < 0
}

// loadCredentials decrypts the security keys of userID.
func (s *Service) loadCredentials(ctx context.Context, q *store.Queries, userID id.ID) ([]storedCredential, error) {
	rows, err := q.ListWebAuthnCredentials(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("reading security keys: %w", err)
	}
	out := make([]storedCredential, 0, len(rows))
	for _, r := range rows {
		c, err := s.openCredential(r.ID, userID, r.KeyID, r.RecordSealed)
		if err != nil {
			return nil, fmt.Errorf("opening security key %s: %w", r.ID, err)
		}
		out = append(out, storedCredential{rowID: r.ID, record: c})
	}
	return out, nil
}

func records(cs []storedCredential) []webauthn.Credential {
	out := make([]webauthn.Credential, len(cs))
	for i, c := range cs {
		out[i] = c.record
	}
	return out
}

// BeginRegistration starts registering a security key for acct in the
// session tokenHash and returns the options for navigator.credentials.create
// (JSON). Existing keys are excluded, so one authenticator is registered
// once.
func (s *Service) BeginRegistration(ctx context.Context, tokenHash []byte, acct Account) (json.RawMessage, error) {
	creds, err := s.loadCredentials(ctx, s.q, acct.ID)
	if err != nil {
		return nil, err
	}
	if len(creds) >= MaxCredentials {
		return nil, ErrTooManyCredentials
	}
	excl := make([]protocol.CredentialDescriptor, 0, len(creds))
	for _, c := range creds {
		excl = append(excl, c.record.Descriptor())
	}
	creation, sd, err := s.wa.BeginRegistration(waUser{acct: acct, creds: records(creds)}, webauthn.WithExclusions(excl))
	if err != nil {
		return nil, fmt.Errorf("starting registration: %w", err)
	}
	if err := s.storeChallenge(ctx, tokenHash, ceremonyRegistration, sd); err != nil {
		return nil, err
	}
	return json.Marshal(creation)
}

// FinishRegistration verifies the browser's registration response for the
// session tokenHash and stores the new key under name, through q (the
// caller's transaction). The ceremony is used up whatever the outcome.
func (s *Service) FinishRegistration(ctx context.Context, q *store.Queries, tokenHash []byte, acct Account, name string, response []byte) (Enrolled, error) {
	if !ValidCredentialName(name) {
		return Enrolled{}, ErrInvalidName
	}
	st, err := s.lockedStatus(ctx, q, acct.ID)
	if err != nil {
		return Enrolled{}, err
	}
	if len(st.WebAuthn) >= MaxCredentials {
		return Enrolled{}, ErrTooManyCredentials
	}
	sd, err := s.takeChallenge(ctx, q, tokenHash, ceremonyRegistration, acct.ID)
	if err != nil {
		return Enrolled{}, err
	}
	if len(response) > MaxCeremonyResponse {
		return Enrolled{}, ErrRegistration
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return Enrolled{}, fmt.Errorf("%w: %w", ErrRegistration, err)
	}
	creds, err := s.loadCredentials(ctx, q, acct.ID)
	if err != nil {
		return Enrolled{}, err
	}
	cred, err := s.wa.CreateCredential(waUser{acct: acct, creds: records(creds)}, sd, parsed)
	if err != nil {
		return Enrolled{}, fmt.Errorf("%w: %w", ErrRegistration, err)
	}
	if len(cred.ID) < 16 || len(cred.ID) > 1023 {
		return Enrolled{}, fmt.Errorf("%w: credential ID length %d", ErrRegistration, len(cred.ID))
	}
	rowID, err := id.New()
	if err != nil {
		return Enrolled{}, err
	}
	sealed, kid, err := s.sealCredential(rowID, acct.ID, cred)
	if err != nil {
		return Enrolled{}, err
	}
	if err := q.InsertWebAuthnCredential(ctx, store.InsertWebAuthnCredentialParams{
		ID: rowID, UserID: acct.ID, CredentialID: cred.ID, Name: name, KeyID: kid, RecordSealed: sealed, CreatedAt: s.nowUTC(),
	}); err != nil {
		if isDuplicate(err) {
			// The authenticator ignored the exclusion list, or the key is
			// registered to another account.
			return Enrolled{}, fmt.Errorf("%w: credential already registered", ErrRegistration)
		}
		return Enrolled{}, fmt.Errorf("storing security key: %w", err)
	}
	return Enrolled{First: !st.HasFactor(), CredentialID: rowID}, nil
}

// BeginAssertion starts a security key verification for acct in the session
// tokenHash and returns the options for navigator.credentials.get (JSON).
func (s *Service) BeginAssertion(ctx context.Context, tokenHash []byte, acct Account) (json.RawMessage, error) {
	creds, err := s.loadCredentials(ctx, s.q, acct.ID)
	if err != nil {
		return nil, err
	}
	if len(creds) == 0 {
		return nil, ErrNoCredentials
	}
	assertion, sd, err := s.wa.BeginLogin(waUser{acct: acct, creds: records(creds)})
	if err != nil {
		return nil, fmt.Errorf("starting verification: %w", err)
	}
	if err := s.storeChallenge(ctx, tokenHash, ceremonyAssertion, sd); err != nil {
		return nil, err
	}
	return json.Marshal(assertion)
}

// Verify checks a second-factor proof of acct. allowRecovery admits a
// recovery code (signing in, not re-authentication). A TOTP code, a
// recovery code and a WebAuthn ceremony are used up by a successful check;
// a WebAuthn ceremony also by a failed one. Failures return a ProofError
// (ErrInvalidProof); other errors are internal.
func (s *Service) Verify(ctx context.Context, tokenHash []byte, acct Account, p Proof, allowRecovery bool) error {
	switch p.Method {
	case MethodTOTP:
		return s.verifyTOTP(ctx, acct.ID, p.Code)
	case MethodRecoveryCode:
		if !allowRecovery {
			return invalid("method_not_allowed")
		}
		return s.verifyRecoveryCode(ctx, acct.ID, p.Code)
	case MethodWebAuthn:
		return s.verifyWebAuthn(ctx, tokenHash, acct, p.Credential)
	default:
		return invalid("method_not_allowed")
	}
}

func (s *Service) verifyTOTP(ctx context.Context, userID id.ID, code string) error {
	t, err := s.q.GetTOTP(ctx, userID)
	if errors.Is(err, sql.ErrNoRows) {
		return invalid("no_totp")
	}
	if err != nil {
		return fmt.Errorf("reading TOTP: %w", err)
	}
	secret, err := s.keys.open(t.KeyID, t.SecretSealed, totpAAD(userID))
	if err != nil {
		if errors.Is(err, ErrUnknownKey) || errors.Is(err, ErrDecrypt) {
			return invalid("key_unavailable")
		}
		return err
	}
	step, ok := MatchTOTP(secret, code, s.nowUTC())
	if !ok {
		return invalid("invalid_code")
	}
	n, err := s.q.AdvanceTOTPStep(ctx, store.AdvanceTOTPStepParams{
		Step: step, UsedAt: sql.NullTime{Time: s.nowUTC(), Valid: true}, UserID: userID,
	})
	if err != nil {
		return fmt.Errorf("recording TOTP use: %w", err)
	}
	if n != 1 {
		return invalid("code_used")
	}
	return nil
}

func (s *Service) verifyRecoveryCode(ctx context.Context, userID id.ID, code string) error {
	normalized, ok := NormalizeRecoveryCode(code)
	if !ok {
		return invalid("invalid_code")
	}
	n, err := s.q.UseRecoveryCode(ctx, store.UseRecoveryCodeParams{UserID: userID, CodeHash: RecoveryCodeHash(userID, normalized)})
	if err != nil {
		return fmt.Errorf("using recovery code: %w", err)
	}
	if n != 1 {
		return invalid("invalid_code")
	}
	return nil
}

func (s *Service) verifyWebAuthn(ctx context.Context, tokenHash []byte, acct Account, response []byte) error {
	sd, err := s.takeChallengeTx(ctx, tokenHash, ceremonyAssertion, acct.ID)
	if errors.Is(err, ErrNoCeremony) {
		return invalid("no_ceremony")
	}
	if err != nil {
		return err
	}
	if len(response) == 0 || len(response) > MaxCeremonyResponse {
		return invalid("webauthn_invalid")
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return invalid("webauthn_invalid")
	}
	creds, err := s.loadCredentials(ctx, s.q, acct.ID)
	if err != nil {
		return err
	}
	cred, err := s.wa.ValidateLogin(waUser{acct: acct, creds: records(creds)}, sd, parsed)
	if err != nil {
		var uc *protocol.ErrorUnknownCredential
		if errors.As(err, &uc) {
			return invalid("unknown_credential")
		}
		return invalid("webauthn_invalid")
	}
	if cred.Authenticator.CloneWarning {
		// The signature counter went backwards: two copies of the key may
		// exist. Refused; the user can use another factor and remove the key.
		return invalid("clone_warning")
	}
	for _, c := range creds {
		if !bytes.Equal(c.record.ID, cred.ID) {
			continue
		}
		sealed, kid, err := s.sealCredential(c.rowID, acct.ID, cred)
		if err != nil {
			return err
		}
		if _, err := s.q.UpdateWebAuthnCredentialUse(ctx, store.UpdateWebAuthnCredentialUseParams{
			KeyID: kid, RecordSealed: sealed, LastUsedAt: sql.NullTime{Time: s.nowUTC(), Valid: true},
			ID: c.rowID, UserID: acct.ID,
		}); err != nil {
			return fmt.Errorf("recording security key use: %w", err)
		}
		return nil
	}
	return invalid("unknown_credential")
}

func (s *Service) storeChallenge(ctx context.Context, tokenHash []byte, ceremony string, sd *webauthn.SessionData) error {
	data, err := encodeChallenge(challenge{Ceremony: ceremony, Session: *sd})
	if err != nil {
		return fmt.Errorf("encoding ceremony: %w", err)
	}
	if err := s.q.SetWebAuthnChallenge(ctx, store.SetWebAuthnChallengeParams{
		TokenHash: tokenHash, Ceremony: ceremony, Data: data, ExpiresAt: s.nowUTC().Add(ceremonyTimeout),
	}); err != nil {
		return fmt.Errorf("storing ceremony: %w", err)
	}
	return nil
}

// takeChallengeTx consumes a ceremony in its own transaction, so that it is
// gone even if its verification fails.
func (s *Service) takeChallengeTx(ctx context.Context, tokenHash []byte, ceremony string, userID id.ID) (webauthn.SessionData, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return webauthn.SessionData{}, fmt.Errorf("beginning transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	sd, err := s.takeChallenge(ctx, s.q.WithTx(tx), tokenHash, ceremony, userID)
	if err != nil && !errors.Is(err, ErrNoCeremony) {
		return webauthn.SessionData{}, err
	}
	if cerr := tx.Commit(); cerr != nil {
		return webauthn.SessionData{}, fmt.Errorf("committing ceremony: %w", cerr)
	}
	return sd, err
}

// takeChallenge reads and deletes the pending ceremony of a session. It is
// ErrNoCeremony when there is none, it is of another kind, expired, or
// belongs to another account.
func (s *Service) takeChallenge(ctx context.Context, q *store.Queries, tokenHash []byte, ceremony string, userID id.ID) (webauthn.SessionData, error) {
	row, err := q.GetWebAuthnChallengeForUpdate(ctx, tokenHash)
	if errors.Is(err, sql.ErrNoRows) {
		return webauthn.SessionData{}, ErrNoCeremony
	}
	if err != nil {
		return webauthn.SessionData{}, fmt.Errorf("reading ceremony: %w", err)
	}
	if _, err := q.DeleteWebAuthnChallenge(ctx, tokenHash); err != nil {
		return webauthn.SessionData{}, fmt.Errorf("deleting ceremony: %w", err)
	}
	c, err := decodeChallenge(row.Data)
	if err != nil || row.Ceremony != ceremony || c.Ceremony != ceremony || !row.ExpiresAt.After(s.nowUTC()) ||
		!bytes.Equal(c.Session.UserID, userID[:]) {
		return webauthn.SessionData{}, ErrNoCeremony
	}
	return c.Session, nil
}

// DeleteExpired removes expired TOTP setups and WebAuthn ceremonies.
func (s *Service) DeleteExpired(ctx context.Context) (int64, error) {
	now := s.nowUTC()
	a, err := s.q.DeleteExpiredTOTPEnrolments(ctx, now)
	if err != nil {
		return 0, fmt.Errorf("deleting expired TOTP setups: %w", err)
	}
	b, err := s.q.DeleteExpiredWebAuthnChallenges(ctx, now)
	if err != nil {
		return a, fmt.Errorf("deleting expired ceremonies: %w", err)
	}
	return a + b, nil
}

// RunCleanup calls DeleteExpired every interval until ctx ends.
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
				log.WarnContext(ctx, "MFA cleanup failed", slog.String("error", err.Error()))
			case n > 0:
				log.DebugContext(ctx, "expired MFA set-ups and ceremonies deleted", slog.Int64("count", n))
			}
		}
	}
}
