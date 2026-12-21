//go:build integration

package mfa

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/mfa/mfatest"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

const (
	testRPID   = "pentmax.example.test"
	testOrigin = "https://pentmax.example.test"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type env struct {
	svc   *Service
	db    *sql.DB
	q     *store.Queries
	clock *clock
	keys  [][]byte
}

func newEnv(t *testing.T, keys ...[]byte) *env {
	t.Helper()
	if len(keys) == 0 {
		keys = [][]byte{bytes.Repeat([]byte{7, 1, 9, 3, 5, 2, 8, 4}, 4)}
	}
	ring, err := NewKeyring(keys...)
	if err != nil {
		t.Fatal(err)
	}
	pool := mysqlServer.AppDB(t)
	c := &clock{t: time.Date(2026, 11, 19, 9, 0, 5, 0, time.UTC)}
	svc, err := NewService(Options{DB: pool, Keys: ring, Issuer: "Pentmax", RPID: testRPID, Origins: []string{testOrigin}, Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	return &env{svc: svc, db: pool, q: store.New(pool), clock: c, keys: keys}
}

func (e *env) user(t *testing.T, email string) Account {
	t.Helper()
	uid, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.q.CreateUser(t.Context(), store.CreateUserParams{ID: uid, Email: email, DisplayName: "User", Role: "pentester"}); err != nil {
		t.Fatal(err)
	}
	return Account{ID: uid, Email: email, DisplayName: "User"}
}

// session creates a session row (the parent of WebAuthn ceremonies) and
// returns its token hash.
func (e *env) session(t *testing.T, uid id.ID) []byte {
	t.Helper()
	r := make([]byte, 32)
	_, _ = rand.Read(r)
	h := sha256.Sum256(r)
	now := e.clock.now()
	if err := e.q.CreateSession(t.Context(), store.CreateSessionParams{
		TokenHash: h[:], UserID: uid, State: "partial", CreatedAt: now, AuthenticatedAt: now, LastSeenAt: now,
		ExpiresAt: now.Add(time.Hour), ClientIp: "198.51.100.1", UserAgent: "go-test",
	}); err != nil {
		t.Fatal(err)
	}
	return h[:]
}

// inTx runs fn in a transaction and commits it unless fn fails.
func (e *env) inTx(t *testing.T, fn func(q *store.Queries) error) error {
	t.Helper()
	tx, err := e.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(e.q.WithTx(tx)); err != nil {
		return err
	}
	return tx.Commit()
}

func (e *env) enrolTOTP(t *testing.T, acct Account) []byte {
	t.Helper()
	setup, err := e.svc.BeginTOTP(t.Context(), acct)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.inTx(t, func(q *store.Queries) error {
		_, err := e.svc.ConfirmTOTP(t.Context(), q, acct.ID, TOTPCode(secret, TOTPStep(e.clock.now())))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return secret
}

func reason(err error) string { return ProofReason(err) }

func TestTOTPEnrolmentAndReplay(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	ctx := t.Context()
	acct := e.user(t, "tara@example.test")

	setup, err := e.svc.BeginTOTP(ctx, acct)
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
	// A wrong code does not confirm; the setup stays pending.
	err = e.inTx(t, func(q *store.Queries) error {
		_, err := e.svc.ConfirmTOTP(ctx, q, acct.ID, "000000")
		return err
	})
	if !errors.Is(err, ErrInvalidProof) && TOTPCode(secret, TOTPStep(e.clock.now())) != "000000" {
		t.Fatalf("wrong confirmation code: %v", err)
	}
	var enrolled Enrolled
	if err := e.inTx(t, func(q *store.Queries) error {
		var err error
		enrolled, err = e.svc.ConfirmTOTP(ctx, q, acct.ID, TOTPCode(secret, TOTPStep(e.clock.now())))
		return err
	}); err != nil || !enrolled.First || enrolled.Replaced {
		t.Fatalf("confirm = %+v, %v", enrolled, err)
	}
	// The confirming code's step is used up.
	if err := e.svc.Verify(ctx, nil, acct, Proof{Method: MethodTOTP, Code: TOTPCode(secret, TOTPStep(e.clock.now()))}, false); reason(err) != "code_used" {
		t.Errorf("confirming code reused: %v", err)
	}
	e.clock.advance(TOTPPeriod)
	code := TOTPCode(secret, TOTPStep(e.clock.now()))
	if err := e.svc.Verify(ctx, nil, acct, Proof{Method: MethodTOTP, Code: code}, false); err != nil {
		t.Fatalf("valid code: %v", err)
	}
	if err := e.svc.Verify(ctx, nil, acct, Proof{Method: MethodTOTP, Code: code}, false); reason(err) != "code_used" {
		t.Errorf("replayed code: %v", err)
	}
	// The previous step lies within the skew but before the last accepted one.
	prev := TOTPCode(secret, TOTPStep(e.clock.now())-1)
	if err := e.svc.Verify(ctx, nil, acct, Proof{Method: MethodTOTP, Code: prev}, false); err == nil {
		t.Error("code of an earlier step accepted after a later one")
	}
	// Concurrent use of one fresh code: exactly one succeeds.
	e.clock.advance(TOTPPeriod)
	code = TOTPCode(secret, TOTPStep(e.clock.now()))
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for range 8 {
		wg.Go(func() {
			if e.svc.Verify(context.WithoutCancel(ctx), nil, acct, Proof{Method: MethodTOTP, Code: code}, false) == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if ok != 1 {
		t.Errorf("%d of 8 concurrent uses of one code succeeded, want 1", ok)
	}
	if err := e.svc.Verify(ctx, nil, acct, Proof{Method: MethodTOTP, Code: "12345x"}, false); reason(err) != "invalid_code" {
		t.Errorf("malformed code: %v", err)
	}

	// An expired setup cannot be confirmed.
	setup2, _ := e.svc.BeginTOTP(ctx, acct)
	secret2, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup2.Secret)
	e.clock.advance(totpEnrolmentLifetime)
	err = e.inTx(t, func(q *store.Queries) error {
		_, err := e.svc.ConfirmTOTP(ctx, q, acct.ID, TOTPCode(secret2, TOTPStep(e.clock.now())))
		return err
	})
	if !errors.Is(err, ErrNoEnrolment) {
		t.Errorf("expired setup: %v", err)
	}
	if n, err := e.svc.DeleteExpired(ctx); err != nil || n != 1 {
		t.Errorf("DeleteExpired = %d, %v", n, err)
	}
}

func TestTOTPSecretIsBoundToItsUser(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	a, b := e.user(t, "a@example.test"), e.user(t, "b@example.test")
	secret := e.enrolTOTP(t, a)
	e.enrolTOTP(t, b)
	// Copy a's sealed secret into b's row: it must not open for b.
	row, err := e.q.GetTOTP(t.Context(), a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.ExecContext(t.Context(), "UPDATE mfa_totp SET secret_sealed = ?, key_id = ? WHERE user_id = ?",
		row.SecretSealed, row.KeyID, b.ID); err != nil {
		t.Fatal(err)
	}
	e.clock.advance(TOTPPeriod)
	err = e.svc.Verify(t.Context(), nil, b, Proof{Method: MethodTOTP, Code: TOTPCode(secret, TOTPStep(e.clock.now()))}, false)
	if reason(err) != "key_unavailable" {
		t.Errorf("moved secret: %v", err)
	}
}

func TestRecoveryCodesAreSingleUse(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	ctx := t.Context()
	acct := e.user(t, "rita@example.test")
	var codes []string
	if err := e.inTx(t, func(q *store.Queries) error {
		var err error
		codes, err = e.svc.NewRecoveryCodes(ctx, q, acct.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	p := Proof{Method: MethodRecoveryCode, Code: codes[3]}
	if err := e.svc.Verify(ctx, nil, acct, p, false); reason(err) != "method_not_allowed" {
		t.Errorf("recovery code where not allowed: %v", err)
	}
	if err := e.svc.Verify(ctx, nil, acct, p, true); err != nil {
		t.Fatalf("recovery code: %v", err)
	}
	if err := e.svc.Verify(ctx, nil, acct, p, true); reason(err) != "invalid_code" {
		t.Errorf("used recovery code accepted again: %v", err)
	}
	other := e.user(t, "other@example.test")
	if err := e.svc.Verify(ctx, nil, other, Proof{Method: MethodRecoveryCode, Code: codes[4]}, true); reason(err) != "invalid_code" {
		t.Errorf("code of another user accepted: %v", err)
	}
	st, _ := e.svc.Status(ctx, nil, acct.ID)
	if st.RecoveryCodes != RecoveryCodeCount-1 {
		t.Errorf("remaining codes = %d", st.RecoveryCodes)
	}
	// A new set replaces the old one.
	if err := e.inTx(t, func(q *store.Queries) error { _, err := e.svc.NewRecoveryCodes(ctx, q, acct.ID); return err }); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Verify(ctx, nil, acct, Proof{Method: MethodRecoveryCode, Code: codes[5]}, true); err == nil {
		t.Error("code of a replaced set accepted")
	}
}

func (e *env) register(t *testing.T, acct Account, a *mfatest.Authenticator, name string) (Enrolled, error) {
	t.Helper()
	tok := e.session(t, acct.ID)
	opts, err := e.svc.BeginRegistration(t.Context(), tok, acct)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := a.Register(opts)
	if err != nil {
		t.Fatal(err)
	}
	var enrolled Enrolled
	err = e.inTx(t, func(q *store.Queries) error {
		var err error
		enrolled, err = e.svc.FinishRegistration(t.Context(), q, tok, acct, name, resp)
		return err
	})
	return enrolled, err
}

func (e *env) assert(t *testing.T, acct Account, a *mfatest.Authenticator) error {
	t.Helper()
	tok := e.session(t, acct.ID)
	opts, err := e.svc.BeginAssertion(t.Context(), tok, acct)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := a.Assert(opts)
	if err != nil {
		t.Fatal(err)
	}
	return e.svc.Verify(t.Context(), tok, acct, Proof{Method: MethodWebAuthn, Credential: resp}, false)
}

func TestWebAuthnRegistrationValidatesOriginAndRPID(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	acct := e.user(t, "wanda@example.test")

	for name, a := range map[string]*mfatest.Authenticator{
		"phishing origin": mfatest.New(testRPID, "https://pentmax.example.test.evil.test"),
		"foreign RP ID":   mfatest.New("evil.test", testOrigin),
		"http origin":     mfatest.New(testRPID, "http://pentmax.example.test"),
	} {
		if _, err := e.register(t, acct, a, "Key"); !errors.Is(err, ErrRegistration) {
			t.Errorf("%s: %v, want ErrRegistration", name, err)
		}
	}
	key := mfatest.New(testRPID, testOrigin)
	enrolled, err := e.register(t, acct, key, "YubiKey")
	if err != nil || !enrolled.First || enrolled.CredentialID.IsZero() {
		t.Fatalf("register = %+v, %v", enrolled, err)
	}
	// The same authenticator cannot be registered twice.
	if _, err := e.register(t, acct, key, "Again"); !errors.Is(err, ErrRegistration) {
		t.Errorf("duplicate registration: %v", err)
	}
	if _, err := e.register(t, acct, mfatest.New(testRPID, testOrigin), " bad name"); !errors.Is(err, ErrInvalidName) {
		t.Errorf("invalid name: %v", err)
	}
	st, _ := e.svc.Status(t.Context(), nil, acct.ID)
	if len(st.WebAuthn) != 1 || st.WebAuthn[0].Name != "YubiKey" {
		t.Errorf("status = %+v", st)
	}
	// The ceremony is used up: the same response cannot finish twice.
	tok := e.session(t, acct.ID)
	if err := e.inTx(t, func(q *store.Queries) error {
		_, err := e.svc.FinishRegistration(t.Context(), q, tok, acct, "Key", []byte(`{}`))
		return err
	}); !errors.Is(err, ErrNoCeremony) {
		t.Errorf("finish without ceremony: %v", err)
	}
}

func TestWebAuthnAssertion(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	acct := e.user(t, "walt@example.test")
	key := mfatest.New(testRPID, testOrigin)
	if _, err := e.register(t, acct, key, "Key"); err != nil {
		t.Fatal(err)
	}
	if err := e.assert(t, acct, key); err != nil {
		t.Fatalf("assertion: %v", err)
	}
	st, _ := e.svc.Status(t.Context(), nil, acct.ID)
	if st.WebAuthn[0].LastUsedAt == nil {
		t.Error("last use not recorded")
	}

	key.Origin = "https://evil.test"
	if err := e.assert(t, acct, key); reason(err) != "webauthn_invalid" {
		t.Errorf("wrong origin: %v", err)
	}
	key.Origin, key.RPID = testOrigin, "evil.test"
	if err := e.assert(t, acct, key); reason(err) != "webauthn_invalid" {
		t.Errorf("wrong RP ID: %v", err)
	}
	key.RPID = testRPID

	// A response cannot be replayed: the ceremony is consumed.
	tok := e.session(t, acct.ID)
	opts, _ := e.svc.BeginAssertion(t.Context(), tok, acct)
	resp, _ := key.Assert(opts)
	if err := e.svc.Verify(t.Context(), tok, acct, Proof{Method: MethodWebAuthn, Credential: resp}, false); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Verify(t.Context(), tok, acct, Proof{Method: MethodWebAuthn, Credential: resp}, false); reason(err) != "no_ceremony" {
		t.Errorf("replayed assertion: %v", err)
	}

	// Another user's key does not verify this user; a ceremony started for
	// one account cannot be completed as another.
	other := e.user(t, "olga@example.test")
	otherKey := mfatest.New(testRPID, testOrigin)
	if _, err := e.register(t, other, otherKey, "Key"); err != nil {
		t.Fatal(err)
	}
	tok = e.session(t, acct.ID)
	opts, _ = e.svc.BeginAssertion(t.Context(), tok, acct)
	resp, _ = otherKey.Assert(opts)
	if err := e.svc.Verify(t.Context(), tok, acct, Proof{Method: MethodWebAuthn, Credential: resp}, false); err == nil {
		t.Error("another user's key verified this user")
	}
	tok = e.session(t, acct.ID)
	opts, _ = e.svc.BeginAssertion(t.Context(), tok, acct)
	resp, _ = otherKey.Assert(opts)
	if err := e.svc.Verify(t.Context(), tok, other, Proof{Method: MethodWebAuthn, Credential: resp}, false); reason(err) != "no_ceremony" {
		t.Errorf("ceremony completed as another account: %v", err)
	}

	// A signature counter that does not increase signals a cloned key.
	key.FreezeCounter = true
	if err := e.assert(t, acct, key); reason(err) != "clone_warning" {
		t.Errorf("frozen counter: %v", err)
	}

	// The challenge expires.
	key.FreezeCounter = false
	tok = e.session(t, acct.ID)
	opts, _ = e.svc.BeginAssertion(t.Context(), tok, acct)
	resp, _ = key.Assert(opts)
	e.clock.advance(ceremonyTimeout)
	if err := e.svc.Verify(t.Context(), tok, acct, Proof{Method: MethodWebAuthn, Credential: resp}, false); reason(err) != "no_ceremony" {
		t.Errorf("expired ceremony: %v", err)
	}
}

func TestLastFactorAndReset(t *testing.T) {
	t.Parallel()

	e := newEnv(t)
	ctx := t.Context()
	acct := e.user(t, "lena@example.test")
	e.enrolTOTP(t, acct)
	if err := e.inTx(t, func(q *store.Queries) error { return e.svc.RemoveTOTP(ctx, q, acct.ID) }); !errors.Is(err, ErrLastFactor) {
		t.Fatalf("removing the only factor: %v", err)
	}
	key := mfatest.New(testRPID, testOrigin)
	enrolled, err := e.register(t, acct, key, "Key")
	if err != nil || enrolled.First {
		t.Fatalf("second factor = %+v, %v", enrolled, err)
	}
	if err := e.inTx(t, func(q *store.Queries) error { return e.svc.RemoveTOTP(ctx, q, acct.ID) }); err != nil {
		t.Fatalf("removing TOTP with a key left: %v", err)
	}
	if err := e.inTx(t, func(q *store.Queries) error {
		return e.svc.RemoveCredential(ctx, q, acct.ID, enrolled.CredentialID)
	}); !errors.Is(err, ErrLastFactor) {
		t.Errorf("removing the last key: %v", err)
	}
	other := e.user(t, "olaf@example.test")
	if err := e.inTx(t, func(q *store.Queries) error {
		return e.svc.RemoveCredential(ctx, q, other.ID, enrolled.CredentialID)
	}); !errors.Is(err, ErrNotFound) {
		t.Errorf("removing another user's key: %v", err)
	}
	if err := e.inTx(t, func(q *store.Queries) error { _, err := e.svc.NewRecoveryCodes(ctx, q, acct.ID); return err }); err != nil {
		t.Fatal(err)
	}

	var removed Removed
	if err := e.inTx(t, func(q *store.Queries) error {
		var err error
		removed, err = Reset(ctx, q, acct.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if removed.WebAuthn != 1 || removed.TOTP != 0 || removed.RecoveryCodes != RecoveryCodeCount {
		t.Errorf("removed = %+v", removed)
	}
	if st, _ := e.svc.Status(ctx, nil, acct.ID); st.HasFactor() || st.RecoveryCodes != 0 {
		t.Errorf("after reset: %+v", st)
	}
}

func TestRewrap(t *testing.T) {
	t.Parallel()

	oldKey := bytes.Repeat([]byte{3, 1, 4, 1, 5, 9, 2, 6}, 4)
	newKey := bytes.Repeat([]byte{2, 7, 1, 8, 2, 8, 1, 8}, 4)
	before := newEnv(t, oldKey)
	acct := before.user(t, "ron@example.test")
	secret := before.enrolTOTP(t, acct)
	key := mfatest.New(testRPID, testOrigin)
	if _, err := before.register(t, acct, key, "Key"); err != nil {
		t.Fatal(err)
	}

	after := &env{db: before.db, q: before.q, clock: before.clock}
	ring, _ := NewKeyring(oldKey, newKey)
	var err error
	after.svc, err = NewService(Options{DB: before.db, Keys: ring, Issuer: "Pentmax", RPID: testRPID, Origins: []string{testOrigin}, Now: before.clock.now})
	if err != nil {
		t.Fatal(err)
	}
	res, err := after.svc.Rewrap(t.Context())
	if err != nil || res.TOTP != 1 || res.WebAuthn != 1 || res.Failed != 0 {
		t.Fatalf("Rewrap = %+v, %v", res, err)
	}
	status, err := after.svc.KeyStatus(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range status {
		if k.KeyID == KeyID(oldKey) && k.Sealed != 0 {
			t.Errorf("values still sealed with the old key: %+v", k)
		}
	}
	// Only the new key is needed now.
	only := &env{db: before.db, q: before.q, clock: before.clock}
	newRing, _ := NewKeyring(newKey)
	only.svc, _ = NewService(Options{DB: before.db, Keys: newRing, Issuer: "Pentmax", RPID: testRPID, Origins: []string{testOrigin}, Now: before.clock.now})
	only.clock.advance(TOTPPeriod)
	if err := only.svc.Verify(t.Context(), nil, acct, Proof{Method: MethodTOTP, Code: TOTPCode(secret, TOTPStep(only.clock.now()))}, false); err != nil {
		t.Errorf("TOTP after rewrap: %v", err)
	}
	if err := only.assert(t, acct, key); err != nil {
		t.Errorf("security key after rewrap: %v", err)
	}
}
