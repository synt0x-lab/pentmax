//go:build integration

package auth

import (
	"bytes"
	"encoding/base32"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/mfa"
	"github.com/synt0x-lab/pentmax/internal/session"
)

// syncBuffer is a bytes.Buffer safe for concurrent log writes.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestCanarySecretsNeverLogged covers the acceptance criterion "canary
// secrets never appear in logs": every credential flow runs with canary
// passwords, and neither the application log (debug level, with audit
// forwarding) nor any stored audit column may contain a password, a session
// token, a password hash, a TOTP secret or code, or a recovery code.
func TestCanarySecretsNeverLogged(t *testing.T) {
	t.Parallel()

	const (
		canaryPassword = "CANARY-pw-6d1f wanders 83 lanterns" //nolint:gosec // G101: canary test fixture. gitleaks:allow
		canaryNew      = "CANARY-new-9a4e rides 27 comets"
		canaryWrong    = "CANARY-wrong-2b7c sleeps 51 harbors"
		canaryEmail    = "CANARY-typo-5e8a@example.test"
	)

	pool := mysqlServer.AppDB(t)
	logs := &syncBuffer{}
	logger := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c := &clock{t: time.Date(2026, 11, 16, 9, 0, 0, 0, time.UTC)}
	sessions := session.NewManager(pool, session.Config{IdleTimeout: 30 * time.Minute, AbsoluteTimeout: 12 * time.Hour}, c.now)
	ring, err := mfa.NewKeyring(bytes.Repeat([]byte{2, 7, 1, 8, 2, 8, 1, 8}, 4))
	if err != nil {
		t.Fatal(err)
	}
	factors, err := mfa.NewService(mfa.Options{
		DB: pool, Keys: ring, Issuer: "Pentmax", RPID: testRPID, Origins: []string{testOrigin}, Now: c.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(Options{
		DB: pool, Hasher: newHasher(fastParams), Sessions: sessions,
		Throttle: ThrottleConfig{MaxFailures: 10, Lockout: time.Minute, LockoutMax: 10 * time.Minute},
		Audit:    audittest.New(t, pool, logger, c.now), MFA: factors, Log: logger, Now: c.now,
	})
	meta := session.Meta{ClientIP: "198.51.100.77", UserAgent: "go-test"}

	if _, err := createUser(t.Context(), svc, NewUser{
		// Not "canary": the password policy rejects passwords containing
		// the address or name.
		Email: "owl@example.test", DisplayName: "Owl", Role: identity.RolePentester, Password: canaryPassword,
	}); err != nil {
		t.Fatal(err)
	}

	var tokens []string
	signIn := func(email, password string, wantOK bool) SignInResult {
		t.Helper()
		res, err := svc.SignIn(t.Context(), identity.SurfaceInternal, email, password, meta)
		if (err == nil) != wantOK {
			t.Fatalf("SignIn(%s) error = %v, want success %v", email, err, wantOK)
		}
		if res.Token != "" {
			tokens = append(tokens, res.Token)
		}
		return res
	}

	// Failures of every kind, including a password typed into the e-mail
	// field and an over-long input.
	signIn("owl@example.test", canaryWrong, false)
	signIn(canaryEmail, canaryPassword, false)
	signIn(canaryPassword, canaryPassword, false)
	signIn("owl@example.test", strings.Repeat("CANARY-long-", 200), false)

	// The first factor: a TOTP authenticator, which yields recovery codes.
	partial := signIn("owl@example.test", canaryPassword, true)
	setup, err := svc.BeginTOTP(t.Context(), partial.Principal)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
	if err != nil {
		t.Fatal(err)
	}
	code := func() string { return mfa.TOTPCode(secret, mfa.TOTPStep(c.now())) }
	var usedCodes []string
	enrolled, err := svc.ConfirmTOTP(t.Context(), partial.Principal, partial.Token, code(), meta)
	if err != nil {
		t.Fatal(err)
	}
	usedCodes = append(usedCodes, code())
	res := *enrolled.Session
	tokens = append(tokens, res.Token)

	c.advance(10 * time.Minute)
	totp := mfa.Proof{Method: mfa.MethodTOTP, Code: code()}
	if err := svc.Reauthenticate(t.Context(), res.Principal, res.Token, canaryWrong, totp, meta); err == nil {
		t.Fatal("re-authentication with a wrong password succeeded")
	}
	if err := svc.Reauthenticate(t.Context(), res.Principal, res.Token, canaryPassword, totp, meta); err != nil {
		t.Fatal(err)
	}
	usedCodes = append(usedCodes, totp.Code)
	if _, err := svc.ChangeOwnPassword(t.Context(), res.Principal, res.Token, canaryWrong, canaryNew, meta); err == nil {
		t.Fatal("password change with a wrong current password succeeded")
	}
	changed, err := svc.ChangeOwnPassword(t.Context(), res.Principal, res.Token, canaryPassword, canaryNew, meta)
	if err != nil {
		t.Fatal(err)
	}
	tokens = append(tokens, changed.Token)
	p := changed.Principal
	if err := svc.SignOut(t.Context(), changed.Token, &p, meta); err != nil {
		t.Fatal(err)
	}

	// Signing in with a recovery code, and a used one again.
	for i, wantOK := range []bool{true, false} {
		again := signIn("owl@example.test", canaryNew, true)
		_, err := svc.VerifySecondFactor(t.Context(), again.Principal, again.Token,
			mfa.Proof{Method: mfa.MethodRecoveryCode, Code: enrolled.RecoveryCodes[0]}, meta)
		if (err == nil) != wantOK {
			t.Fatalf("recovery code use %d: %v", i+1, err)
		}
	}

	// Every stored audit column as text.
	rows, err := pool.QueryContext(t.Context(), `
		SELECT CONCAT_WS('|', seq, occurred_at, action, outcome, source, HEX(actor_id), HEX(target_id),
		                 client_ip, request_id, details, key_id, HEX(prev_hash), HEX(hash))
		FROM audit_events ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var stored strings.Builder
	n := 0
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		stored.WriteString(line + "\n")
		n++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	// 4 failed sign-ins, 3 sign-ins, the enrolment, 2 re-authentications, 2
	// password changes, sign-out, 2 second-factor attempts: the flows really
	// ran and were audited.
	if n < 15 {
		t.Fatalf("only %d audit events recorded:\n%s", n, stored.String())
	}
	if !strings.Contains(logs.String(), `"audit":true`) {
		t.Fatalf("audit events were not forwarded to the log:\n%s", logs.String())
	}

	secrets := map[string]string{
		"password":       canaryPassword,
		"new password":   canaryNew,
		"wrong password": canaryWrong,
		"typed e-mail":   canaryEmail,
		"canary marker":  "CANARY",
		"Argon2id hash":  "argon2id",
	}
	codes := map[string]string{}
	for i, tok := range tokens {
		secrets[fmt.Sprintf("session token %d", i+1)] = tok
	}
	secrets["TOTP secret"] = setup.Secret
	secrets["otpauth URI"] = "otpauth://"
	for i, rc := range enrolled.RecoveryCodes {
		secrets[fmt.Sprintf("recovery code %d", i+1)] = rc
		secrets[fmt.Sprintf("normalized recovery code %d", i+1)] = strings.ReplaceAll(rc, "-", "")
	}
	for i, tc := range usedCodes {
		// A six-digit code may occur by chance in hashes or timestamps; only
		// the details and messages are checked for it below.
		codes[fmt.Sprintf("TOTP code %d", i+1)] = `"` + tc + `"`
	}
	for where, text := range map[string]string{"audit table": stored.String(), "application log": logs.String()} {
		for what, secret := range secrets {
			if secret != "" && strings.Contains(strings.ToLower(text), strings.ToLower(secret)) {
				t.Errorf("%s contains the %s:\n%s", where, what, text)
			}
		}
		for what, quoted := range codes {
			if strings.Contains(text, quoted) || strings.Contains(text, ":"+strings.Trim(quoted, `"`)+`"`) {
				t.Errorf("%s contains the %s:\n%s", where, what, text)
			}
		}
	}
	audittest.Verify(t, pool)
}
