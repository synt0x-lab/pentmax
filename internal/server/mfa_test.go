package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/identity"
)

// Tokens of the MFA handler tests (43 base64url characters).
const (
	tokenAdminMFA   = "MMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMM"
	tokenAdminEnrol = "GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG"
	tokenClientMFA  = "KKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKK"
)

func newMFAEnv(t *testing.T) *usersEnv {
	t.Helper()
	e := newUsersEnv(t)
	partial := func(role identity.Role, step identity.Step) identity.Principal {
		return identity.Principal{
			UserID: testUserID, Email: "u@example.test", DisplayName: "U", Role: role,
			State: identity.StatePartial, AuthenticatedAt: usersNow, HasMFA: step != identity.StepMFAEnrolment, PendingStep: step,
		}
	}
	e.fake.sessions[tokenAdminMFA] = partial(identity.RoleAdmin, identity.StepMFAVerification)
	e.fake.sessions[tokenAdminEnrol] = partial(identity.RoleAdmin, identity.StepMFAEnrolment)
	e.fake.sessions[tokenClientMFA] = partial(identity.RoleClient, identity.StepMFAVerification)
	return e
}

func TestVerifySecondFactor(t *testing.T) {
	t.Parallel()

	e := newMFAEnv(t)
	for _, c := range []struct {
		name, path, body, token string
		status                  int
		code                    string
	}{
		{"wrong code", "/api/internal/session/mfa/verify", totpProof("000000"), tokenAdminMFA, http.StatusForbidden, codeInvalidSecondFactor},
		{"full session", "/api/internal/session/mfa/verify", totpProof(fakeCode), tokenAdminFresh, http.StatusConflict, codeWrongStep},
		{"missing code", "/api/internal/session/mfa/verify", `{"method":"totp"}`, tokenAdminMFA, http.StatusBadRequest, ""},
		{"code too long", "/api/internal/session/mfa/verify", totpProof(strings.Repeat("1", 65)), tokenAdminMFA, http.StatusBadRequest, ""},
		{"webauthn without credential", "/api/internal/session/mfa/verify", `{"method":"webauthn"}`, tokenAdminMFA, http.StatusBadRequest, ""},
		{"unknown field", "/api/internal/session/mfa/verify", `{"method":"totp","code":"123456","remember":true}`, tokenAdminMFA, http.StatusBadRequest, ""},
		{"password-change step", "/api/internal/session/mfa/verify", totpProof(fakeCode), tokenAdminPartial, http.StatusUnauthorized, ""},
	} {
		rec := e.do(t, http.MethodPost, c.path, c.body, withCookie(c.token))
		p := readProblem(t, rec.Body.String())
		if rec.Code != c.status || p.Code != c.code {
			t.Errorf("%s: %d %q, want %d %q (%s)", c.name, rec.Code, p.Code, c.status, c.code, rec.Body)
		}
		if sessionCookie(t, rec) != nil && rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: a failed verification set a cookie", c.name)
		}
	}

	for path, token := range map[string]string{
		"/api/internal/session/mfa/verify": tokenAdminMFA,
		"/api/portal/session/mfa/verify":   tokenClientMFA,
	} {
		rec := e.do(t, http.MethodPost, path, totpProof(fakeCode), withCookie(token))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
		}
		if c := sessionCookie(t, rec); c == nil || c.Value != tokenNew {
			t.Errorf("%s: the new session cookie was not set", path)
		}
		var s struct {
			State       string  `json:"state"`
			PendingStep *string `json:"pending_step"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &s); err != nil || s.State != "full" || s.PendingStep != nil {
			t.Errorf("%s: session = %s", path, rec.Body)
		}
	}
}

func TestSessionShowsPendingStep(t *testing.T) {
	t.Parallel()

	e := newMFAEnv(t)
	rec := e.do(t, http.MethodGet, "/api/internal/session", "", withCookie(tokenAdminEnrol))
	var s struct {
		State       string `json:"state"`
		PendingStep string `json:"pending_step"`
		HasMFA      bool   `json:"has_mfa"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &s); err != nil || s.State != "partial" || s.PendingStep != "mfa_enrolment" || s.HasMFA {
		t.Errorf("session = %d %s", rec.Code, rec.Body)
	}
}

// TestFactorChangesNeedRecentReauthentication: in a full session the own
// factors change only after a recent re-authentication; the
// set-up of a first factor in a partial session needs none.
func TestFactorChangesNeedRecentReauthentication(t *testing.T) {
	t.Parallel()

	e := newMFAEnv(t)
	cases := []struct {
		method, path, body string
	}{
		{http.MethodPost, "/api/internal/session/mfa/totp/setup", ""},
		{http.MethodPut, "/api/internal/session/mfa/totp", `{"code":"123456"}`},
		{http.MethodPost, "/api/internal/session/mfa/webauthn/registration-options", ""},
		{http.MethodPost, "/api/internal/session/mfa/webauthn/credentials", `{"name":"Key","credential":{"id":"x"}}`},
		{http.MethodDelete, "/api/internal/session/mfa/webauthn/credentials/" + targetOK.String(), ""},
		{http.MethodPost, "/api/internal/session/mfa/recovery-codes", ""},
	}
	for _, c := range cases {
		rec := e.do(t, c.method, c.path, c.body, withCookie(tokenAdminStale))
		if p := readProblem(t, rec.Body.String()); rec.Code != http.StatusForbidden || p.Code != codeReauthRequired {
			t.Errorf("%s %s (stale) = %d %+v, want 403 %s", c.method, c.path, rec.Code, p, codeReauthRequired)
		}
		if rec := e.do(t, c.method, c.path, c.body, withCookie(tokenAdminFresh)); rec.Code >= 300 {
			t.Errorf("%s %s (fresh) = %d %s", c.method, c.path, rec.Code, rec.Body)
		}
	}
	// The last factor cannot be removed (the fake's answer).
	rec := e.do(t, http.MethodDelete, "/api/internal/session/mfa/totp", "", withCookie(tokenAdminFresh))
	if p := readProblem(t, rec.Body.String()); rec.Code != http.StatusConflict || p.Code != codeLastFactor {
		t.Errorf("removing the last factor = %d %+v", rec.Code, p)
	}
	// Secrets and codes are not cached.
	for _, path := range []string{"/api/internal/session/mfa/totp/setup", "/api/internal/session/mfa/recovery-codes"} {
		rec := e.do(t, http.MethodPost, path, "", withCookie(tokenAdminFresh))
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: Cache-Control = %q", path, rec.Header().Get("Cache-Control"))
		}
	}
}

func TestFirstFactorCompletesSignIn(t *testing.T) {
	t.Parallel()

	e := newMFAEnv(t)
	rec := e.do(t, http.MethodPost, "/api/internal/session/mfa/totp/setup", "", withCookie(tokenAdminEnrol))
	var setup struct {
		Secret string `json:"secret"`
		QR     struct {
			Size int      `json:"size"`
			Rows []string `json:"rows"`
		} `json:"qr"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &setup); err != nil || rec.Code != http.StatusOK || setup.Secret == "" || setup.QR.Size != 21 {
		t.Fatalf("setup = %d %s", rec.Code, rec.Body)
	}

	rec = e.do(t, http.MethodPut, "/api/internal/session/mfa/totp", `{"code":"000000"}`, withCookie(tokenAdminEnrol))
	if p := readProblem(t, rec.Body.String()); rec.Code != http.StatusForbidden || p.Code != codeInvalidSecondFactor {
		t.Errorf("wrong code = %d %+v", rec.Code, p)
	}
	rec = e.do(t, http.MethodPut, "/api/internal/session/mfa/totp", `{"code":"123456"}`, withCookie(tokenAdminEnrol))
	if rec.Code != http.StatusOK {
		t.Fatalf("confirm = %d %s", rec.Code, rec.Body)
	}
	if c := sessionCookie(t, rec); c == nil || c.Value != tokenNew {
		t.Error("the full session cookie was not set")
	}
	var res struct {
		RecoveryCodes []string `json:"recovery_codes"`
		Session       struct {
			State string `json:"state"`
		} `json:"session"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil || len(res.RecoveryCodes) != 1 || res.Session.State != "full" {
		t.Errorf("enrolment = %s", rec.Body)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("recovery codes may be cached")
	}

	// Removing factors needs a full session.
	if rec := e.do(t, http.MethodDelete, "/api/internal/session/mfa/totp", "", withCookie(tokenAdminEnrol)); rec.Code != http.StatusUnauthorized {
		t.Errorf("removal in a partial session = %d", rec.Code)
	}
}

func TestResetUserMFA(t *testing.T) {
	t.Parallel()

	e := newMFAEnv(t)
	rec := e.do(t, http.MethodDelete, "/api/internal/users/"+targetOK.String()+"/mfa", "", withCookie(tokenAdminFresh))
	if rec.Code != http.StatusOK {
		t.Fatalf("reset = %d %s", rec.Code, rec.Body)
	}
	if want := "mfa-reset " + targetOK.String() + " " + testUserID.String() + " http"; len(e.users.calls) != 1 || e.users.calls[0] != want {
		t.Errorf("calls = %v, want %q", e.users.calls, want)
	}
	rec = e.do(t, http.MethodDelete, "/api/internal/users/"+targetSelf.String()+"/mfa", "", withCookie(tokenAdminFresh))
	if p := readProblem(t, rec.Body.String()); rec.Code != http.StatusForbidden || p.Code != codeSelf {
		t.Errorf("own reset = %d %+v", rec.Code, p)
	}
}
