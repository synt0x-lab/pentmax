package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/mfa"
	"github.com/synt0x-lab/pentmax/internal/session"
)

// Valid-format session tokens (43 base64url characters).
const (
	tokenAdmin  = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	tokenClient = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	tokenBroken = "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE"
	tokenNew    = "NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN"
)

var testUserID = func() id.ID {
	u, err := id.New()
	if err != nil {
		panic(err)
	}
	return u
}()

// fakeAuth implements SessionAuthenticator and Authenticator.
type fakeAuth struct {
	mu       sync.Mutex
	sessions map[string]identity.Principal
	signIns  []string // "surface email meta.ClientIP"
	signOuts []string
	lookups  int
}

func newFakeAuth() *fakeAuth {
	return &fakeAuth{sessions: map[string]identity.Principal{
		tokenAdmin: {
			UserID: testUserID, Email: "admin@example.test", DisplayName: "Ada Admin",
			Role: identity.RoleAdmin, State: identity.StateFull,
		},
		tokenClient: {
			UserID: testUserID, Email: "client@example.test", DisplayName: "Cl Ient",
			Role: identity.RoleClient, State: identity.StateFull,
		},
	}}
}

func (f *fakeAuth) Authenticate(_ context.Context, token string) (identity.Principal, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookups++
	if token == tokenBroken {
		return identity.Principal{}, errors.New("database down")
	}
	p, ok := f.sessions[token]
	if !ok {
		return identity.Principal{}, session.ErrNoSession
	}
	return p, nil
}

func (f *fakeAuth) SignIn(_ context.Context, s identity.Surface, email, password string, meta session.Meta) (auth.SignInResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signIns = append(f.signIns, s.String()+" "+email+" "+meta.ClientIP)
	if email == "admin@example.test" && password == "right password" {
		return auth.SignInResult{Token: tokenNew, Principal: f.sessions[tokenAdmin]}, nil
	}
	if email == "client@example.test" && password == "right password" && s == identity.SurfacePortal {
		return auth.SignInResult{Token: tokenNew, Principal: f.sessions[tokenClient]}, nil
	}
	if email == "boom@example.test" {
		return auth.SignInResult{}, errors.New("db exploded: secret detail")
	}
	return auth.SignInResult{}, auth.ErrInvalidCredentials
}

func (f *fakeAuth) SignOut(_ context.Context, token string, _ *identity.Principal, _ session.Meta) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signOuts = append(f.signOuts, token)
	return nil
}

// Passwords and the TOTP code understood by the fake for re-authentication,
// password changes and second factors.
const (
	fakeRight  = "right password"
	fakeLocked = "locked account"
	fakeWeak   = "weak"
	fakeCode   = "123456"
)

func (f *fakeAuth) Reauthenticate(_ context.Context, _ identity.Principal, token, password string, proof mfa.Proof, _ session.Meta) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch password {
	case fakeRight:
		if proof.Method != mfa.MethodTOTP || proof.Code != fakeCode {
			return auth.ErrInvalidSecondFactor
		}
		pr := f.sessions[token]
		pr.AuthenticatedAt = usersNow // the clock of the user-administration tests
		f.sessions[token] = pr
		return nil
	case fakeLocked:
		return auth.ErrAccountLocked
	default:
		return auth.ErrInvalidCredentials
	}
}

func (f *fakeAuth) VerifySecondFactor(_ context.Context, p identity.Principal, _ string, proof mfa.Proof, _ session.Meta) (auth.SignInResult, error) {
	if p.State != identity.StatePartial || p.PendingStep != identity.StepMFAVerification {
		return auth.SignInResult{}, auth.ErrWrongStep
	}
	if proof.Code != fakeCode {
		return auth.SignInResult{}, mfa.ErrInvalidProof
	}
	np := p
	np.State, np.PendingStep = identity.StateFull, identity.StepNone
	return auth.SignInResult{Token: tokenNew, Principal: np}, nil
}

func (f *fakeAuth) MFAStatus(context.Context, identity.Principal) (mfa.Status, error) {
	return mfa.Status{RecoveryCodes: 7}, nil
}

func (f *fakeAuth) BeginAssertion(context.Context, identity.Principal, string) (json.RawMessage, error) {
	return json.RawMessage(`{"challenge":"abc"}`), nil
}

func (f *fakeAuth) BeginTOTP(context.Context, identity.Principal) (mfa.TOTPSetup, error) {
	return mfa.TOTPSetup{Secret: "SECRET", URI: "otpauth://totp/x", QR: mfa.QR{Size: 21, Rows: []string{"1"}}}, nil
}

func (f *fakeAuth) ConfirmTOTP(_ context.Context, p identity.Principal, _, code string, _ session.Meta) (auth.EnrolResult, error) {
	if code != fakeCode {
		return auth.EnrolResult{}, mfa.ErrInvalidProof
	}
	return f.enrolled(p), nil
}

func (f *fakeAuth) BeginRegistration(context.Context, identity.Principal, string) (json.RawMessage, error) {
	return json.RawMessage(`{"challenge":"xyz"}`), nil
}

func (f *fakeAuth) FinishRegistration(_ context.Context, p identity.Principal, _, _ string, _ []byte, _ session.Meta) (auth.EnrolResult, error) {
	res := f.enrolled(p)
	res.CredentialID = testUserID
	return res, nil
}

// enrolled mimics auth.Service.enrol: the first factor of a partial session
// completes the sign-in.
func (f *fakeAuth) enrolled(p identity.Principal) auth.EnrolResult {
	if p.State != identity.StatePartial {
		return auth.EnrolResult{}
	}
	np := p
	np.State, np.PendingStep, np.HasMFA = identity.StateFull, identity.StepNone, true
	return auth.EnrolResult{
		RecoveryCodes: []string{"AAAA-BBBB-CCCC-DDDD"},
		Session:       &auth.SignInResult{Token: tokenNew, Principal: np},
	}
}

func (f *fakeAuth) RemoveTOTP(context.Context, identity.Principal, session.Meta) error {
	return mfa.ErrLastFactor
}

func (f *fakeAuth) RemoveCredential(context.Context, identity.Principal, id.ID, session.Meta) error {
	return nil
}

func (f *fakeAuth) NewRecoveryCodes(context.Context, identity.Principal, session.Meta) ([]string, error) {
	return []string{"EEEE-FFFF-GGGG-HHHH"}, nil
}

func (f *fakeAuth) ChangeOwnPassword(_ context.Context, p identity.Principal, _, current, next string, _ session.Meta) (auth.SignInResult, error) {
	switch {
	case next == fakeWeak:
		return auth.SignInResult{}, &auth.PolicyError{Violations: []string{auth.ViolationTooShort}}
	case next == current:
		return auth.SignInResult{}, auth.ErrSamePassword
	case current == fakeLocked:
		return auth.SignInResult{}, auth.ErrAccountLocked
	case current != fakeRight:
		return auth.SignInResult{}, auth.ErrInvalidCredentials
	}
	np := p
	np.State, np.PasswordChangeRequired, np.PendingStep = identity.StateFull, false, identity.StepNone
	return auth.SignInResult{Token: tokenNew, Principal: np}, nil
}

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type authEnv struct {
	h     http.Handler
	fake  *fakeAuth
	clock *testClock
	srv   *Server
}

func newAuthEnv(t *testing.T, mutate func(*config.Server)) *authEnv {
	t.Helper()
	cfg := config.Default().Server
	if mutate != nil {
		mutate(&cfg)
	}
	fake := newFakeAuth()
	clock := &testClock{t: time.Unix(1_700_000_000, 0)}
	s := New(cfg, slog.New(slog.DiscardHandler), Options{
		Sessions:        fake,
		Auth:            fake,
		LoginRate:       LoginRate{Limit: 3, Window: time.Minute},
		LoginLimiterNow: clock.now,
		SPA:             testSPA(),
	})
	return &authEnv{h: s.Handler(), fake: fake, clock: clock, srv: s}
}

type reqOpt func(*http.Request)

func withCookie(token string) reqOpt {
	return func(r *http.Request) {
		// A request cookie: Secure/HttpOnly/SameSite are response attributes.
		r.AddCookie(&http.Cookie{Name: session.CookieName, Value: token}) //nolint:gosec // G124: request cookie.
	}
}

func withHeader(k, v string) reqOpt {
	return func(r *http.Request) { r.Header.Set(k, v) }
}

func withRemote(addr string) reqOpt {
	return func(r *http.Request) { r.RemoteAddr = addr }
}

func (e *authEnv) do(t *testing.T, method, target, body string, opts ...reqOpt) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body != "" {
		req = httptest.NewRequestWithContext(t.Context(), method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequestWithContext(t.Context(), method, target, nil)
	}
	for _, o := range opts {
		o(req)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func sessionCookie(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == session.CookieName {
			return c
		}
	}
	return nil
}

const signInBody = `{"email":"admin@example.test","password":"right password"}`

func TestSignInSetsHardenedCookie(t *testing.T) {
	t.Parallel()

	e := newAuthEnv(t, nil)
	rec := e.do(t, http.MethodPost, "/api/internal/session", signInBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201: %s", rec.Code, rec.Body)
	}

	raw := rec.Header().Get("Set-Cookie")
	for _, want := range []string{session.CookieName + "=" + tokenNew, "Path=/", "HttpOnly", "Secure", "SameSite=Lax"} {
		if !strings.Contains(raw, want) {
			t.Errorf("Set-Cookie %q lacks %q", raw, want)
		}
	}
	for _, unwanted := range []string{"Domain=", "Expires=", "Max-Age="} {
		if strings.Contains(raw, unwanted) {
			t.Errorf("Set-Cookie %q must not contain %q", raw, unwanted)
		}
	}

	var body struct {
		User                   map[string]any `json:"user"`
		State                  string         `json:"state"`
		PasswordChangeRequired bool           `json:"password_change_required"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	user := body.User
	if user["email"] != "admin@example.test" || user["role"] != "admin" || user["id"] != testUserID.String() {
		t.Errorf("unexpected user %v", user)
	}
	if body.State != "full" || body.PasswordChangeRequired {
		t.Errorf("state = %q, password_change_required = %v", body.State, body.PasswordChangeRequired)
	}
	if strings.Contains(rec.Body.String(), fakeRight) || strings.Contains(rec.Body.String(), tokenNew) {
		t.Error("response body contains the password or the token")
	}
}

func TestPortalSignInUsesPortalSchema(t *testing.T) {
	t.Parallel()

	e := newAuthEnv(t, nil)
	rec := e.do(t, http.MethodPost, "/api/portal/session", `{"email":"client@example.test","password":"right password"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	var body struct {
		User map[string]any `json:"user"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if _, leaks := body.User["id"]; leaks {
		t.Error("portal response exposes the internal user id")
	}
	if _, leaks := body.User["role"]; leaks {
		t.Error("portal response exposes the role")
	}
	if e.fake.signIns[0] != "portal client@example.test 192.0.2.1" {
		t.Errorf("sign-in call = %q", e.fake.signIns[0])
	}
}

func TestSignInFailuresAreGeneric(t *testing.T) {
	t.Parallel()

	e := newAuthEnv(t, nil)
	var details []string
	for _, body := range []string{
		`{"email":"admin@example.test","password":"wrong"}`,
		`{"email":"nobody@example.test","password":"right password"}`,
		`{"email":"client@example.test","password":"right password"}`, // client on internal surface
	} {
		e.clock.advance(time.Hour) // stay below the rate limit
		rec := e.do(t, http.MethodPost, "/api/internal/session", body)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: status = %d, want 401", body, rec.Code)
		}
		if sessionCookie(t, rec) != nil {
			t.Errorf("%s: failed sign-in set a cookie", body)
		}
		p := decodeProblem(t, rec)
		details = append(details, p.Title+"|"+p.Detail)
	}
	for _, d := range details[1:] {
		if d != details[0] {
			t.Errorf("failure responses differ: %q vs %q", d, details[0])
		}
	}

	rec := e.do(t, http.MethodPost, "/api/internal/session", `{"email":"boom@example.test","password":"x"}`)
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret detail") {
		t.Errorf("internal error: status %d body %s", rec.Code, rec.Body)
	}
}

func TestSignInRejectsInvalidBodies(t *testing.T) {
	t.Parallel()

	e := newAuthEnv(t, nil)
	tests := map[string]string{ //nolint:gosec // G101: invalid request bodies, no credentials.
		"unknown field (mass assignment)": `{"email":"admin@example.test","password":"right password","role":"admin"}`,
		"trailing data":                   signInBody + `{}`,
		"trailing garbage":                signInBody + ` x`,
		"missing password":                `{"email":"admin@example.test"}`,
		"empty password":                  `{"email":"admin@example.test","password":""}`,
		"email too long":                  `{"email":"` + strings.Repeat("a", 250) + `@x.test","password":"p"}`,
		"password too long":               `{"email":"admin@example.test","password":"` + strings.Repeat("p", 513) + `"}`,
		"wrong type":                      `{"email":"admin@example.test","password":12}`,
		"not an object":                   `[]`,
		"not json":                        `email=admin`,
	}
	for name, body := range tests {
		rec := e.do(t, http.MethodPost, "/api/internal/session", body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", name, rec.Code)
		}
	}
	if len(e.fake.signIns) != 0 {
		t.Errorf("invalid bodies reached the authenticator: %v", e.fake.signIns)
	}
}

// TestCrossOriginRequestsRejected covers the acceptance criterion
// "cross-origin state-changing requests rejected".
func TestCrossOriginRequestsRejected(t *testing.T) {
	t.Parallel()

	e := newAuthEnv(t, nil)
	tests := []struct {
		name string
		opts []reqOpt
		want int
	}{
		{"cross-site fetch metadata", []reqOpt{withHeader("Sec-Fetch-Site", "cross-site")}, http.StatusForbidden},
		{"same-site (sibling subdomain)", []reqOpt{withHeader("Sec-Fetch-Site", "same-site")}, http.StatusForbidden},
		{"foreign Origin without fetch metadata", []reqOpt{withHeader("Origin", "https://evil.example")}, http.StatusForbidden},
		{"same-origin", []reqOpt{withHeader("Sec-Fetch-Site", "same-origin")}, http.StatusCreated},
		{"matching Origin", []reqOpt{withHeader("Origin", "http://example.com")}, http.StatusCreated},
		{"non-browser client", nil, http.StatusCreated},
	}
	for _, tt := range tests {
		e.clock.advance(time.Hour)
		rec := e.do(t, http.MethodPost, "/api/internal/session", signInBody, tt.opts...)
		if rec.Code != tt.want {
			t.Errorf("%s: status = %d, want %d", tt.name, rec.Code, tt.want)
		}
	}

	// Sign-out is state-changing as well.
	rec := e.do(t, http.MethodDelete, "/api/portal/session", "", withCookie(tokenClient),
		withHeader("Sec-Fetch-Site", "cross-site"))
	if rec.Code != http.StatusForbidden {
		t.Errorf("cross-site sign-out: status = %d, want 403", rec.Code)
	}

	// Cross-site GET (top-level navigation) is allowed by design; GET never
	// changes state.
	rec = e.do(t, http.MethodGet, "/api/internal/session", "", withCookie(tokenAdmin),
		withHeader("Sec-Fetch-Site", "cross-site"))
	if rec.Code != http.StatusOK {
		t.Errorf("cross-site GET: status = %d, want 200", rec.Code)
	}
}

func TestStateChangingAPIRequiresJSON(t *testing.T) {
	t.Parallel()

	e := newAuthEnv(t, nil)
	for _, ct := range []string{"text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", ""} {
		rec := e.do(t, http.MethodPost, "/api/internal/session", signInBody, withHeader("Content-Type", ct))
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Errorf("Content-Type %q: status = %d, want 415", ct, rec.Code)
		}
	}
	rec := e.do(t, http.MethodPost, "/api/internal/session", signInBody, withHeader("Content-Type", "application/json; charset=utf-8"))
	if rec.Code != http.StatusCreated {
		t.Errorf("JSON with charset: status = %d, want 201", rec.Code)
	}
}

// TestSignInRateLimit covers "throttling triggers at configured limits" for
// the per-client limit (the per-account lockout is an integration test).
func TestSignInRateLimit(t *testing.T) {
	t.Parallel()

	e := newAuthEnv(t, nil)
	bad := `{"email":"admin@example.test","password":"wrong"}`
	for i := range 3 {
		if rec := e.do(t, http.MethodPost, "/api/internal/session", bad); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status = %d, want 401", i+1, rec.Code)
		}
	}
	rec := e.do(t, http.MethodPost, "/api/portal/session", signInBody) // the limit spans both surfaces
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("attempt 4: status = %d, want 429", rec.Code)
	}
	if ra := rec.Header().Get("Retry-After"); ra != "20" {
		t.Errorf("Retry-After = %q, want 20 (window/limit)", ra)
	}
	if len(e.fake.signIns) != 3 {
		t.Errorf("rate-limited attempt reached the authenticator")
	}

	// Another client is not affected.
	if rec := e.do(t, http.MethodPost, "/api/internal/session", bad, withRemote("198.51.100.20:1234")); rec.Code != http.StatusUnauthorized {
		t.Errorf("other client: status = %d, want 401", rec.Code)
	}

	e.clock.advance(20 * time.Second)
	if rec := e.do(t, http.MethodPost, "/api/internal/session", signInBody); rec.Code != http.StatusCreated {
		t.Errorf("after refill: status = %d, want 201", rec.Code)
	}
}

func TestSignInRateLimitUsesTrustedProxyHeader(t *testing.T) {
	t.Parallel()

	e := newAuthEnv(t, func(c *config.Server) { c.TrustedProxies = "172.30.0.0/24" })
	bad := `{"email":"admin@example.test","password":"wrong"}`
	proxy := withRemote("172.30.0.2:5555")

	for i := range 3 {
		e.do(t, http.MethodPost, "/api/internal/session", bad, proxy, withHeader("X-Forwarded-For", "203.0.113.1"))
		_ = i
	}
	if rec := e.do(t, http.MethodPost, "/api/internal/session", bad, proxy, withHeader("X-Forwarded-For", "203.0.113.1")); rec.Code != http.StatusTooManyRequests {
		t.Errorf("same client behind proxy: status = %d, want 429", rec.Code)
	}
	// A different client behind the same proxy has its own budget, and a
	// spoofed entry left of the real client does not help the attacker.
	if rec := e.do(t, http.MethodPost, "/api/internal/session", bad, proxy, withHeader("X-Forwarded-For", "203.0.113.2")); rec.Code != http.StatusUnauthorized {
		t.Errorf("other client behind proxy: status = %d, want 401", rec.Code)
	}
	if rec := e.do(t, http.MethodPost, "/api/internal/session", bad, proxy, withHeader("X-Forwarded-For", "9.9.9.9, 203.0.113.1")); rec.Code != http.StatusTooManyRequests {
		t.Errorf("spoofed X-Forwarded-For prefix: status = %d, want 429", rec.Code)
	}
	if got := e.fake.signIns[0]; !strings.HasSuffix(got, " 203.0.113.1") {
		t.Errorf("client address passed to sign-in = %q", got)
	}

	// From an untrusted peer the header is ignored entirely.
	direct := newAuthEnv(t, func(c *config.Server) { c.TrustedProxies = "172.30.0.0/24" })
	for i := range 4 {
		rec := direct.do(t, http.MethodPost, "/api/internal/session", bad, withRemote("198.51.100.9:1"),
			withHeader("X-Forwarded-For", "10.0.0."+string(rune('1'+i))))
		if i == 3 && rec.Code != http.StatusTooManyRequests {
			t.Errorf("rotating X-Forwarded-For from an untrusted peer bypassed the limit: %d", rec.Code)
		}
	}
}

func TestSessionMiddlewareAndPolicies(t *testing.T) {
	t.Parallel()

	e := newAuthEnv(t, nil)
	tests := []struct {
		name        string
		target      string
		opts        []reqOpt
		want        int
		clearCookie bool
	}{
		{"internal without cookie", "/api/internal/session", nil, http.StatusUnauthorized, false},
		{"internal admin", "/api/internal/session", []reqOpt{withCookie(tokenAdmin)}, http.StatusOK, false},
		{"internal with client session", "/api/internal/session", []reqOpt{withCookie(tokenClient)}, http.StatusNotFound, false},
		{"internal unknown token", "/api/internal/session", []reqOpt{withCookie(tokenNew)}, http.StatusUnauthorized, true},
		{"internal malformed token", "/api/internal/session", []reqOpt{withCookie("x")}, http.StatusUnauthorized, true},
		{"portal client", "/api/portal/session", []reqOpt{withCookie(tokenClient)}, http.StatusOK, false},
		{"portal with admin session", "/api/portal/session", []reqOpt{withCookie(tokenAdmin)}, http.StatusNotFound, false},
		{"unknown internal path, signed in", "/api/internal/nope", []reqOpt{withCookie(tokenAdmin)}, http.StatusNotFound, false},
		{"unknown internal path, anonymous", "/api/internal/nope", nil, http.StatusUnauthorized, false},
		{"lookup error fails closed", "/api/internal/session", []reqOpt{withCookie(tokenBroken)}, http.StatusServiceUnavailable, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rec := e.do(t, http.MethodGet, tt.target, "", tt.opts...)
			if rec.Code != tt.want {
				t.Errorf("status = %d, want %d", rec.Code, tt.want)
			}
			c := sessionCookie(t, rec)
			if cleared := c != nil && c.MaxAge < 0; cleared != tt.clearCookie {
				t.Errorf("cookie cleared = %v, want %v", cleared, tt.clearCookie)
			}
		})
	}
}

func TestSessionLookupOnlyForAPI(t *testing.T) {
	t.Parallel()

	e := newAuthEnv(t, nil)
	e.do(t, http.MethodGet, "/assets/app.js", "", withCookie(tokenAdmin))
	e.do(t, http.MethodGet, "/", "", withCookie(tokenAdmin))
	e.do(t, http.MethodGet, "/healthz", "", withCookie(tokenAdmin))
	if e.fake.lookups != 0 {
		t.Errorf("non-API requests caused %d session lookups", e.fake.lookups)
	}
}

func TestSignOut(t *testing.T) {
	t.Parallel()

	e := newAuthEnv(t, nil)
	rec := e.do(t, http.MethodDelete, "/api/internal/session", "", withCookie(tokenAdmin))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	if c := sessionCookie(t, rec); c == nil || c.MaxAge >= 0 || c.Value != "" {
		t.Errorf("cookie not cleared: %+v", c)
	}
	if len(e.fake.signOuts) != 1 || e.fake.signOuts[0] != tokenAdmin {
		t.Errorf("sign-out calls = %v", e.fake.signOuts)
	}

	// Without a session it still succeeds (idempotent).
	if rec := e.do(t, http.MethodDelete, "/api/portal/session", ""); rec.Code != http.StatusNoContent {
		t.Errorf("anonymous sign-out: status = %d, want 204", rec.Code)
	}
}

func TestUnsupportedMethodsOnSessionDoNotLeak(t *testing.T) {
	t.Parallel()

	e := newAuthEnv(t, nil)
	for _, m := range []string{http.MethodPut, http.MethodPatch} {
		rec := e.do(t, m, "/api/internal/session", "")
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s anonymous: status = %d, want 401 (no 405 oracle)", m, rec.Code)
		}
	}
}

// TestAccessLogRouteWithSession: the session middleware derives a new
// request, on which ServeMux records the pattern. The access log must still
// report the matched route (regression: it logged "route":"" for every
// signed-in request).
func TestAccessLogRouteWithSession(t *testing.T) {
	t.Parallel()

	logs := &syncBuffer{}
	log := slog.New(slog.NewJSONHandler(logs, nil))
	fake := newFakeAuth()
	h := New(config.Default().Server, log, Options{Sessions: fake, Auth: fake, SPA: testSPA()}).Handler()

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/internal/session", nil)
	withCookie(tokenAdmin)(req)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	var entry map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(logs.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err == nil && m["msg"] == "http request" {
			entry = m
		}
	}
	if entry == nil || entry["route"] != "GET /api/internal/session" {
		t.Errorf("access log route = %v, want %q\n%s", entry["route"], "GET /api/internal/session", logs)
	}
}
