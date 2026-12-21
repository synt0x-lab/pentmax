package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/synt0x-lab/pentmax/internal/apitoken"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// Test tokens of the fake service; not credentials.
//
//nolint:gosec // G101: fixtures.
const (
	bearerWrite  = "pmx_write-token"
	bearerRead   = "pmx_read-token"
	bearerBroken = "pmx_broken"
)

var (
	tokenOK      = mustID("01900000-0000-7000-8000-0000000000c1")
	tokenMissing = mustID("01900000-0000-7000-8000-0000000000c2")
	tokenOwner   = mustID("01900000-0000-7000-8000-0000000000c3")
)

// fakeTokens is a TokenAdmin that records its calls.
type fakeTokens struct {
	mu     sync.Mutex
	calls  []string
	create apitoken.Input
	err    error // returned by Create
}

func (f *fakeTokens) note(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
}

func (f *fakeTokens) Authenticate(_ context.Context, token string) (identity.Principal, error) {
	p := identity.Principal{
		UserID: testUserID, Email: "pete@example.test", Role: identity.RolePentester,
		State: identity.StateToken, HasMFA: true, TokenID: tokenOK,
	}
	switch token {
	case bearerWrite:
		p.TokenScope = identity.TokenWrite
		return p, nil
	case bearerRead:
		p.TokenScope = identity.TokenRead
		return p, nil
	case bearerBroken:
		return identity.Principal{}, errors.New("database down")
	}
	return identity.Principal{}, apitoken.ErrInvalidToken
}

func (f *fakeTokens) Create(_ context.Context, a audit.Actor, p identity.Principal, in apitoken.Input) (apitoken.Created, error) {
	f.note("create " + p.UserID.String() + " " + a.UserID.String() + " " + a.Source)
	f.mu.Lock()
	f.create = in
	f.mu.Unlock()
	if f.err != nil {
		return apitoken.Created{}, f.err
	}
	return apitoken.Created{
		Token:  apitoken.Token{ID: tokenOK, Name: in.Name, Scope: in.Scope, CreatedAt: usersNow, ExpiresAt: usersNow.Add(24 * time.Hour)},
		Secret: "pmx_secret",
	}, nil
}

func (f *fakeTokens) List(_ context.Context, owner id.ID) ([]apitoken.Token, error) {
	f.note("list " + owner.String())
	used := usersNow
	return []apitoken.Token{{
		ID: tokenOK, Name: "CI", Scope: identity.TokenRead, CreatedAt: usersNow, ExpiresAt: usersNow.Add(time.Hour), LastUsedAt: &used,
	}}, nil
}

func (f *fakeTokens) Revoke(_ context.Context, a audit.Actor, owner, tid id.ID) error {
	f.note("revoke " + owner.String() + " " + tid.String() + " " + a.UserID.String())
	if tid == tokenMissing {
		return apitoken.ErrNotFound
	}
	return nil
}

func (f *fakeTokens) Config() apitoken.Config {
	return apitoken.Config{DefaultLifetime: 30 * 24 * time.Hour, MaxLifetime: 90 * 24 * time.Hour, MaxPerUser: 20}
}

type tokensEnv struct {
	*usersEnv
	tokens      *fakeTokens
	engagements *tripwire
}

func newTokensEnv(t *testing.T) *tokensEnv {
	t.Helper()
	u := newUsersEnv(t)
	tokens, backend := &fakeTokens{}, &tripwire{}
	clock := &testClock{t: usersNow}
	s := New(config.Default().Server, slog.New(slog.DiscardHandler), Options{
		Sessions: u.fake, Auth: u.fake, Users: u.users, Tokens: tokens, SPA: testSPA(),
		Engagements: engagementTripwire{backend},
		LoginRate:   LoginRate{Limit: 3, Window: time.Minute}, TokenLimiterNow: clock.now,
		Now: func() time.Time { return usersNow },
	})
	u.authEnv = &authEnv{h: s.Handler(), fake: u.fake, srv: s, clock: clock}
	return &tokensEnv{usersEnv: u, tokens: tokens, engagements: backend}
}

func withBearer(token string) reqOpt { return withHeader("Authorization", "Bearer "+token) }

func TestBearerTokens(t *testing.T) {
	t.Parallel()

	e := newTokensEnv(t)
	// A valid token reaches the routes that accept it, as its user.
	rec := e.do(t, http.MethodGet, "/api/internal/engagements", "", withBearer(bearerRead))
	if rec.Code != http.StatusOK || e.engagements.calls.Load() != 1 {
		t.Fatalf("read token on a read route = %d (%d calls): %s", rec.Code, e.engagements.calls.Load(), rec.Body)
	}
	// The scheme is case-insensitive (RFC 9110).
	if rec := e.do(t, http.MethodGet, "/api/internal/engagements", "", withHeader("Authorization", "bearer "+bearerRead)); rec.Code != http.StatusOK {
		t.Errorf("lower-case scheme = %d", rec.Code)
	}
	// Every other route does not exist for it, sessions and token
	// management included.
	for _, c := range []struct{ method, path, body string }{
		{http.MethodGet, "/api/internal/session", ""},
		{http.MethodGet, "/api/internal/session/tokens", ""},
		{http.MethodPost, "/api/internal/session/tokens", `{"name":"x","scope":"read"}`},
		{http.MethodGet, "/api/internal/users", ""},
		{http.MethodPost, "/api/internal/engagements", `{}`},
		{http.MethodGet, "/api/internal/no-such-route", ""},
		{http.MethodGet, "/api/portal/engagements", ""},
	} {
		if rec := e.do(t, c.method, c.path, c.body, withBearer(bearerWrite)); rec.Code != http.StatusNotFound {
			t.Errorf("token on %s %s = %d, want 404", c.method, c.path, rec.Code)
		}
	}
	if len(e.tokens.calls) != 0 {
		t.Errorf("a token reached token management: %v", e.tokens.calls)
	}
	// A read token cannot write.
	if rec := e.do(t, http.MethodPost, "/api/internal/engagements/"+targetOK.String()+"/findings", `{"title":"x"}`,
		withBearer(bearerRead)); rec.Code != http.StatusNotFound {
		t.Errorf("read token on a write route = %d, want 404", rec.Code)
	}
	// One credential per request.
	rec = e.do(t, http.MethodGet, "/api/internal/engagements", "", withBearer(bearerRead), withCookie(tokenAdminFresh))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("cookie and token = %d, want 400", rec.Code)
	}
	// The lookup failing is not the caller's fault.
	if rec := e.do(t, http.MethodGet, "/api/internal/engagements", "", withBearer(bearerBroken)); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("broken lookup = %d, want 503", rec.Code)
	}
	// Outside the API the header is ignored.
	if rec := e.do(t, http.MethodGet, "/", "", withBearer("nonsense")); rec.Code != http.StatusOK {
		t.Errorf("SPA with a bad token = %d, want 200", rec.Code)
	}
	// Signing out with a token ends no session and records nothing.
	if rec := e.do(t, http.MethodDelete, "/api/internal/session", "", withBearer(bearerWrite)); rec.Code != http.StatusNoContent {
		t.Errorf("sign-out with a token = %d", rec.Code)
	}
}

func TestBearerTokenFailures(t *testing.T) {
	t.Parallel()

	e := newTokensEnv(t)
	for _, header := range []string{"Bearer pmx_unknown", "Basic dXNlcjpwYXNz", "Bearer", "pmx_unknown"} {
		rec := e.do(t, http.MethodGet, "/api/internal/engagements", "", withHeader("Authorization", header), withRemote("192.0.2.1:1"))
		if rec.Code == http.StatusTooManyRequests {
			break // the limit of 3 is reached by the fourth header; checked below
		}
		if rec.Code != http.StatusUnauthorized || !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Bearer") {
			t.Errorf("Authorization %q = %d %q, want 401 with a Bearer challenge", header, rec.Code, rec.Header().Get("WWW-Authenticate"))
		}
	}
	// After three failures the address is blocked, even with a valid token.
	rec := e.do(t, http.MethodGet, "/api/internal/engagements", "", withBearer(bearerRead), withRemote("192.0.2.1:1"))
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Errorf("after the limit = %d (Retry-After %q), want 429", rec.Code, rec.Header().Get("Retry-After"))
	}
	if e.engagements.calls.Load() != 0 {
		t.Error("a blocked request reached the backend")
	}
	// Other addresses are not affected, and valid tokens never count.
	for range 5 {
		if rec := e.do(t, http.MethodGet, "/api/internal/engagements", "", withBearer(bearerRead), withRemote("192.0.2.2:1")); rec.Code != http.StatusOK {
			t.Fatalf("another address = %d", rec.Code)
		}
	}
	e.clock.advance(time.Minute)
	if rec := e.do(t, http.MethodGet, "/api/internal/engagements", "", withBearer(bearerRead), withRemote("192.0.2.1:1")); rec.Code != http.StatusOK {
		t.Errorf("after the window = %d", rec.Code)
	}
}

func TestTokenManagement(t *testing.T) {
	t.Parallel()

	e := newTokensEnv(t)
	rec := e.do(t, http.MethodGet, "/api/internal/session/tokens", "", withCookie(tokenPentester))
	var list struct {
		Items []struct {
			ID         string `json:"id"`
			Scope      string `json:"scope"`
			LastUsedAt string `json:"last_used_at"`
		} `json:"items"`
		Default int `json:"default_lifetime_days"`
		Max     int `json:"max_lifetime_days"`
		PerUser int `json:"max_per_user"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("list = %d %v: %s", rec.Code, err, rec.Body)
	}
	if len(list.Items) != 1 || list.Items[0].Scope != "read" || list.Items[0].LastUsedAt == "" ||
		list.Default != 30 || list.Max != 90 || list.PerUser != 20 {
		t.Errorf("list = %+v", list)
	}

	// Creating needs a recent re-authentication, before the body is read.
	body := `{"name":"CI upload","scope":"write","expires_in_days":7}`
	rec = e.do(t, http.MethodPost, "/api/internal/session/tokens", body, withCookie(tokenAdminStale))
	if p := readProblem(t, rec.Body.String()); rec.Code != http.StatusForbidden || p.Code != codeReauthRequired {
		t.Errorf("stale create = %d %+v", rec.Code, p)
	}
	if len(e.tokens.calls) != 1 {
		t.Fatalf("calls = %v", e.tokens.calls)
	}
	rec = e.do(t, http.MethodPost, "/api/internal/session/tokens", body, withCookie(tokenAdminFresh))
	var created struct {
		Secret string `json:"secret"`
		Token  struct {
			Name, Scope string
		} `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || rec.Code != http.StatusCreated ||
		created.Secret != "pmx_secret" || created.Token.Name != "CI upload" || created.Token.Scope != "write" {
		t.Fatalf("create = %d %v: %s", rec.Code, err, rec.Body)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	if e.tokens.create != (apitoken.Input{Name: "CI upload", Scope: identity.TokenWrite, Days: 7}) {
		t.Errorf("input = %+v", e.tokens.create)
	}
	want := "create " + testUserID.String() + " " + testUserID.String() + " http"
	if e.tokens.calls[1] != want {
		t.Errorf("call = %q, want %q", e.tokens.calls[1], want)
	}
	// Without a lifetime the service's default applies (Days 0); an
	// explicit 0, unknown fields and a missing body are refused.
	e.do(t, http.MethodPost, "/api/internal/session/tokens", `{"name":"n","scope":"read"}`, withCookie(tokenAdminFresh))
	if e.tokens.create.Days != 0 {
		t.Errorf("default lifetime: %+v", e.tokens.create)
	}
	calls := len(e.tokens.calls)
	for _, bad := range []string{`{"name":"n","scope":"read","expires_in_days":0}`, `{"name":"n","scope":"read","secret":"x"}`, ``} {
		if rec := e.do(t, http.MethodPost, "/api/internal/session/tokens", bad, withCookie(tokenAdminFresh)); rec.Code != http.StatusBadRequest {
			t.Errorf("body %q = %d, want 400", bad, rec.Code)
		}
	}
	if len(e.tokens.calls) != calls {
		t.Errorf("an invalid body reached the service: %v", e.tokens.calls[calls:])
	}

	// The service's refusals.
	for _, c := range []struct {
		err         error
		status      int
		code, field string
	}{
		{&apitoken.FieldError{Field: "name", Reason: apitoken.ReasonTooLong}, http.StatusBadRequest, codeInvalidField, "name"},
		{apitoken.ErrTooMany, http.StatusConflict, codeTooManyTokens, ""},
	} {
		e.tokens.err = c.err
		rec := e.do(t, http.MethodPost, "/api/internal/session/tokens", `{"name":"n","scope":"read"}`, withCookie(tokenAdminFresh))
		var p struct{ Code, Field string }
		_ = json.Unmarshal(rec.Body.Bytes(), &p)
		if rec.Code != c.status || p.Code != c.code || p.Field != c.field {
			t.Errorf("%v = %d %+v", c.err, rec.Code, p)
		}
	}

	// Revoking: the own token by the signed-in user, any by an admin.
	rec = e.do(t, http.MethodDelete, "/api/internal/session/tokens/"+tokenOK.String(), "", withCookie(tokenPentester))
	if rec.Code != http.StatusNoContent || !slices.Contains(e.tokens.calls, "revoke "+testUserID.String()+" "+tokenOK.String()+" "+testUserID.String()) {
		t.Errorf("revoke own = %d %v", rec.Code, e.tokens.calls)
	}
	if rec := e.do(t, http.MethodDelete, "/api/internal/session/tokens/"+tokenMissing.String(), "", withCookie(tokenPentester)); rec.Code != http.StatusNotFound {
		t.Errorf("revoke missing = %d", rec.Code)
	}
	rec = e.do(t, http.MethodDelete, "/api/internal/users/"+tokenOwner.String()+"/tokens/"+tokenOK.String(), "", withCookie(tokenAdminStale))
	if rec.Code != http.StatusNoContent || !slices.Contains(e.tokens.calls, "revoke "+tokenOwner.String()+" "+tokenOK.String()+" "+testUserID.String()) {
		t.Errorf("admin revoke = %d %v", rec.Code, e.tokens.calls)
	}
	rec = e.do(t, http.MethodGet, "/api/internal/users/"+tokenOwner.String()+"/tokens", "", withCookie(tokenAdminStale))
	if rec.Code != http.StatusOK || !slices.Contains(e.tokens.calls, "list "+tokenOwner.String()) {
		t.Errorf("admin list = %d %v", rec.Code, e.tokens.calls)
	}
	// Pentesters do not manage other users' tokens.
	if rec := e.do(t, http.MethodGet, "/api/internal/users/"+tokenOwner.String()+"/tokens", "", withCookie(tokenPentester)); rec.Code != http.StatusNotFound {
		t.Errorf("pentester lists another user's tokens: %d", rec.Code)
	}
}

// TestTokenRoutesMatchContract keeps the contract and the route policies
// in step: an operation accepts a token (x-token-scope and the token
// security scheme) exactly when its route's policy does.
func TestTokenRoutesMatchContract(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../../api/internal.openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	type operation struct {
		Scope    string                `yaml:"x-token-scope"`
		Security []map[string][]string `yaml:"security"`
	}
	var spec struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	contract := map[string]string{}
	for path, item := range spec.Paths {
		for method, node := range item {
			if method == "parameters" {
				continue
			}
			var op operation
			if err := node.Decode(&op); err != nil {
				t.Fatalf("%s %s: %v", method, path, err)
			}
			token := slices.ContainsFunc(op.Security, func(s map[string][]string) bool { _, ok := s["token"]; return ok })
			if token != (op.Scope != "") {
				t.Errorf("%s %s: x-token-scope %q but token security %v", method, path, op.Scope, token)
			}
			if op.Scope != "" {
				contract[strings.ToUpper(method)+" /api/internal"+path] = op.Scope
			}
		}
	}

	routes := map[string]string{}
	for _, r := range newTokensEnv(t).srv.Routes() {
		switch r.Policy {
		case policy.InternalRead.Name():
			routes[r.Pattern] = string(identity.TokenRead)
		case policy.InternalWrite.Name():
			routes[r.Pattern] = string(identity.TokenWrite)
		}
	}
	if len(routes) == 0 {
		t.Fatal("no route accepts tokens")
	}
	for pattern, scope := range routes {
		if contract[pattern] != scope {
			t.Errorf("route %s accepts %s tokens, the contract says %q", pattern, scope, contract[pattern])
		}
	}
	for op, scope := range contract {
		if routes[op] != scope {
			t.Errorf("the contract lets %s tokens use %s, its route says %q", scope, op, routes[op])
		}
	}
}

func TestBearerToken(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		headers []string
		token   string
		present bool
	}{
		{nil, "", false},
		{[]string{"Bearer abc"}, "abc", true},
		{[]string{"BEARER  abc "}, "abc", true},
		{[]string{"Basic abc"}, "", true},
		{[]string{"Bearer"}, "", true},
		{[]string{"Bearer a", "Bearer b"}, "", true},
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		for _, h := range c.headers {
			r.Header.Add("Authorization", h)
		}
		if token, present := bearerToken(r); token != c.token || present != c.present {
			t.Errorf("%q = %q, %v", c.headers, token, present)
		}
	}
}
