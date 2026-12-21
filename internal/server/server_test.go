package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/logging"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newTestServer(t *testing.T, checks ...ReadinessCheck) (*Server, *syncBuffer) {
	t.Helper()
	logs := &syncBuffer{}
	log, err := logging.New(logs, logging.FormatJSON, slog.LevelDebug)
	if err != nil {
		t.Fatal(err)
	}
	return New(config.Default().Server, log, Options{Checks: checks}), logs
}

func do(t *testing.T, h http.Handler, method, target string, body io.Reader) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, target, body)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeProblem(t *testing.T, resp *httptest.ResponseRecorder) problem {
	t.Helper()
	if ct := resp.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Fatalf("Content-Type = %q, want application/problem+json", ct)
	}
	var p problem
	if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
		t.Fatalf("decoding problem: %v", err)
	}
	return p
}

// TestSecurityHeadersOnEveryResponse covers the acceptance criterion:
// security headers are present on every response, including errors and
// recovered panics.
func TestSecurityHeadersOnEveryResponse(t *testing.T) {
	t.Parallel()

	s, _ := newTestServer(t)
	s.router.Handle("GET /test/panic", policy.Public, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom")
	}))
	h := s.Handler()

	tests := []struct {
		method, target string
		wantStatus     int
	}{
		{http.MethodGet, "/healthz", http.StatusOK},
		{http.MethodHead, "/healthz", http.StatusOK},
		{http.MethodGet, "/readyz", http.StatusServiceUnavailable}, // not serving yet
		{http.MethodPost, "/healthz", http.StatusNotFound},
		{http.MethodGet, "/", http.StatusNotFound},
		{http.MethodGet, "/does/not/exist", http.StatusNotFound},
		{http.MethodGet, "/api/internal/engagements", http.StatusUnauthorized},
		{http.MethodDelete, "/api/portal/reports/1", http.StatusUnauthorized},
		{http.MethodGet, "/test/panic", http.StatusInternalServerError},
	}

	// The map is the expectation below, so the cross-origin isolation
	// headers are pinned here too.
	for k, want := range map[string]string{
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
		"Cross-Origin-Embedder-Policy": "require-corp",
	} {
		if securityHeaders[k] != want {
			t.Errorf("securityHeaders[%s] = %q, want %q", k, securityHeaders[k], want)
		}
	}

	for _, tt := range tests {
		t.Run(tt.method+" "+tt.target, func(t *testing.T) {
			t.Parallel()
			resp := do(t, h, tt.method, tt.target, nil)
			if resp.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", resp.Code, tt.wantStatus)
			}
			for k, want := range securityHeaders {
				if got := resp.Header().Get(k); got != want {
					t.Errorf("header %s = %q, want %q", k, got, want)
				}
			}
			if resp.Header().Get(headerRequestID) == "" {
				t.Errorf("missing %s header", headerRequestID)
			}
		})
	}
}

// TestDenyByDefault covers the acceptance criterion: all routes except
// health deny by default.
func TestDenyByDefault(t *testing.T) {
	t.Parallel()

	log := slog.New(slog.DiscardHandler)
	s := New(config.Default().Server, log, Options{SPA: testSPA()})

	// Health endpoints, the static SPA (shells and bundles contain no data)
	// and the endpoints that establish or end a session are the only public
	// routes; accepting a portal invitation establishes one, inspecting it
	// precedes that.
	publicAllowed := map[string]bool{
		patternHealthz: true, patternReadyz: true,
		patternAssets: true, patternPortal: true, patternFallback: true,
		"POST /api/internal/session": true, "DELETE /api/internal/session": true,
		"POST /api/portal/session": true, "DELETE /api/portal/session": true,
		"POST /api/portal/invitation/inspect": true, "POST /api/portal/invitation/accept": true,
		// Password reset: before sign-in by definition.
		"GET /api/internal/password-reset": true, "POST /api/internal/password-reset": true,
		"POST /api/internal/password-reset/confirm": true,
		"GET /api/portal/password-reset":            true, "POST /api/portal/password-reset": true,
		"POST /api/portal/password-reset/confirm": true,
	}
	// A partial session may only read the session and complete its pending
	// step; the authorization matrix checks each step's routes.
	partialAllowed := map[string]bool{}
	for _, surface := range []string{"internal", "portal"} {
		for _, route := range []string{
			"GET /session", "PUT /session/password",
			"POST /session/mfa/verify", "POST /session/mfa/webauthn/assertion-options",
			"GET /session/mfa", "POST /session/mfa/totp/setup", "PUT /session/mfa/totp",
			"POST /session/mfa/webauthn/registration-options", "POST /session/mfa/webauthn/credentials",
		} {
			method, path, _ := strings.Cut(route, " ")
			partialAllowed[method+" /api/"+surface+path] = true
		}
	}
	partialPolicies := map[string]bool{
		policy.InternalSession.Name(): true, policy.PortalSession.Name(): true,
		policy.InternalPasswordChange.Name(): true, policy.PortalPasswordChange.Name(): true,
		policy.InternalMFAVerification.Name(): true, policy.PortalMFAVerification.Name(): true,
		policy.InternalMFAEnrolment.Name(): true, policy.PortalMFAEnrolment.Name(): true,
	}
	for _, r := range s.Routes() {
		if r.Policy == policy.Public.Name() && !publicAllowed[r.Pattern] {
			t.Errorf("route %q uses the public policy; only health, static SPA, sign-in/out, invitation and password reset routes may", r.Pattern)
		}
		if partialPolicies[r.Policy] != partialAllowed[r.Pattern] {
			t.Errorf("route %q has policy %q; only the session and pending-step routes accept partial sessions",
				r.Pattern, r.Policy)
		}
		if r.Policy == "" {
			t.Errorf("route %q has no policy", r.Pattern)
		}
	}

	h := s.Handler()
	methods := []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}
	paths := []string{
		"/api/internal/", "/api/internal/users", "/api/internal/a/b/c",
		"/api/portal/", "/api/portal/reports", "/api/portal/x/../../api/internal/users",
	}
	for _, m := range methods {
		for _, p := range paths {
			resp := do(t, h, m, p, nil)
			if resp.Code < 300 {
				t.Errorf("%s %s = %d; anonymous request must be denied", m, p, resp.Code)
			}
		}
	}

	resp := do(t, h, http.MethodGet, "/api/internal/users", nil)
	if p := decodeProblem(t, resp); p.Status != http.StatusUnauthorized || p.RequestID == "" {
		t.Errorf("problem = %+v, want 401 with request ID", p)
	}
}

func TestRouterRejectsMissingPolicyOrHandler(t *testing.T) {
	t.Parallel()

	assertPanics := func(name string, f func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Errorf("%s: expected panic", name)
			}
		}()
		f()
	}
	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	assertPanics("nil policy", func() { NewRouter().Handle("GET /x", nil, ok) })
	assertPanics("nil handler", func() { NewRouter().Handle("GET /x", policy.Public, nil) })
	assertPanics("conflicting pattern", func() {
		rt := NewRouter()
		rt.Handle("GET /x", policy.Public, ok)
		rt.Handle("GET /x", policy.Public, ok)
	})
}

type fixedPolicy policy.Decision

func (fixedPolicy) Name() string                           { return "fixed" }
func (p fixedPolicy) Decide(*http.Request) policy.Decision { return policy.Decision(p) }

func TestEnforceFailsClosed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		decision policy.Decision
		want     int
	}{
		{"allow", policy.Allow, http.StatusTeapot},
		{"deny is 404 (no existence oracle)", policy.Deny, http.StatusNotFound},
		{"unauthenticated is 401", policy.Unauthenticated, http.StatusUnauthorized},
		{"unknown decision fails closed", policy.Decision(99), http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rt := NewRouter()
			rt.Handle("GET /x", fixedPolicy(tt.decision), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusTeapot)
			}))
			if resp := do(t, rt, http.MethodGet, "/x", nil); resp.Code != tt.want {
				t.Errorf("status = %d, want %d", resp.Code, tt.want)
			}
		})
	}
}

func TestRequestID(t *testing.T) {
	t.Parallel()

	s, logs := newTestServer(t)
	h := s.Handler()

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/internal/x", nil)
	req.Header.Set(headerRequestID, "attacker\nforged")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	id1 := rec.Header().Get(headerRequestID)

	id2 := do(t, h, http.MethodGet, "/healthz", nil).Header().Get(headerRequestID)

	if id1 == "" || id1 == id2 {
		t.Errorf("request IDs must be unique and non-empty: %q, %q", id1, id2)
	}
	if strings.Contains(id1, "attacker") {
		t.Errorf("inbound request ID was trusted: %q", id1)
	}
	if !strings.Contains(logs.String(), `"request_id":"`+id1+`"`) {
		t.Errorf("access log does not contain request ID %s:\n%s", id1, logs)
	}
	if strings.Contains(logs.String(), "forged") {
		t.Errorf("inbound request ID reached the log")
	}
}

func TestAccessLog(t *testing.T) {
	t.Parallel()

	const canary = "CANARY-TOKEN-91b2c3"
	s, logs := newTestServer(t)
	do(t, s.Handler(), http.MethodGet, "/api/internal/reset?token="+canary, nil)

	out := logs.String()
	if strings.Contains(out, canary) {
		t.Errorf("query string leaked into logs:\n%s", out)
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &rec); err != nil {
		t.Fatalf("access log is not a single JSON record: %v\n%s", err, out)
	}
	for k, want := range map[string]any{
		"msg": "http request", "method": "GET", "route": patternInternalAPI,
		"path": "/api/internal/reset", "status": float64(http.StatusUnauthorized),
	} {
		if rec[k] != want {
			t.Errorf("log field %s = %v, want %v", k, rec[k], want)
		}
	}
}

func TestRecoverPanic(t *testing.T) {
	t.Parallel()

	s, logs := newTestServer(t)
	s.router.Handle("GET /test/panic", policy.Public, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("internal detail")
	}))

	resp := do(t, s.Handler(), http.MethodGet, "/test/panic", nil)
	p := decodeProblem(t, resp)
	if p.Status != http.StatusInternalServerError || strings.Contains(p.Detail, "internal detail") {
		t.Errorf("problem = %+v; want 500 without internal details", p)
	}
	if out := logs.String(); !strings.Contains(out, "panic while handling request") || !strings.Contains(out, "stack") {
		t.Errorf("panic not logged with stack:\n%s", out)
	}
}

func TestRecoverRepanicsErrAbortHandler(t *testing.T) {
	t.Parallel()

	s, _ := newTestServer(t)
	s.router.Handle("GET /test/abort", policy.Public, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	}))

	defer func() {
		if v := recover(); v != http.ErrAbortHandler { //nolint:errorlint // identity comparison intended.
			t.Errorf("recovered %v, want http.ErrAbortHandler", v)
		}
	}()
	do(t, s.Handler(), http.MethodGet, "/test/abort", nil)
}

func TestMaxBody(t *testing.T) {
	t.Parallel()

	logs := &syncBuffer{}
	log, err := logging.New(logs, logging.FormatJSON, slog.LevelInfo)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default().Server
	cfg.MaxBodyBytes = 1024
	s := New(cfg, log, Options{})
	s.router.Handle("POST /test/echo", policy.Public, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))

	if resp := do(t, s.Handler(), http.MethodPost, "/test/echo", strings.NewReader(strings.Repeat("a", 1024))); resp.Code != http.StatusNoContent {
		t.Errorf("body at limit: status %d, want 204", resp.Code)
	}
	if resp := do(t, s.Handler(), http.MethodPost, "/test/echo", strings.NewReader(strings.Repeat("a", 1025))); resp.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("body over limit: status %d, want 413", resp.Code)
	}
}

func TestHTTPServerIsHardened(t *testing.T) {
	t.Parallel()

	s, _ := newTestServer(t)
	srv := s.httpServer()
	cfg := config.Default().Server

	if srv.ReadHeaderTimeout != cfg.ReadHeaderTimeout || srv.ReadHeaderTimeout <= 0 {
		t.Errorf("ReadHeaderTimeout = %s", srv.ReadHeaderTimeout)
	}
	if srv.ReadTimeout != cfg.ReadTimeout || srv.ReadTimeout <= 0 {
		t.Errorf("ReadTimeout = %s", srv.ReadTimeout)
	}
	if srv.WriteTimeout != cfg.WriteTimeout || srv.WriteTimeout <= 0 {
		t.Errorf("WriteTimeout = %s", srv.WriteTimeout)
	}
	if srv.IdleTimeout != cfg.IdleTimeout || srv.IdleTimeout <= 0 {
		t.Errorf("IdleTimeout = %s", srv.IdleTimeout)
	}
	if srv.MaxHeaderBytes != cfg.MaxHeaderBytes || srv.MaxHeaderBytes <= 0 {
		t.Errorf("MaxHeaderBytes = %d", srv.MaxHeaderBytes)
	}
	if srv.ErrorLog == nil {
		t.Error("ErrorLog must be routed to slog")
	}
}

func TestServeReadinessAndGracefulShutdown(t *testing.T) {
	t.Parallel()

	var failing bool
	var mu sync.Mutex
	check := func(context.Context) error {
		mu.Lock()
		defer mu.Unlock()
		if failing {
			return errors.New("database unreachable: secret-host-detail")
		}
		return nil
	}
	s, logs := newTestServer(t, check)

	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()

	base := "http://" + ln.Addr().String()
	client := &http.Client{Timeout: 5 * time.Second}
	// get performs a real HTTP request and returns status and body.
	get := func(path string) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(body)
	}

	waitFor(t, func() bool { code, _ := get("/readyz"); return code == http.StatusOK })

	mu.Lock()
	failing = true
	mu.Unlock()
	code, body := get("/readyz")
	if code != http.StatusServiceUnavailable {
		t.Errorf("readyz with failing check = %d, want 503", code)
	}
	if strings.Contains(body, "secret-host-detail") {
		t.Errorf("readiness failure detail exposed to client: %s", body)
	}
	if !strings.Contains(logs.String(), "readiness check failed") {
		t.Error("readiness failure not logged")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve() = %v, want nil after graceful shutdown", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("server did not shut down")
	}
	if s.ready.Load() {
		t.Error("server still reports ready after shutdown")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition not met within 5s")
}
