package server

import (
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

const (
	testAppShell    = `<!doctype html><title>app</title><script type="module" src="/assets/app-abc123.js"></script>`
	testPortalShell = `<!doctype html><title>portal</title><script type="module" src="/assets/portal-def456.js"></script>`
)

func testSPA() fstest.MapFS {
	return fstest.MapFS{
		"index.html":               {Data: []byte(testAppShell)},
		"portal/index.html":        {Data: []byte(testPortalShell)},
		"assets/app-abc123.js":     {Data: []byte("console.log('app')")},
		"assets/app-abc123.css":    {Data: []byte("body{}")},
		"assets/logo-1a2b.svg":     {Data: []byte("<svg/>")},
		"assets/blob-9z.bin":       {Data: []byte{0, 1}},
		"favicon.svg":              {Data: []byte("<svg/>")},
		"robots.txt":               {Data: []byte("User-agent: *\nDisallow: /\n")},
		".vite/manifest.json":      {Data: []byte("{}")},
		".gitkeep":                 {Data: nil},
		"assets/nested/x-1.js":     {Data: []byte("1")},
		"assets/.hidden-secret.js": {Data: []byte("nope")},
	}
}

func newSPAServer(t *testing.T, fsys fstest.MapFS) http.Handler {
	t.Helper()
	return New(config.Default().Server, slog.New(slog.DiscardHandler), Options{SPA: fsys}).Handler()
}

func TestSPARoutes(t *testing.T) {
	t.Parallel()

	h := newSPAServer(t, testSPA())
	tests := []struct {
		name, method, target string
		wantStatus           int
		wantBody             string // substring
		wantType             string // Content-Type prefix
		wantCache            string
		wantSPACSP           bool
	}{
		{"app root", "GET", "/", 200, "<title>app</title>", "text/html", "no-store", true},
		{"client route", "GET", "/engagements/123", 200, "<title>app</title>", "text/html", "no-store", true},
		{"client route HEAD", "HEAD", "/about", 200, "", "text/html", "no-store", true},
		{"portal root", "GET", "/portal/", 200, "<title>portal</title>", "text/html", "no-store", true},
		{"portal client route", "GET", "/portal/reports/42", 200, "<title>portal</title>", "text/html", "no-store", true},
		{"portal missing file", "GET", "/portal/missing.js", 404, `"status":404`, "application/problem+json", "no-store", false},
		{"hashed js", "GET", "/assets/app-abc123.js", 200, "console.log", "text/javascript", cacheImmutable, false},
		{"hashed css", "GET", "/assets/app-abc123.css", 200, "body{}", "text/css", cacheImmutable, false},
		{"svg", "GET", "/assets/logo-1a2b.svg", 200, "<svg/>", "image/svg+xml", cacheImmutable, false},
		{"unknown extension", "GET", "/assets/blob-9z.bin", 200, "", "application/octet-stream", cacheImmutable, false},
		{"nested asset", "GET", "/assets/nested/x-1.js", 200, "1", "text/javascript", cacheImmutable, false},
		{"missing asset is not html", "GET", "/assets/gone-000.js", 404, `"status":404`, "application/problem+json", "no-store", false},
		{"asset directory", "GET", "/assets/", 404, `"status":404`, "application/problem+json", "no-store", false},
		{"hidden asset", "GET", "/assets/.hidden-secret.js", 404, "", "application/problem+json", "no-store", false},
		{"public file", "GET", "/favicon.svg", 200, "<svg/>", "image/svg+xml", cacheRevalidate, false},
		{"robots", "GET", "/robots.txt", 200, "Disallow: /", "text/plain", cacheRevalidate, false},
		{"missing file at root", "GET", "/wp-login.php", 404, "", "application/problem+json", "no-store", false},
		{"build manifest is private", "GET", "/.vite/manifest.json", 404, "", "application/problem+json", "no-store", false},
		{"placeholder is private", "GET", "/.gitkeep", 404, "", "application/problem+json", "no-store", false},
		{"html file not served directly", "GET", "/portal/index.html", 404, "", "application/problem+json", "no-store", false},
		{"post to client route", "POST", "/about", 404, "", "application/problem+json", "no-store", false},
		{"delete root", "DELETE", "/", 404, "", "application/problem+json", "no-store", false},
		{"api stays json", "GET", "/api/internal/session", 401, `"status":401`, "application/problem+json", "no-store", false},
		{"api namespace never gets the shell /api", "GET", "/api", 404, `"status":404`, "application/problem+json", "no-store", false},
		{"api namespace never gets the shell /api/", "GET", "/api/", 404, `"status":404`, "application/problem+json", "no-store", false},
		{"api namespace never gets the shell /api/v1/users", "GET", "/api/v1/users", 404, `"status":404`, "application/problem+json", "no-store", false},
		{"health untouched", "GET", "/healthz", 200, `"ok"`, "application/json", "no-store", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			resp := do(t, h, tt.method, tt.target, nil)
			if resp.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d (body %q)", resp.Code, tt.wantStatus, resp.Body.String())
			}
			if !strings.Contains(resp.Body.String(), tt.wantBody) {
				t.Errorf("body = %q, want it to contain %q", resp.Body.String(), tt.wantBody)
			}
			if ct := resp.Header().Get("Content-Type"); !strings.HasPrefix(ct, tt.wantType) {
				t.Errorf("Content-Type = %q, want prefix %q", ct, tt.wantType)
			}
			if cc := resp.Header().Get("Cache-Control"); cc != tt.wantCache {
				t.Errorf("Cache-Control = %q, want %q", cc, tt.wantCache)
			}
			csp := resp.Header().Get("Content-Security-Policy")
			if tt.wantSPACSP && csp != SPACSP {
				t.Errorf("CSP = %q, want SPA CSP", csp)
			}
			if !tt.wantSPACSP && csp != securityHeaders["Content-Security-Policy"] {
				t.Errorf("CSP = %q, want the strict API CSP", csp)
			}
			if resp.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Error("missing nosniff")
			}
		})
	}
}

func TestSPAPathTraversal(t *testing.T) {
	t.Parallel()

	h := newSPAServer(t, testSPA())
	for _, target := range []string{
		"/assets/../index.html", "/assets/..%2findex.html", "/assets/%2e%2e/index.html",
		"/..%2f..%2fetc/passwd", "/assets/..\\index.html",
	} {
		resp := do(t, h, http.MethodGet, target, nil)
		if resp.Code == http.StatusOK && strings.HasPrefix(resp.Header().Get("Content-Type"), "text/javascript") {
			t.Errorf("GET %s served a file outside the asset tree", target)
		}
		if strings.Contains(resp.Body.String(), "root:") {
			t.Errorf("GET %s leaked a host file", target)
		}
	}
}

func TestSPANotBuilt(t *testing.T) {
	t.Parallel()

	h := newSPAServer(t, fstest.MapFS{".gitkeep": {Data: nil}})
	for _, target := range []string{"/", "/about", "/portal/"} {
		resp := do(t, h, http.MethodGet, target, nil)
		if resp.Code != http.StatusServiceUnavailable {
			t.Errorf("GET %s = %d, want 503 when the frontend is not built", target, resp.Code)
		}
		if p := decodeProblem(t, resp); p.Detail != "The web interface is not available." {
			t.Errorf("GET %s problem detail = %q", target, p.Detail)
		}
	}
}

func TestNoSPAKeepsJSON404(t *testing.T) {
	t.Parallel()

	s, _ := newTestServer(t)
	if resp := do(t, s.Handler(), http.MethodGet, "/about", nil); resp.Code != http.StatusNotFound {
		t.Errorf("GET /about without SPA = %d, want 404", resp.Code)
	}
}

func TestFsPath(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		want string
		ok   bool
	}{
		"/":                    {".", true},
		"":                     {".", true},
		"/assets/a.js":         {"assets/a.js", true},
		"/assets/../x":         {"x", true}, // cleaned before validation
		"/.vite/manifest.json": {"", false},
		"/assets/.x":           {"", false},
		"/a//b":                {"a/b", true},
	}
	for in, tt := range tests {
		got, ok := fsPath(in)
		if got != tt.want || ok != tt.ok {
			t.Errorf("fsPath(%q) = %q, %v; want %q, %v", in, got, ok, tt.want, tt.ok)
		}
	}
}

func TestSPACSPIsStrict(t *testing.T) {
	t.Parallel()

	for _, forbidden := range []string{"unsafe-inline", "unsafe-eval", "unsafe-hashes", "data:", "blob:", "*", "http:", "https:"} {
		if strings.Contains(SPACSP, forbidden) {
			t.Errorf("SPA CSP contains %q", forbidden)
		}
	}
	for _, required := range []string{
		"default-src 'none'", "script-src 'self'", "frame-ancestors 'none'", "base-uri 'none'",
		"object-src 'none'", "require-trusted-types-for 'script'", "trusted-types 'none'",
	} {
		if !strings.Contains(SPACSP, required) {
			t.Errorf("SPA CSP lacks %q", required)
		}
	}
}

func TestHandleFallbackRules(t *testing.T) {
	t.Parallel()

	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	mustPanic := func(name string, f func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Errorf("%s: expected panic", name)
			}
		}()
		f()
	}
	mustPanic("nil policy", func() { NewRouter().HandleFallback(nil, ok) })
	mustPanic("twice", func() {
		rt := NewRouter()
		rt.HandleFallback(policy.Public, ok)
		rt.HandleFallback(policy.Public, ok)
	})
}
