package server

import (
	"io/fs"
	"net/http"
	"path"
	"strings"

	"github.com/synt0x-lab/pentmax/internal/policy"
)

const (
	patternAssets = "GET /assets/"
	patternPortal = "GET /portal/"

	appIndex    = "index.html"
	portalIndex = "portal/index.html"

	// SPACSP is the Content-Security-Policy of the HTML documents.
	// Everything comes from the same origin; no inline scripts or styles, no
	// eval, no data: URLs (Vite inlining is disabled), no plugins, no
	// framing. Trusted Types make the browser reject DOM-XSS sinks such as
	// innerHTML assignments; no policy may be created ('none') until the
	// reviewed sanitizing component exists.
	SPACSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; " +
		"font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; " +
		"form-action 'self'; frame-ancestors 'none'; object-src 'none'; " +
		"require-trusted-types-for 'script'; trusted-types 'none'"

	// cacheImmutable is used for content-hashed build assets.
	cacheImmutable = "public, max-age=31536000, immutable"
	// cacheRevalidate is used for unhashed public files (favicon, robots).
	cacheRevalidate = "no-cache"
)

// contentTypes maps the file extensions the build produces to media types.
// A fixed table instead of mime.TypeByExtension: on Windows the latter
// consults the registry, which may map .js to text/plain and break module
// scripts. Unknown extensions are served as application/octet-stream
// (together with nosniff, never rendered).
var contentTypes = map[string]string{
	".css":         "text/css; charset=utf-8",
	".js":          "text/javascript; charset=utf-8",
	".json":        "application/json",
	".map":         "application/json",
	".svg":         "image/svg+xml",
	".png":         "image/png",
	".ico":         "image/x-icon",
	".webp":        "image/webp",
	".woff2":       "font/woff2",
	".txt":         "text/plain; charset=utf-8",
	".webmanifest": "application/manifest+json",
}

// spa serves the embedded single-page applications.
type spa struct {
	fsys fs.FS
}

// registerSPA registers the asset route, the portal shell and the
// application shell as fallback. All are public: the shells and bundles
// contain no data; data is only reachable through the API with its own
// policies.
func registerSPA(rt *Router, fsys fs.FS) {
	s := &spa{fsys: fsys}
	rt.Handle(patternAssets, policy.Public, http.HandlerFunc(s.serveAsset))
	rt.Handle(patternPortal, policy.Public, http.HandlerFunc(s.servePortal))
	rt.HandleFallback(policy.Public, http.HandlerFunc(s.serveFallback))
}

// serveAsset serves a content-hashed build file or a 404 problem; never the
// HTML shell, so a missing script is not answered with HTML.
func (s *spa) serveAsset(w http.ResponseWriter, r *http.Request) {
	name, ok := fsPath(r.URL.Path)
	if !ok || !s.serveFile(w, r, name, cacheImmutable) {
		writeProblem(w, r, http.StatusNotFound, "")
	}
}

// serveFallback handles every request that matches no other route: GET and
// HEAD for client-side routes get the application shell; existing public
// files (favicon, robots.txt) are served as files; anything that looks like
// a file but does not exist, and every other method, gets a 404 problem.
func (s *spa) serveFallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead || isAPIPath(r.URL.Path) {
		writeProblem(w, r, http.StatusNotFound, "")
		return
	}
	name, ok := fsPath(r.URL.Path)
	if !ok {
		writeProblem(w, r, http.StatusNotFound, "")
		return
	}
	if name != "." {
		if s.serveFile(w, r, name, cacheRevalidate) {
			return
		}
		if path.Ext(name) != "" {
			writeProblem(w, r, http.StatusNotFound, "")
			return
		}
	}
	s.shell(appIndex).ServeHTTP(w, r)
}

// isAPIPath reports whether p is in the API namespace (/api, /api/…, in
// any case). An unknown API path answers with a problem, never with the
// application shell: a client expecting JSON must not get HTML with a 200.
func isAPIPath(p string) bool {
	p = strings.ToLower(p)
	return p == "/api" || strings.HasPrefix(p, "/api/")
}

// servePortal serves the portal shell for client-side portal routes. Portal
// assets live under /assets/ like the application's.
func (s *spa) servePortal(w http.ResponseWriter, r *http.Request) {
	if path.Ext(r.URL.Path) != "" {
		writeProblem(w, r, http.StatusNotFound, "")
		return
	}
	s.shell(portalIndex).ServeHTTP(w, r)
}

// shell returns a handler that serves an HTML entry point with the SPA CSP.
// Shells are never cached: they reference the current asset hashes.
func (s *spa) shell(name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := fs.ReadFile(s.fsys, name)
		if err != nil {
			writeProblem(w, r, http.StatusServiceUnavailable, "The web interface is not available.")
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", SPACSP)
		h.Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(b)
		}
	})
}

// serveFile writes a regular, non-HTML file and reports whether it existed.
func (s *spa) serveFile(w http.ResponseWriter, r *http.Request, name, cacheControl string) bool {
	if strings.HasSuffix(name, ".html") {
		return false
	}
	st, err := fs.Stat(s.fsys, name)
	if err != nil || !st.Mode().IsRegular() {
		return false
	}
	b, err := fs.ReadFile(s.fsys, name)
	if err != nil {
		return false
	}
	ct, ok := contentTypes[path.Ext(name)]
	if !ok {
		ct = "application/octet-stream"
	}
	h := w.Header()
	h.Set("Content-Type", ct)
	h.Set("Cache-Control", cacheControl)
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		// The bytes are embedded build output, not request data; the name is
		// validated by fsPath and the type is fixed (nosniff is global).
		_, _ = w.Write(b) //nolint:gosec // G705 false positive, see above
	}
	return true
}

// fsPath converts a URL path to an fs.FS name. It rejects paths that are not
// valid fs paths (e.g. containing "..") and any segment starting with a dot,
// which keeps build metadata such as .vite/manifest.json and the .gitkeep
// placeholder private.
func fsPath(urlPath string) (string, bool) {
	name := strings.TrimPrefix(path.Clean("/"+urlPath), "/")
	if name == "" {
		return ".", true
	}
	if !fs.ValidPath(name) {
		return "", false
	}
	for seg := range strings.SplitSeq(name, "/") {
		if strings.HasPrefix(seg, ".") {
			return "", false
		}
	}
	return name, true
}
