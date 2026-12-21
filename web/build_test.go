package web

import (
	"encoding/json"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"
)

// envRequireBuild makes a missing frontend build a test failure instead of a
// skip; `task test:e2e` and CI set it after building.
const envRequireBuild = "PENTMAX_REQUIRE_SPA"

func builtDist(t *testing.T) fs.FS {
	t.Helper()
	d := Dist()
	if !Built(d) {
		if os.Getenv(envRequireBuild) != "" {
			t.Fatalf("frontend build missing but %s is set; run 'task web:build'", envRequireBuild)
		}
		t.Skipf("frontend not built (set %s=1 to require it)", envRequireBuild)
	}
	return d
}

var (
	scriptTag      = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)
	styleTag       = regexp.MustCompile(`(?is)<style\b`)
	styleAttr      = regexp.MustCompile(`(?i)\sstyle\s*=`)
	eventAttr      = regexp.MustCompile(`(?i)\son[a-z]+\s*=`)
	javascriptURL  = regexp.MustCompile(`(?i)javascript:`)
	assetReference = regexp.MustCompile(`(?:src|href)="(/[^"]+)"`)
)

// TestShellsAreCSPCompatible: the HTML entry points must work under
// script-src 'self' / style-src 'self' without 'unsafe-inline'.
func TestShellsAreCSPCompatible(t *testing.T) {
	t.Parallel()

	d := builtDist(t)
	for _, name := range []string{AppIndex, PortalIndex} {
		b, err := fs.ReadFile(d, name)
		if err != nil {
			t.Fatal(err)
		}
		html := string(b)

		for _, m := range scriptTag.FindAllStringSubmatch(html, -1) {
			if !strings.Contains(m[1], "src=") || strings.TrimSpace(m[2]) != "" {
				t.Errorf("%s: inline script found: %q", name, m[0])
			}
		}
		for what, re := range map[string]*regexp.Regexp{
			"<style> element": styleTag, "style attribute": styleAttr,
			"event handler attribute": eventAttr, "javascript: URL": javascriptURL,
		} {
			if re.MatchString(html) {
				t.Errorf("%s: contains a %s", name, what)
			}
		}

		refs := assetReference.FindAllStringSubmatch(html, -1)
		if len(refs) == 0 {
			t.Errorf("%s: references no assets", name)
		}
		for _, ref := range refs {
			p := strings.TrimPrefix(ref[1], "/")
			if _, err := fs.Stat(d, p); err != nil {
				t.Errorf("%s: references missing file %s", name, ref[1])
			}
		}
	}
}

// TestAssetsUseNoDataURLs: the CSP allows no data: sources, so the build must
// not inline assets.
func TestAssetsUseNoDataURLs(t *testing.T) {
	t.Parallel()

	d := builtDist(t)
	err := fs.WalkDir(d, "assets", func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() || !strings.HasSuffix(p, ".css") {
			return err
		}
		b, err := fs.ReadFile(d, p)
		if err != nil {
			return err
		}
		if strings.Contains(string(b), "url(data:") || strings.Contains(string(b), `url("data:`) {
			t.Errorf("%s contains a data: URL", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// manifestEntry is the subset of Vite's .vite/manifest.json we need.
type manifestEntry struct {
	File    string   `json:"file"`
	Imports []string `json:"imports"`
	CSS     []string `json:"css"`
}

// internalOnlyMarkers are strings that exist only in the internal
// application's code. A heuristic (Vite's manifest lists chunks, not the
// modules inside them), backed by the ESLint import boundary.
var internalOnlyMarkers = []string{"About Pentmax", "Sign in to Pentmax"}

// TestPortalBundleExcludesInternalCode: the internet-facing portal must not
// download internal application code.
func TestPortalBundleExcludesInternalCode(t *testing.T) {
	t.Parallel()

	d := builtDist(t)
	raw, err := fs.ReadFile(d, ".vite/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]manifestEntry
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}

	for key, code := range reachableChunks(t, d, manifest, PortalIndex) {
		for _, marker := range internalOnlyMarkers {
			if strings.Contains(code, marker) {
				t.Errorf("portal chunk %s (%s) contains internal application code (%q)", manifest[key].File, key, marker)
			}
		}
	}

	// Sanity check: the markers do exist in the internal bundle, otherwise
	// the test above would pass vacuously.
	var app strings.Builder
	for _, code := range reachableChunks(t, d, manifest, AppIndex) {
		app.WriteString(code)
	}
	for _, marker := range internalOnlyMarkers {
		if !strings.Contains(app.String(), marker) {
			t.Errorf("marker %q not found in the internal bundle; update internalOnlyMarkers", marker)
		}
	}
}

// reachableChunks returns the contents of every chunk statically imported
// from entry, keyed by manifest key.
func reachableChunks(t *testing.T, d fs.FS, manifest map[string]manifestEntry, entry string) map[string]string {
	t.Helper()
	out := map[string]string{}
	var walk func(key string)
	walk = func(key string) {
		if _, seen := out[key]; seen {
			return
		}
		e, ok := manifest[key]
		if !ok {
			t.Fatalf("manifest has no entry %q", key)
		}
		b, err := fs.ReadFile(d, e.File)
		if err != nil {
			t.Fatal(err)
		}
		out[key] = string(b)
		for _, imp := range e.Imports {
			walk(imp)
		}
	}
	walk(entry)
	return out
}

func TestBuiltOnPlaceholder(t *testing.T) {
	t.Parallel()

	if Built(os.DirFS(t.TempDir())) {
		t.Error("Built() reported an empty directory as built")
	}
}
