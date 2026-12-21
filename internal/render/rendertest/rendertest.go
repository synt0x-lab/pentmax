// Package rendertest locates the pinned Typst and Pandoc binaries for tests
// of the renderer (`go run ./scripts/toolfetch typst` and `… pandoc` put them
// into .tools/).
package rendertest

import (
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/render"
	"github.com/synt0x-lab/pentmax/internal/renderer"
)

// Version is the pinned Typst version (scripts/toolfetch,
// deploy/renderer/Dockerfile).
const Version = "0.15.1"

// PandocVersion is the pinned Pandoc version (scripts/toolfetch,
// deploy/renderer/Dockerfile).
const PandocVersion = "3.14"

// Typst returns the path of the Typst binary: $PENTMAX_TEST_TYPST, else
// the toolfetch cache. Without one the test is skipped, unless
// PENTMAX_REQUIRE_TYPST=1 (CI), where it fails.
func Typst(tb testing.TB) string {
	tb.Helper()
	if p := find("PENTMAX_TEST_TYPST", "typst-"+Version); p != "" {
		return p
	}
	msg := "Typst " + Version + " not found; run `go run ./scripts/toolfetch typst` or set PENTMAX_TEST_TYPST"
	if os.Getenv("PENTMAX_REQUIRE_TYPST") == "1" {
		tb.Fatal(msg)
	}
	tb.Skip(msg)
	return ""
}

// Pandoc returns the path of the Pandoc binary: $PENTMAX_TEST_PANDOC, else
// the toolfetch cache. Without one the test is skipped, unless
// PENTMAX_REQUIRE_PANDOC=1 (CI), where it fails.
func Pandoc(tb testing.TB) string {
	tb.Helper()
	if p := PandocPath(); p != "" {
		return p
	}
	msg := "Pandoc " + PandocVersion + " not found; run `go run ./scripts/toolfetch pandoc` or set PENTMAX_TEST_PANDOC"
	if os.Getenv("PENTMAX_REQUIRE_PANDOC") == "1" {
		tb.Fatal(msg)
	}
	tb.Skip(msg)
	return ""
}

// PandocPath returns the path of the Pandoc binary like Pandoc, or "" when
// there is none (a renderer without DOCX).
func PandocPath() string { return find("PENTMAX_TEST_PANDOC", "pandoc-"+PandocVersion) }

// find returns $env, else the absolute path of .tools/<name> if it exists.
func find(env, name string) string {
	if p := os.Getenv(env); p != "" {
		return p
	}
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return ""
	}
	p := filepath.Join(filepath.Dir(file), "..", "..", "..", ".tools", name)
	if runtime.GOOS == "windows" {
		p += ".exe"
	}
	if _, err := os.Stat(p); err != nil {
		return ""
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return ""
	}
	return abs
}

// Client starts a renderer with the pinned Typst (Typst's rules for a
// missing binary apply) and, when present, the pinned Pandoc, and returns a
// client for it, so that tests render exactly as production does. maxBundle
// bounds bundles on both sides.
func Client(tb testing.TB, maxBundle int64) *render.Client {
	tb.Helper()
	const token = "rendertest-token-1234567890abcdefXYZ"
	srv := httptest.NewServer(renderer.New(renderer.Options{
		Token: config.NewSecret(token), Typst: Typst(tb), TypstVersion: "typst " + Version, Version: "test",
		Pandoc: PandocPath(), PandocVersion: "pandoc " + PandocVersion, PandocMaxHeap: "512m",
		WorkDir: tb.TempDir(), Timeout: 2 * time.Minute, MaxBundleBytes: maxBundle, MaxOutputBytes: 64 << 20,
		Log: slog.New(slog.DiscardHandler),
	}))
	tb.Cleanup(srv.Close)
	c, err := render.NewClient(render.ClientOptions{
		URL: srv.URL, Token: token, Timeout: 3 * time.Minute, MaxBundleBytes: maxBundle, MaxOutputBytes: 64 << 20,
	})
	if err != nil {
		tb.Fatal(err)
	}
	return c
}
