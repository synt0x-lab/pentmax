package main

import (
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/render/rendertest"
	"github.com/synt0x-lab/pentmax/internal/renderer"
)

const testRendererToken = "Rk7#renderer-Token-q2X9vLm4Zp8W" //nolint:gosec // G101: test fixture. gitleaks:allow

func TestRendererCheck(t *testing.T) {
	t.Parallel()
	typst := rendertest.Typst(t)
	srv := httptest.NewServer(renderer.New(renderer.Options{
		Token: config.NewSecret(testRendererToken), Typst: typst, TypstVersion: "typst " + rendertest.Version, Version: "test",
		WorkDir: t.TempDir(), Timeout: 30 * time.Second, MaxBundleBytes: 1 << 20, MaxOutputBytes: 16 << 20,
		Log: slog.New(slog.DiscardHandler),
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	wrongFile := filepath.Join(dir, "wrong")
	if err := os.WriteFile(tokenFile, []byte(testRendererToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wrongFile, []byte("Zq8#another-Token-v7Lm2Xp4Kw9R"), 0o600); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := runCmd(t, t.Context(), []string{"PENTMAX_RENDERER_URL=" + srv.URL, "PENTMAX_RENDERER_TOKEN_FILE=" + tokenFile}, "renderer", "check")
	if code != exitOK || !strings.Contains(stdout, "OK: self-test rendered") || !strings.Contains(stdout, "typst "+rendertest.Version) {
		t.Errorf("check: %d\n%s%s", code, stdout, stderr)
	}

	code, stdout, _ = runCmd(t, t.Context(), []string{"PENTMAX_RENDERER_URL=" + srv.URL, "PENTMAX_RENDERER_TOKEN_FILE=" + wrongFile}, "renderer", "check")
	if code != exitError || !strings.Contains(stdout, "refused the token") {
		t.Errorf("wrong token: %d\n%s", code, stdout)
	}

	code, stdout, _ = runCmd(t, t.Context(), []string{"PENTMAX_RENDERER_URL=http://127.0.0.1:1", "PENTMAX_RENDERER_TOKEN_FILE=" + tokenFile}, "renderer", "check")
	if code != exitError || !strings.Contains(stdout, "unreachable") {
		t.Errorf("unreachable: %d\n%s", code, stdout)
	}
}

func TestRendererCheckConfig(t *testing.T) {
	t.Parallel()
	if code, _, stderr := runCmd(t, t.Context(), nil, "renderer", "check"); code != exitConfig || !strings.Contains(stderr, "PENTMAX_RENDERER_URL") {
		t.Errorf("without url: %d %s", code, stderr)
	}
	if code, _, _ := runCmd(t, t.Context(), nil, "renderer"); code != exitUsage {
		t.Errorf("without subcommand: %d", code)
	}
	if code, _, _ := runCmd(t, t.Context(), nil, "renderer", "fix"); code != exitUsage {
		t.Errorf("unknown subcommand: %d", code)
	}
}
