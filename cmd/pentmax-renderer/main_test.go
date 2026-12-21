package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testToken = "Rk7#renderer-Token-q2X9vLm4Zp8W" //nolint:gosec // G101: test fixture. gitleaks:allow

func TestLoadConfig(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	token := filepath.Join(dir, "token")
	weak := filepath.Join(dir, "weak")
	_ = os.WriteFile(token, []byte(testToken), 0o600)
	_ = os.WriteFile(weak, []byte("changeme"), 0o600)

	cfg, err := loadConfig([]string{"RENDERER_TOKEN_FILE=" + token, "RENDERER_TIMEOUT=90s", "PATH=/bin"}, true)
	if err != nil || cfg.token.Reveal() != testToken || cfg.timeout.Seconds() != 90 || cfg.listen != ":8090" {
		t.Fatalf("valid config: %+v, %v", cfg, err)
	}
	for name, environ := range map[string][]string{
		"no token":     {},
		"weak token":   {"RENDERER_TOKEN_FILE=" + weak},
		"unknown var":  {"RENDERER_TOKEN_FILE=" + token, "RENDERER_TOKEN=" + testToken},
		"timeout":      {"RENDERER_TOKEN_FILE=" + token, "RENDERER_TIMEOUT=1s"},
		"bundle limit": {"RENDERER_TOKEN_FILE=" + token, "RENDERER_MAX_BUNDLE_BYTES=12"},
		"listen":       {"RENDERER_TOKEN_FILE=" + token, "RENDERER_LISTEN_ADDRESS=8090"},
		"log level":    {"RENDERER_TOKEN_FILE=" + token, "RENDERER_LOG_LEVEL=loud"},
	} {
		_, err := loadConfig(environ, true)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), testToken) || strings.Contains(err.Error(), "changeme") {
			t.Errorf("%s: error leaks the token: %v", name, err)
		}
	}
	// The health check needs no token.
	if _, err := loadConfig(nil, false); err != nil {
		t.Errorf("healthcheck config: %v", err)
	}
}

func TestRunUsage(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"bogus"}, nil, &out, &errOut); code != exitUsage {
		t.Errorf("unknown command: %d", code)
	}
	if code := run(context.Background(), []string{"serve"}, nil, &out, &errOut); code != exitConfig {
		t.Errorf("serve without token: %d", code)
	}
	if code := run(context.Background(), []string{"version"}, nil, &out, &errOut); code != exitOK || !strings.Contains(out.String(), "pentmax-renderer") {
		t.Errorf("version: %d %s", code, out.String())
	}
}
