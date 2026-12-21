//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

// syncBuffer is a bytes.Buffer safe for one writer and concurrent readers.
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

// environFor returns the process environment for a per-test database.
func environFor(t *testing.T, cfg config.Database) []string {
	t.Helper()
	return []string{
		"PENTMAX_SERVER_LISTEN_ADDRESS=127.0.0.1:0",
		"PENTMAX_DATABASE_HOST=" + cfg.Host,
		"PENTMAX_DATABASE_PORT=" + strconv.Itoa(cfg.Port),
		"PENTMAX_DATABASE_NAME=" + cfg.Name,
		"PENTMAX_DATABASE_APP_USER=" + cfg.AppUser,
		"PENTMAX_DATABASE_MIGRATE_USER=" + cfg.MigrateUser,
		"PENTMAX_DATABASE_APP_PASSWORD_FILE=" + writeSecret(t, "app", cfg.AppPassword.Reveal()),
		"PENTMAX_DATABASE_MIGRATE_PASSWORD_FILE=" + writeSecret(t, "mig", cfg.MigratePassword.Reveal()),
		"PENTMAX_AUDIT_KEYS_FILE=" + writeSecret(t, "audit", audittest.Key),
		"PENTMAX_STORAGE_KEYS_FILE=" + writeSecret(t, "storage", validStorageKey),
		"PENTMAX_STORAGE_PATH=" + t.TempDir(),
		// Not the /var/lib default, which only root may create on Linux.
		"PENTMAX_REPORTS_TEMPLATES_PATH=" + t.TempDir(),
		"PENTMAX_MFA_KEYS_FILE=" + writeSecret(t, "mfa", validMFAKey),
		"PENTMAX_VAULT_KEYS_FILE=" + writeSecret(t, "vault", validVaultKey),
		"PENTMAX_MFA_WEBAUTHN_RP_ID=localhost",
		"PENTMAX_MFA_WEBAUTHN_ORIGINS=http://localhost:8080",
	}
}

func writeSecret(t *testing.T, name, value string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func assertNoSecrets(t *testing.T, cfg config.Database, outputs ...string) {
	t.Helper()
	for _, out := range outputs {
		if strings.Contains(out, cfg.AppPassword.Reveal()) || strings.Contains(out, cfg.MigratePassword.Reveal()) ||
			strings.Contains(out, audittest.Key) {
			t.Fatalf("secret leaked into output:\n%s", out)
		}
	}
}

// TestMigrateAndServe walks through the operator workflow against a real
// MySQL server: serve refuses an uninitialized schema, migrate applies the
// schema, serve starts and reports ready, a rollback makes serve refuse
// again.
func TestMigrateAndServe(t *testing.T) {
	t.Parallel()

	cfg := mysqlServer.Database(t)
	environ := environFor(t, cfg)

	code, stdout, stderr := runCmd(t, t.Context(), environ, "serve")
	if code != exitError || !strings.Contains(stdout, "database schema is not initialized") {
		t.Fatalf("serve on empty schema: code=%d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	assertNoSecrets(t, cfg, stdout, stderr)

	code, stdout, stderr = runCmd(t, t.Context(), environ, "migrate", "status")
	if code != exitOK || !strings.Contains(stdout, "pending") || !strings.Contains(stdout, "00001_instance.sql") {
		t.Fatalf("migrate status: code=%d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}

	code, stdout, stderr = runCmd(t, t.Context(), environ, "migrate", "up")
	if code != exitOK || !strings.Contains(stdout, "up   00001_instance.sql") || !strings.Contains(stdout, "schema version: ") {
		t.Fatalf("migrate up: code=%d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	assertNoSecrets(t, cfg, stdout, stderr)

	code, stdout, _ = runCmd(t, t.Context(), environ, "migrate", "up")
	if code != exitOK || !strings.Contains(stdout, "no pending migrations") {
		t.Fatalf("second migrate up: code=%d\nstdout: %s", code, stdout)
	}

	serveUntilReady(t, cfg, environ)

	// down rolls back only the newest migration.
	latest, err := db.LatestVersion()
	if err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = runCmd(t, t.Context(), environ, "migrate", "down", "-yes")
	if code != exitOK || !strings.Contains(stdout, "down "+leftPad(latest)+"_") {
		t.Fatalf("migrate down: code=%d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	code, stdout, _ = runCmd(t, t.Context(), environ, "serve")
	if code != exitError || !strings.Contains(stdout, "refusing to start") {
		t.Fatalf("serve after rollback: code=%d\nstdout: %s", code, stdout)
	}
}

// serveUntilReady starts serve, waits until it listens, checks /readyz and
// shuts it down gracefully.
func serveUntilReady(t *testing.T, cfg config.Database, environ []string) {
	t.Helper()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var stdout, stderr syncBuffer
	done := make(chan int, 1)
	go func() { done <- run(ctx, []string{"serve"}, env{stdout: &stdout, stderr: &stderr, environ: environ}) }()

	addr := waitForAddress(t, &stdout, done)
	latest, err := db.LatestVersion()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"msg":"database ready"`, `"schema_version":` + strconv.FormatInt(latest, 10) + `,`, `"instance_id":"`} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("startup log missing %s:\n%s", want, stdout.String())
		}
	}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+"/readyz", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET /readyz = %d, want 200", resp.StatusCode)
	}

	cancel()
	select {
	case code := <-done:
		if code != exitOK {
			t.Errorf("serve exit code = %d, want 0\nstderr: %s", code, stderr.String())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("serve did not shut down")
	}
	assertNoSecrets(t, cfg, stdout.String(), stderr.String())
}

// waitForAddress parses the "server started" log record for the listen
// address.
func waitForAddress(t *testing.T, stdout *syncBuffer, done <-chan int) string {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case code := <-done:
			t.Fatalf("serve exited early with code %d:\n%s", code, stdout.String())
		default:
		}
		for line := range strings.SplitSeq(stdout.String(), "\n") {
			var rec struct {
				Msg     string `json:"msg"`
				Address string `json:"address"`
			}
			if json.Unmarshal([]byte(line), &rec) == nil && rec.Msg == "server started" {
				return rec.Address
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("serve did not start:\n%s", stdout.String())
	return ""
}

// leftPad formats a migration version like goose file names (00002).
func leftPad(v int64) string {
	s := strconv.FormatInt(v, 10)
	return strings.Repeat("0", max(0, 5-len(s))) + s
}
