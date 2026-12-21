//go:build integration

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestBackupCommands: keygen, create, verify and restore through the CLI,
// with their exit codes: a restore into the same (non-empty) schema fails,
// one into a fresh schema with fresh stores succeeds, and a damaged archive
// exits 3. The data-level drill is in internal/backup.
func TestBackupCommands(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()

	cfg := mysqlServer.Database(t)
	environ := append(environFor(t, cfg), "PENTMAX_REPORTS_TEMPLATES_PATH="+t.TempDir())
	if code, stdout, stderr := runCmd(t, ctx, environ, "migrate", "up"); code != exitOK {
		t.Fatalf("migrate up: %s\n%s", stdout, stderr)
	}

	identity := filepath.Join(dir, "backup.key")
	code, stdout, stderr := runCmd(t, ctx, nil, "backup", "keygen", "-out", identity)
	public := strings.TrimSpace(stdout)
	if code != exitOK || !strings.HasPrefix(public, "age1pq1") {
		t.Fatalf("keygen: code=%d\n%s\n%s", code, stdout, stderr)
	}
	if st, err := os.Stat(identity); err != nil || (st.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/') {
		t.Errorf("identity file: %v %v", st, err)
	}
	if code, _, _ := runCmd(t, ctx, nil, "backup", "keygen", "-out", identity); code != exitError {
		t.Errorf("keygen over an existing file: code=%d", code)
	}

	// Usage errors come before the configuration: no side effects.
	for _, args := range [][]string{
		{"backup"},
		{"backup", "nope"},
		{"backup", "create"},
		{"backup", "restore", "-in", "x", "-identity", identity},
		{"backup", "verify", "-in", "x"},
		{"backup", "create", "-out", "x", "extra"},
	} {
		if code, _, _ := runCmd(t, ctx, environ, args...); code != exitUsage {
			t.Errorf("%v: code=%d, want %d", args, code, exitUsage)
		}
	}
	if code, _, stderr := runCmd(t, ctx, environ, "backup", "create", "-out", filepath.Join(dir, "x.age")); code != exitConfig ||
		!strings.Contains(stderr, "PENTMAX_BACKUP_RECIPIENTS") {
		t.Errorf("create without recipients: code=%d\n%s", code, stderr)
	}

	withKey := append(slices.Clone(environ), "PENTMAX_BACKUP_RECIPIENTS="+public)
	archive := filepath.Join(dir, "pentmax.age")
	code, stdout, stderr = runCmd(t, ctx, withKey, "backup", "create", "-out", archive)
	if code != exitOK || !strings.Contains(stdout, "archive: ") || !strings.Contains(stdout, "sha256 ") {
		t.Fatalf("create: code=%d\n%s\n%s", code, stdout, stderr)
	}
	if _, err := os.Stat(archive + ".partial"); !os.IsNotExist(err) {
		t.Errorf("partial file left behind: %v", err)
	}
	if code, _, stderr := runCmd(t, ctx, withKey, "backup", "create", "-out", archive); code != exitError || !strings.Contains(stderr, "already exists") {
		t.Errorf("create over an existing archive: code=%d\n%s", code, stderr)
	}

	outDir := t.TempDir()
	if code, stdout, stderr := runCmd(t, ctx, withKey, "backup", "create", "-out", outDir+"/"); code != exitOK || !strings.Contains(stdout, "file: "+filepath.Join(outDir, "pentmax-")) {
		t.Errorf("create into a directory: code=%d\n%s\n%s", code, stdout, stderr)
	}

	code, stdout, stderr = runCmd(t, ctx, environ, "backup", "verify", "-in", archive, "-identity", identity)
	if code != exitOK || !strings.Contains(stdout, "OK: archive verified") || !strings.Contains(stdout, "schema version ") {
		t.Fatalf("verify: code=%d\n%s\n%s", code, stdout, stderr)
	}

	damaged := filepath.Join(dir, "damaged.age")
	b, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)/2] ^= 0x20
	if err := os.WriteFile(damaged, b, 0o600); err != nil { //nolint:gosec // G703: a test directory.
		t.Fatal(err)
	}
	if code, stdout, _ := runCmd(t, ctx, environ, "backup", "verify", "-in", damaged, "-identity", identity); code != exitBadArchive || !strings.Contains(stdout, "FAILED") {
		t.Errorf("verify of a damaged archive: code=%d\n%s", code, stdout)
	}

	// Into the source itself: refused, nothing written.
	code, _, stderr = runCmd(t, ctx, environ, "backup", "restore", "-in", archive, "-identity", identity, "-yes")
	if code != exitError || !strings.Contains(stderr, "not empty") {
		t.Errorf("restore over the live schema: code=%d\n%s", code, stderr)
	}

	// Into a fresh schema with fresh stores and the same keys.
	target := mysqlServer.Database(t)
	tenv := append(environFor(t, target), "PENTMAX_REPORTS_TEMPLATES_PATH="+t.TempDir())
	tenv = replaceEnv(tenv, environ, "PENTMAX_AUDIT_KEYS_FILE", "PENTMAX_STORAGE_KEYS_FILE", "PENTMAX_MFA_KEYS_FILE", "PENTMAX_VAULT_KEYS_FILE")
	code, stdout, stderr = runCmd(t, ctx, tenv, "backup", "restore", "-in", archive, "-identity", identity, "-yes")
	if code != exitOK || !strings.Contains(stdout, "restored: ") || !strings.Contains(stdout, "signs in again") {
		t.Fatalf("restore: code=%d\n%s\n%s", code, stdout, stderr)
	}
	if code, stdout, stderr := runCmd(t, ctx, tenv, "audit", "verify"); code != exitOK {
		t.Errorf("audit verify after the restore: code=%d\n%s\n%s", code, stdout, stderr)
	}
	assertNoSecrets(t, cfg, stdout, stderr)
}

// replaceEnv returns environ with the named variables taken from from.
func replaceEnv(environ, from []string, names ...string) []string {
	out := slices.Clone(environ)
	for _, n := range names {
		for _, kv := range from {
			if !strings.HasPrefix(kv, n+"=") {
				continue
			}
			for i := range out {
				if strings.HasPrefix(out[i], n+"=") {
					out[i] = kv
				}
			}
		}
	}
	return out
}
