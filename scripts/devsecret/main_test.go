package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestEnsureSecret(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "nested", "secret")

	created, err := ensureSecret(path, 0o600, false)
	if err != nil || !created {
		t.Fatalf("first call: created=%v err=%v", created, err)
	}
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	value := strings.TrimSuffix(string(first), "\n")
	if len(value) != 43 { // base64url(32 bytes) without padding
		t.Errorf("secret length = %d, want 43", len(value))
	}

	created, err = ensureSecret(path, 0o600, false)
	if err != nil || created {
		t.Fatalf("second call: created=%v err=%v; must keep existing file", created, err)
	}
	second, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Error("existing secret was overwritten")
	}

	other := filepath.Join(t.TempDir(), "other")
	if _, err := ensureSecret(other, 0o644, false); err != nil {
		t.Fatal(err)
	}
	third, _ := os.ReadFile(other)
	if string(third) == string(first) {
		t.Error("two generated secrets are identical")
	}

	if runtime.GOOS == "windows" {
		return // no POSIX permission bits
	}
	for p, want := range map[string]os.FileMode{path: 0o600, other: 0o644, filepath.Dir(path): 0o700 | os.ModeDir} {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode() != want {
			t.Errorf("%s: mode %v, want %v", p, st.Mode(), want)
		}
	}
}

func TestEnsureSecretEmptyPlaceholder(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "secrets", "smtp_password")
	if created, err := ensureSecret(path, 0o644, true); err != nil || !created {
		t.Fatalf("created=%v err=%v", created, err)
	}
	if b, err := os.ReadFile(path); err != nil || len(b) != 0 {
		t.Fatalf("placeholder = %q, %v", b, err)
	}
	// An operator's password is never replaced.
	if err := os.WriteFile(path, []byte("operator-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if created, err := ensureSecret(path, 0o644, true); err != nil || created {
		t.Fatalf("second run: created=%v err=%v", created, err)
	}
	if b, _ := os.ReadFile(path); string(b) != "operator-secret\n" {
		t.Fatalf("overwritten: %q", b)
	}
}
