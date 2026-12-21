package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testKey = "0190f1a2b3c4d5e6f708192a3b4c5d6e" // A blob name, not a secret. gitleaks:allow

func openVolume(t *testing.T) (*Volume, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "files")
	v, err := OpenVolume(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.Close() })
	return v, dir
}

func TestVolumeRoundTrip(t *testing.T) {
	t.Parallel()

	v, dir := openVolume(t)
	ctx := t.Context()
	if err := v.Check(ctx); err != nil {
		t.Fatal(err)
	}
	data := []byte("ciphertext bytes")
	if err := v.Put(ctx, testKey, bytes.NewReader(data), int64(len(data))); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "6e", testKey)); err != nil {
		t.Errorf("blob not in its shard directory: %v", err)
	}
	if err := v.Put(ctx, testKey, bytes.NewReader(data), int64(len(data))); err == nil {
		t.Error("existing blob overwritten")
	}
	rc, err := v.Get(ctx, testKey)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, data) {
		t.Errorf("Get = %q", got)
	}

	var listed []string
	if err := v.List(ctx, time.Now(), func(o Object) error { listed = append(listed, o.Key); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0] != testKey {
		t.Errorf("List = %v", listed)
	}

	if err := v.Delete(ctx, testKey); err != nil {
		t.Fatal(err)
	}
	if err := v.Delete(ctx, testKey); err != nil {
		t.Errorf("deleting a missing blob: %v", err)
	}
	if _, err := v.Get(ctx, testKey); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get after Delete: %v", err)
	}
}

func TestVolumeRejectsInvalidKeys(t *testing.T) {
	t.Parallel()

	v, _ := openVolume(t)
	ctx := t.Context()
	for _, key := range []string{
		"", "../" + testKey[3:], "..", "6e/" + testKey[3:], `6e\` + testKey[3:], testKey[:31], testKey + "0",
		strings.ToUpper(testKey), "/etc/passwd", "0190f1a2b3c4d5e6f708192a3b4c5d6e\x00",
	} {
		if err := v.Put(ctx, key, strings.NewReader("x"), 1); !errors.Is(err, errInvalidKey) {
			t.Errorf("Put(%q) = %v", key, err)
		}
		if _, err := v.Get(ctx, key); !errors.Is(err, errInvalidKey) {
			t.Errorf("Get(%q) = %v", key, err)
		}
		if err := v.Delete(ctx, key); !errors.Is(err, errInvalidKey) {
			t.Errorf("Delete(%q) = %v", key, err)
		}
	}
}

func TestVolumePutLeavesNothingOnFailure(t *testing.T) {
	t.Parallel()

	v, dir := openVolume(t)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	tests := []struct {
		name string
		ctx  context.Context
		r    io.Reader
		size int64
	}{
		{"short body", t.Context(), strings.NewReader("abc"), 4},
		{"long body", t.Context(), strings.NewReader("abcde"), 4},
		{"reader error", t.Context(), io.MultiReader(strings.NewReader("ab"), errReader{}), 4},
		{"cancelled", cancelled, strings.NewReader("abcd"), 4},
	}
	for _, tt := range tests {
		if err := v.Put(tt.ctx, testKey, tt.r, tt.size); err == nil {
			t.Errorf("%s: Put succeeded", tt.name)
		}
		if _, err := v.Get(t.Context(), testKey); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: blob left behind: %v", tt.name, err)
		}
		tmps, _ := os.ReadDir(filepath.Join(dir, tmpDir))
		if len(tmps) != 0 {
			t.Errorf("%s: temporary files left: %d", tt.name, len(tmps))
		}
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("connection reset") }

func TestVolumeListSkipsForeignFilesAndSweepsTemporaries(t *testing.T) {
	t.Parallel()

	v, dir := openVolume(t)
	for _, p := range []string{"README", "zz/" + testKey, "6e/not-a-key", "6e/" + strings.Replace(testKey, "6e", "6f", 1)} {
		full := filepath.Join(dir, filepath.FromSlash(p))
		_ = os.MkdirAll(filepath.Dir(full), 0o700)
		if err := os.WriteFile(full, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stale := filepath.Join(dir, tmpDir, "stale")
	fresh := filepath.Join(dir, tmpDir, "fresh")
	for _, p := range []string{stale, fresh} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}

	n := 0
	if err := v.List(t.Context(), time.Now().Add(-time.Hour), func(Object) error { n++; return nil }); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("listed %d foreign files", n)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Error("stale temporary file not removed")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Error("fresh temporary file (a running upload) removed")
	}
}

// TestVolumeConfinedToRoot plants a symbolic link that points outside the
// storage directory: os.Root must refuse to follow it.
func TestVolumeConfinedToRoot(t *testing.T) {
	t.Parallel()

	v, dir := openVolume(t)
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "6e")); err != nil {
		t.Skipf("cannot create symbolic links here: %v", err)
	}
	if err := v.Put(t.Context(), testKey, strings.NewReader("x"), 1); err == nil {
		t.Error("Put followed a symbolic link out of the storage directory")
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Errorf("wrote %d entries outside the storage directory", len(entries))
	}
	if err := os.WriteFile(filepath.Join(outside, testKey), []byte("planted"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc, err := v.Get(t.Context(), testKey); err == nil {
		_ = rc.Close()
		t.Error("Get followed a symbolic link out of the storage directory")
	}
}
