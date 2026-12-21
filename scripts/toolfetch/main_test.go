package main

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"
)

// TestExtractIntoToolDirectory: the executable and its libraries come out
// of a zip into a directory that extract creates (the layout of a tool with
// libs, such as Opengrep's Windows build).
func TestExtractIntoToolDirectory(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	archive := filepath.Join(dir, "tool.zip")
	f, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, body := range map[string]string{"tool.exe": "exe", "libx-1.dll": "dll"} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	toolDir := filepath.Join(dir, "tool-1.0.d")
	for member, dst := range map[string]string{"tool.exe": "tool.exe", "libx-1.dll": "libx-1.dll"} {
		if err := extract(archive, member, filepath.Join(toolDir, dst)); err != nil {
			t.Fatalf("extract %s: %v", member, err)
		}
	}
	for name, want := range map[string]string{"tool.exe": "exe", "libx-1.dll": "dll"} {
		got, err := os.ReadFile(filepath.Join(toolDir, name))
		if err != nil || string(got) != want {
			t.Errorf("%s = %q, %v; want %q", name, got, err, want)
		}
	}
	if err := extract(archive, "missing.dll", filepath.Join(toolDir, "missing.dll")); err == nil {
		t.Error("extracting a missing member succeeded")
	}
}

// TestLibsNeedAnArchive: libraries can only come out of an archive.
func TestLibsNeedAnArchive(t *testing.T) {
	t.Parallel()
	for name, tl := range tools {
		for platform, a := range tl.assets {
			if len(a.libs) > 0 && a.member == "" {
				t.Errorf("%s %s: libs without an archive member", name, platform)
			}
		}
	}
}
