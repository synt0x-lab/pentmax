package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestArchivePath(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 11, 28, 2, 3, 4, 0, time.FixedZone("CET", 3600))
	want := filepath.Join(dir, "pentmax-20261128T010304Z.age")
	for in, out := range map[string]string{
		dir:                              want,
		dir + "/":                        want,
		filepath.Join(dir, "x.age"):      filepath.Join(dir, "x.age"),
		dir + "/missing/":                filepath.Join(dir, "missing", "pentmax-20261128T010304Z.age"),
		filepath.Join(dir, "plain-name"): filepath.Join(dir, "plain-name"),
	} {
		if got := archivePath(in, now); got != out {
			t.Errorf("archivePath(%q) = %q, want %q", in, got, out)
		}
	}
}
