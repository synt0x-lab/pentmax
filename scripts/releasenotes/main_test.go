package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = `# Changelog

Intro text.

## [Unreleased]

### Added
- Something new.

## [0.2.0] - 2027-01-15

### Fixed
- A bug.

## [0.1.0] - 2026-12-20

### Added
- First release.

[Unreleased]: https://github.com/synt0x-lab/pentmax/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/synt0x-lab/pentmax/releases/tag/v0.2.0
[0.1.0]: https://github.com/synt0x-lab/pentmax/releases/tag/v0.1.0
`

func TestParseTag(t *testing.T) {
	good := map[string]Tag{
		"v0.1.0":        {Version: "0.1.0", Core: "0.1.0"},
		"v1.22.333":     {Version: "1.22.333", Core: "1.22.333"},
		"v0.1.0-rc.1":   {Version: "0.1.0-rc.1", Core: "0.1.0", Prerelease: true},
		"v2.0.0-beta":   {Version: "2.0.0-beta", Core: "2.0.0", Prerelease: true},
		"v2.0.0-x-y.7z": {Version: "2.0.0-x-y.7z", Core: "2.0.0", Prerelease: true},
	}
	for in, want := range good {
		got, err := ParseTag(in)
		if err != nil || got != want {
			t.Errorf("ParseTag(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "0.1.0", "v0.1", "v01.0.0", "v0.1.0+build.1", "v0.1.0-rc.01",
		"v0.1.0-", "v0.1.0-rc..1", "v0.1.0 ", "refs/tags/v0.1.0", "v0.1.0-rc.1\n",
	} {
		if _, err := ParseTag(in); err == nil {
			t.Errorf("ParseTag(%q) accepted", in)
		}
	}
}

func TestNotesRelease(t *testing.T) {
	tag, _ := ParseTag("v0.2.0")
	got, err := Notes([]byte(sample), tag)
	if err != nil {
		t.Fatal(err)
	}
	if want := "### Fixed\n- A bug.\n"; got != want {
		t.Errorf("notes = %q, want %q", got, want)
	}
	// The last section stops at the link definitions.
	tag, _ = ParseTag("v0.1.0")
	got, err = Notes([]byte(sample), tag)
	if err != nil {
		t.Fatal(err)
	}
	if want := "### Added\n- First release.\n"; got != want {
		t.Errorf("notes = %q, want %q", got, want)
	}
}

func TestNotesPrereleaseUsesUnreleased(t *testing.T) {
	tag, _ := ParseTag("v0.3.0-rc.1")
	got, err := Notes([]byte(sample), tag)
	if err != nil {
		t.Fatal(err)
	}
	if want := "### Added\n- Something new.\n"; got != want {
		t.Errorf("notes = %q, want %q", got, want)
	}
}

func TestNotesFailures(t *testing.T) {
	cases := map[string]struct {
		changelog, tag, want string
	}{
		"missing section":  {sample, "v0.3.0", "no section [0.3.0]"},
		"no date":          {"## [0.3.0]\n- x\n", "v0.3.0", "needs a release date"},
		"bad date":         {"## [0.3.0] - 2026-13-01\n- x\n", "v0.3.0", "needs a release date"},
		"empty section":    {"## [0.3.0] - 2026-12-01\n\n## [0.2.0] - 2026-11-01\n- x\n", "v0.3.0", "is empty"},
		"empty unreleased": {"## [Unreleased]\n\n[Unreleased]: https://x\n", "v0.3.0-rc.1", "is empty"},
		"too long":         {"## [Unreleased]\n" + strings.Repeat("- line\n", maxNotesBytes/7+1), "v0.3.0-rc.1", "more than"},
		// A prefix of the version is not the version.
		"prefix": {"## [0.3.0-old] - 2026-12-01\n- x\n", "v0.3.0", "no section [0.3.0]"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			tag, err := ParseTag(c.tag)
			if err != nil {
				t.Fatal(err)
			}
			_, err = Notes([]byte(c.changelog), tag)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want %q", err, c.want)
			}
		})
	}
}

func TestRunWritesFileAndPrerelease(t *testing.T) {
	dir := t.TempDir()
	cl := filepath.Join(dir, "CHANGELOG.md")
	if err := os.WriteFile(cl, []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "notes.md")
	var stdout bytes.Buffer
	if err := run([]string{"-tag", "v0.3.0-rc.2", "-changelog", cl, "-o", out}, &stdout); err != nil {
		t.Fatal(err)
	}
	if stdout.String() != "prerelease=true\n" {
		t.Errorf("stdout = %q", stdout.String())
	}
	b, err := os.ReadFile(out)
	if err != nil || string(b) != "### Added\n- Something new.\n" {
		t.Errorf("file = %q, %v", b, err)
	}
	stdout.Reset()
	if err := run([]string{"-tag", "v0.1.0", "-changelog", cl}, &stdout); err != nil {
		t.Fatal(err)
	}
	if want := "prerelease=false\n\n### Added\n- First release.\n"; stdout.String() != want {
		t.Errorf("stdout = %q, want %q", stdout.String(), want)
	}
	if err := run([]string{"-tag", "0.1.0", "-changelog", cl}, &stdout); err == nil {
		t.Error("a tag without v was accepted")
	}
}

// TestRepositoryChangelog keeps CHANGELOG.md releasable: an [Unreleased]
// section (it may be empty right after a release) and every released
// section with a date and a body.
func TestRepositoryChangelog(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "CHANGELOG.md"))
	if err != nil {
		t.Fatal(err)
	}
	pre, _ := ParseTag("v0.0.0-check")
	if _, err := Notes(data, pre); err != nil && !strings.Contains(err.Error(), "is empty") {
		t.Error(err)
	}
	for line := range strings.Lines(string(data)) {
		name, _, ok := parseHeading(strings.TrimRight(line, "\n"))
		if !ok || !strings.HasPrefix(line, "## ") || name == "Unreleased" {
			continue
		}
		tag, err := ParseTag("v" + name)
		if err != nil {
			t.Errorf("heading %q: %v", strings.TrimSpace(line), err)
			continue
		}
		if _, err := Notes(data, tag); err != nil {
			t.Error(err)
		}
	}
}
