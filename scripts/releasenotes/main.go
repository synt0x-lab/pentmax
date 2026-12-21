// Command releasenotes checks a release tag and writes its release notes
// from CHANGELOG.md.
//
//	go run ./scripts/releasenotes -tag v0.1.0 [-changelog CHANGELOG.md] [-o FILE]
//
// The tag must be a semantic version with a "v" prefix and without build
// metadata: v1.2.3 or v1.2.3-rc.1. The notes are the body of one section of
// the changelog (Keep a Changelog format):
//
//   - a release (v1.2.3) uses "## [1.2.3] - YYYY-MM-DD", which must carry a
//     valid date;
//   - a pre-release (v1.2.3-rc.1) uses "## [Unreleased]": a release
//     candidate is what the next release will contain.
//
// The section ends at the next "## " heading or at the link reference
// definitions at the end of the file. An empty section, a missing one and
// notes longer than GitHub accepts for a release body fail. On success the
// command prints "prerelease=true" or "prerelease=false" (for
// $GITHUB_OUTPUT) and writes the notes to -o, or to standard output with a
// blank line after the prerelease line when -o is not given.
package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

// maxNotesBytes stays well below GitHub's limit for a release body
// (125,000 characters): a section this long is a log, not release notes.
const maxNotesBytes = 100_000

// tagPattern is semantic versioning 2.0.0 with a "v" prefix and without
// build metadata (a "+" is not allowed in image tags).
var tagPattern = regexp.MustCompile(
	`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)` +
		`(?:-((?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?$`)

// linkDefinition matches a Markdown link reference definition such as
// "[1.2.3]: https://...".
var linkDefinition = regexp.MustCompile(`^\[[^\]]+\]:\s`)

// Tag is a parsed release tag.
type Tag struct {
	// Version is the tag without its "v" prefix (1.2.3 or 1.2.3-rc.1).
	Version string
	// Core is major.minor.patch.
	Core string
	// Prerelease reports a pre-release tag (with a "-" suffix).
	Prerelease bool
}

// ParseTag checks a release tag.
func ParseTag(tag string) (Tag, error) {
	m := tagPattern.FindStringSubmatch(tag)
	if m == nil {
		return Tag{}, fmt.Errorf("tag %q is not a semantic version like v1.2.3 or v1.2.3-rc.1", tag)
	}
	core := m[1] + "." + m[2] + "." + m[3]
	return Tag{Version: strings.TrimPrefix(tag, "v"), Core: core, Prerelease: m[4] != ""}, nil
}

// Notes returns the changelog section of the tag.
func Notes(changelog []byte, t Tag) (string, error) {
	want := t.Core
	if t.Prerelease {
		want = "Unreleased"
	}
	var (
		found bool
		body  []string
	)
	sc := bufio.NewScanner(bytes.NewReader(changelog))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), " \t\r")
		if strings.HasPrefix(line, "## ") {
			if found {
				break
			}
			name, date, ok := parseHeading(line)
			if !ok || name != want {
				continue
			}
			if !t.Prerelease {
				if _, err := time.Parse(time.DateOnly, date); err != nil {
					return "", fmt.Errorf("section [%s] needs a release date: %q (want \"## [%s] - YYYY-MM-DD\")", want, line, want)
				}
			}
			found = true
			continue
		}
		if !found {
			continue
		}
		if linkDefinition.MatchString(line) {
			break
		}
		body = append(body, line)
	}
	if err := sc.Err(); err != nil {
		return "", fmt.Errorf("reading the changelog: %w", err)
	}
	if !found {
		return "", fmt.Errorf("the changelog has no section [%s]", want)
	}
	notes := strings.TrimSpace(strings.Join(body, "\n"))
	if notes == "" {
		return "", fmt.Errorf("section [%s] of the changelog is empty", want)
	}
	if len(notes) > maxNotesBytes {
		return "", fmt.Errorf("section [%s] has %d bytes, more than the %d a release body may have", want, len(notes), maxNotesBytes)
	}
	return notes + "\n", nil
}

// parseHeading splits "## [name] - date" (the date is optional).
func parseHeading(line string) (name, date string, ok bool) {
	rest := strings.TrimPrefix(line, "## ")
	if !strings.HasPrefix(rest, "[") {
		return "", "", false
	}
	end := strings.Index(rest, "]")
	if end < 0 {
		return "", "", false
	}
	name = rest[1:end]
	date = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rest[end+1:]), "-"))
	return name, date, true
}

func run(args []string, stdout io.Writer) error {
	fl := flag.NewFlagSet("releasenotes", flag.ContinueOnError)
	tag := fl.String("tag", "", "release tag (v1.2.3 or v1.2.3-rc.1)")
	changelog := fl.String("changelog", "CHANGELOG.md", "changelog file")
	out := fl.String("o", "", "write the notes to this file instead of standard output")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *tag == "" || fl.NArg() != 0 {
		return errors.New("usage: releasenotes -tag vX.Y.Z[-pre] [-changelog CHANGELOG.md] [-o FILE]")
	}
	t, err := ParseTag(*tag)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(*changelog)
	if err != nil {
		return err
	}
	notes, err := Notes(data, t)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(stdout, "prerelease=%t\n", t.Prerelease); err != nil {
		return err
	}
	if *out == "" {
		_, err = fmt.Fprint(stdout, "\n"+notes)
		return err
	}
	return os.WriteFile(*out, []byte(notes), 0o644) //nolint:gosec // release notes are public
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "releasenotes: %v\n", err)
		os.Exit(1)
	}
}
