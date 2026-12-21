package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

const config = `# comment
[[IgnoredVulns]]
id = "GHSA-aaaa-aaaa-aaaa"
ignoreUntil = 2027-02-15
reason = """
First line of the reason.
Second line with "quotes".
"""

[[IgnoredVulns]]
id = "GO-2026-0002"
ignoreUntil = 2026-12-01
reason = "Expired one."

[[PackageOverrides]]
name = "something"
reason = """
Not an exception.
"""

[[IgnoredVulns]]
id = "GO-2026-0009"
ignoreUntil = 2026-11-01
reason = "Expired and unused."
`

// scan is a trimmed govulncheck JSON stream: GO-2026-0001 (alias
// GHSA-aaaa-aaaa-aaaa) and GO-2026-0002 are called, GO-2026-0003 is only
// imported.
const scan = `{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck","scan_level":"symbol"}}
{"osv":{"id":"GO-2026-0001","aliases":["CVE-2026-1","GHSA-aaaa-aaaa-aaaa"],"summary":"First"}}
{"osv":{"id":"GO-2026-0002","aliases":["CVE-2026-2"],"summary":"Second"}}
{"osv":{"id":"GO-2026-0003","aliases":[],"summary":"Third"}}
{"finding":{"osv":"GO-2026-0001","trace":[{"module":"example.com/m","version":"v1.0.0"}]}}
{"finding":{"osv":"GO-2026-0001","trace":[{"module":"example.com/m","version":"v1.0.0","package":"example.com/m/p","function":"Parse","receiver":"*T"}]}}
{"finding":{"osv":"GO-2026-0002","fixed_version":"v1.2.0","trace":[{"module":"example.com/n","version":"v1.1.0","package":"example.com/n","function":"Do"}]}}
{"finding":{"osv":"GO-2026-0003","trace":[{"module":"example.com/o","version":"v0.1.0","package":"example.com/o"}]}}
`

func day(s string) time.Time {
	d, err := time.Parse(time.DateOnly, s)
	if err != nil {
		panic(err)
	}
	return d
}

func TestParseConfig(t *testing.T) {
	got, err := ParseConfig(strings.NewReader(config))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d entries, want 3: %+v", len(got), got)
	}
	if got[0].ID != "GHSA-aaaa-aaaa-aaaa" || !got[0].Until.Equal(day("2027-02-15")) ||
		got[0].Reason != "First line of the reason.\nSecond line with \"quotes\".\n" {
		t.Errorf("first entry: %+v", got[0])
	}
	if got[1].ID != "GO-2026-0002" || got[1].Reason != "Expired one." {
		t.Errorf("second entry: %+v", got[1])
	}
	if got[2].ID != "GO-2026-0009" {
		t.Errorf("third entry: %+v (the [[PackageOverrides]] table must be skipped)", got[2])
	}
}

func TestParseConfigRefusals(t *testing.T) {
	bad := map[string]string{
		"no id":           "[[IgnoredVulns]]\nignoreUntil = 2027-01-01\nreason = \"r\"\n",
		"no ignoreUntil":  "[[IgnoredVulns]]\nid = \"X\"\nreason = \"r\"\n",
		"no reason":       "[[IgnoredVulns]]\nid = \"X\"\nignoreUntil = 2027-01-01\n",
		"blank reason":    "[[IgnoredVulns]]\nid = \"X\"\nignoreUntil = 2027-01-01\nreason = \"\"\"\n  \n\"\"\"\n",
		"bad date":        "[[IgnoredVulns]]\nid = \"X\"\nignoreUntil = 2027-13-01\nreason = \"r\"\n",
		"unterminated":    "[[IgnoredVulns]]\nid = \"X\"\nignoreUntil = 2027-01-01\nreason = \"\"\"\nopen\n",
		"no equals sign":  "[[IgnoredVulns]]\nid \"X\"\n",
		"open quote only": "[[IgnoredVulns]]\nid = \"\n",
	}
	for name, in := range bad {
		if _, err := ParseConfig(strings.NewReader(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseScanKeepsOnlyCalledSymbols(t *testing.T) {
	got, err := ParseScan(strings.NewReader(scan))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2 (the imported-only one must not count): %+v", len(got), got)
	}
	if got[0].ID != "GO-2026-0001" || got[0].Symbol != "example.com/m/p.T.Parse" ||
		got[0].Module != "example.com/m@v1.0.0" || len(got[0].Aliases) != 2 || got[0].Summary != "First" {
		t.Errorf("first finding: %+v", got[0])
	}
	if got[1].ID != "GO-2026-0002" || got[1].Fixed != "v1.2.0" {
		t.Errorf("second finding: %+v", got[1])
	}
}

func TestParseScanRefusals(t *testing.T) {
	for name, in := range map[string]string{
		"text output":  "No vulnerabilities found.\n",
		"no config":    `{"osv":{"id":"GO-1"}}` + "\n",
		"module level": `{"config":{"scan_level":"module"}}` + "\n",
	} {
		if _, err := ParseScan(strings.NewReader(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if got, err := ParseScan(strings.NewReader(`{"config":{"scan_level":"symbol"}}`)); err != nil || len(got) != 0 {
		t.Errorf("clean scan: %v, %v", got, err)
	}
}

func TestApplyMatchesAliasesAndDates(t *testing.T) {
	exceptions, err := ParseConfig(strings.NewReader(config))
	if err != nil {
		t.Fatal(err)
	}
	findings, err := ParseScan(strings.NewReader(scan))
	if err != nil {
		t.Fatal(err)
	}
	stale := Apply(findings, exceptions, day("2026-12-19"))
	if findings[0].Accepted == nil || findings[0].Accepted.ID != "GHSA-aaaa-aaaa-aaaa" {
		t.Errorf("GO-2026-0001 must be accepted through its GHSA alias: %+v", findings[0])
	}
	if findings[1].Accepted != nil || findings[1].Expired == nil {
		t.Errorf("GO-2026-0002 has only an expired exception: %+v", findings[1])
	}
	if len(stale) != 1 || stale[0].ID != "GO-2026-0009" {
		t.Errorf("stale = %+v, want only GO-2026-0009", stale)
	}

	var out bytes.Buffer
	if n := Report(&out, findings); n != 1 {
		t.Errorf("Report = %d unaccepted, want 1\n%s", n, out.String())
	}
	for _, want := range []string{
		"accepted  GO-2026-0001", "First line of the reason.",
		"VULNERABLE GO-2026-0002", "(v1.2.0)", "expired on 2026-12-01",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("report misses %q:\n%s", want, out.String())
		}
	}
}

func TestExceptionAppliesThroughItsLastDay(t *testing.T) {
	e := Exception{ID: "X", Until: day("2027-02-15"), Reason: "r"}
	if !e.activeOn(day("2027-02-15")) {
		t.Error("an exception applies on its ignoreUntil day")
	}
	if e.activeOn(day("2027-02-16")) {
		t.Error("an exception expires the day after ignoreUntil")
	}
}

// TestRun drives the whole command with a fake govulncheck.
func TestRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake scanner is a shell script")
	}
	dir := t.TempDir()
	cfg := filepath.Join(dir, "osv-scanner.toml")
	if err := os.WriteFile(cfg, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "scan.json")
	if err := os.WriteFile(out, []byte(scan), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	err := run(t.Context(), []string{"-dir", dir, "-config", cfg, "--", "cat", out}, &stdout, &stderr, day("2026-12-19"))
	if !errors.Is(err, errVulnerable) {
		t.Fatalf("run = %v, want errVulnerable\n%s%s", err, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "GO-2026-0009 expired") {
		t.Errorf("stale exception not reported:\n%s", stderr.String())
	}

	// Without the second finding everything is accepted.
	clean := strings.ReplaceAll(scan, `"function":"Do"`, `"function":""`)
	if err := os.WriteFile(out, []byte(clean), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if err := run(t.Context(), []string{"-dir", dir, "-config", cfg, "--", "cat", out}, &stdout, &stderr, day("2026-12-19")); err != nil {
		t.Fatalf("run = %v\n%s", err, stdout.String())
	}

	// A failing scanner is an error, not a pass.
	if err := run(t.Context(), []string{"-config", cfg, "--", "false"}, &stdout, &stderr, day("2026-12-19")); err == nil || errors.Is(err, errVulnerable) {
		t.Errorf("failing scanner: run = %v", err)
	}
}

// TestGoVersionsMatch: the Go release of CI, of the three modules'
// toolchain lines and of the images' build stages is one and the same.
// govulncheck judges the standard library by the Go it runs with, so a
// runner that resolved an older patch release would scan a standard
// library the images do not ship (or miss one they do).
func TestGoVersionsMatch(t *testing.T) {
	t.Parallel()

	read := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("..", "..", path))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	find := func(path string, re *regexp.Regexp) []string {
		t.Helper()
		var out []string
		for _, m := range re.FindAllStringSubmatch(read(path), -1) {
			out = append(out, m[1])
		}
		if len(out) == 0 {
			t.Fatalf("%s: no match for %s", path, re)
		}
		return out
	}

	want := find("go.mod", regexp.MustCompile(`(?m)^toolchain go(\S+)$`))[0]
	for path, re := range map[string]*regexp.Regexp{
		"tools/go.mod":                     regexp.MustCompile(`(?m)^toolchain go(\S+)$`),
		"deploy/caddy/go.mod":              regexp.MustCompile(`(?m)^toolchain go(\S+)$`),
		"Dockerfile":                       regexp.MustCompile(`(?m)^FROM golang:(\d+\.\d+\.\d+)-`),
		"deploy/caddy/Dockerfile":          regexp.MustCompile(`(?m)^FROM golang:(\d+\.\d+\.\d+)-`),
		"deploy/renderer/Dockerfile":       regexp.MustCompile(`(?m)^FROM golang:(\d+\.\d+\.\d+)-`),
		".github/actions/setup/action.yml": regexp.MustCompile(`go-version: "([^"]+)"`),
		".github/workflows/release.yml":    regexp.MustCompile(`go-version: "([^"]+)"`),
	} {
		for _, got := range find(path, re) {
			if got != want {
				t.Errorf("%s uses Go %s, go.mod's toolchain is %s", path, got, want)
			}
		}
	}
	if strings.Contains(read(".github/actions/setup/action.yml")+read(".github/workflows/release.yml"), "go-version-file") {
		t.Error("a workflow resolves Go from a file; pin the exact release with go-version")
	}
}
