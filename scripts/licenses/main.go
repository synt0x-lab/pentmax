// Command licenses writes the third-party license notices of a release artifact
// (THIRD_PARTY_LICENSES) and fails when a component's license is not
// recognized or not allowed.
//
// Components come from four sources:
//
//   - the Go modules linked into the given packages for every target platform
//     (go list -deps, run in the module directory given with -C), plus the Go
//     standard library;
//   - with -npm, the npm packages of the web bundle recorded by
//     web/bundled-packages.ts;
//   - with -crates, the Rust crates compiled into a bundled program, written by
//     scripts/cratesinventory;
//   - with -components (repeatable), a reviewed manifest of programs, content and
//     vendored code with their license files (components.go).
//
// Example:
//
//	go run ./scripts/licenses -title pentmax -npm web/build/bundled-packages.json \
//	  -components deploy/licenses/pentmax.json -o bin/THIRD_PARTY_LICENSES.pentmax ./cmd/pentmax
//
// The module cache must hold the dependencies (go mod download).
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// defaultTargets are the platforms of the published images. The union of
// their dependencies is listed, so that one notice file fits every platform.
const defaultTargets = "linux/amd64,linux/arm64"

// licenseFileName matches license and notice files at the root of a module or package.
var licenseFileName = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice)([-._].*)?$`)

// noticeFileName matches notice files: they are reproduced but carry no license text.
var noticeFileName = regexp.MustCompile(`(?i)^notice([-._].*)?$`)

type file struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

// Component kinds. The kind decides how the license is determined and which
// licenses are allowed (classify.go).
const (
	kindGoModule = "Go module"
	kindGo       = "Go"
	kindNpm      = "npm package"
	kindCrate    = "Rust crate"
	kindProgram  = "program"
	kindContent  = "content"
	kindVendored = "vendored code"
)

type component struct {
	Kind     string
	Name     string
	Version  string
	Declared string   // npm: the package.json license field; crates and manifests: the SPDX expression
	Reason   string   // manifests: why the declared license is correct and allowed
	Source   string   // manifests and crates: where the component and its source come from
	Authors  []string // crates: the authors in Cargo.toml (named above a generic text)
	Files    []file
	Licenses []string
	Generic  bool // the files are the generic text of the license (the crate ships none)
}

func main() {
	if err := run(os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "licenses:", err)
		os.Exit(1)
	}
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func run(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("licenses", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("o", "", "output file (required)")
	title := fs.String("title", "", "name of the artifact, for the header (required)")
	dir := fs.String("C", ".", "directory of the Go module that holds the packages")
	npm := fs.String("npm", "", "bundled npm packages (JSON written by web/bundled-packages.ts)")
	crates := fs.String("crates", "", "Rust crates of a bundled program (JSON written by scripts/cratesinventory)")
	var manifests multiFlag
	fs.Var(&manifests, "components", "manifest of programs, content and vendored code (repeatable)")
	targets := fs.String("targets", defaultTargets, "comma-separated GOOS/GOARCH pairs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" || *title == "" || fs.NArg() == 0 {
		fs.Usage()
		return errors.New("-o, -title and at least one package are required")
	}

	comps, err := goComponents(context.Background(), *dir, fs.Args(), strings.Split(*targets, ","))
	if err != nil {
		return err
	}
	if *npm != "" {
		n, err := npmComponents(*npm)
		if err != nil {
			return err
		}
		comps = append(comps, n...)
	}
	if *crates != "" {
		c, err := crateComponents(*crates)
		if err != nil {
			return err
		}
		comps = append(comps, c...)
	}
	for _, m := range manifests {
		c, err := manifestComponents(m)
		if err != nil {
			return err
		}
		comps = append(comps, c...)
	}

	var problems []string
	for i := range comps {
		problems = append(problems, check(&comps[i])...)
	}
	if len(problems) > 0 {
		return fmt.Errorf("%d license problem(s); review them and extend allowed or overrides:\n  %s",
			len(problems), strings.Join(problems, "\n  "))
	}

	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil { //nolint:gosec // A public output directory.
		return err
	}
	return os.WriteFile(*out, render(*title, comps), 0o644) //nolint:gosec // A public notice file.
}

// goComponents returns the Go standard library and every module linked into the
// packages on any of the targets.
func goComponents(ctx context.Context, dir string, pkgs, targets []string) ([]component, error) {
	type module struct {
		Path    string
		Version string
		Dir     string
		Main    bool
		Replace *module
	}
	modules := map[string]module{}

	for _, target := range targets {
		goos, goarch, ok := strings.Cut(strings.TrimSpace(target), "/")
		if !ok {
			return nil, fmt.Errorf("target %q: want GOOS/GOARCH", target)
		}
		args := append([]string{"list", "-deps", "-json=ImportPath,Standard,Module"}, pkgs...)
		cmd := exec.CommandContext(ctx, "go", args...) //nolint:gosec // go with the caller's package patterns.
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0", "GOFLAGS=-mod=readonly")
		cmd.Stderr = os.Stderr
		raw, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("go list for %s: %w", target, err)
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		for dec.More() {
			var p struct {
				Standard bool
				Module   *module
			}
			if err := dec.Decode(&p); err != nil {
				return nil, fmt.Errorf("go list output: %w", err)
			}
			if p.Standard || p.Module == nil || p.Module.Main {
				continue
			}
			m := *p.Module
			if r := m.Replace; r != nil {
				// A replacement by another module version is that module; one by a
				// local directory keeps the required module's name.
				if r.Version != "" {
					m = *r
				} else {
					m.Dir = r.Dir
				}
			}
			modules[m.Path+"@"+m.Version] = m
		}
	}

	std, err := goStd(ctx)
	if err != nil {
		return nil, err
	}
	comps := []component{std}
	for _, key := range slices.Sorted(maps.Keys(modules)) {
		m := modules[key]
		if m.Dir == "" {
			return nil, fmt.Errorf("module %s %s is not in the module cache (run go mod download)", m.Path, m.Version)
		}
		files, err := readLicenseFiles(m.Dir)
		if err != nil {
			return nil, err
		}
		comps = append(comps, component{Kind: kindGoModule, Name: m.Path, Version: m.Version, Files: files})
	}
	return comps, nil
}

// goStd describes the Go standard library and runtime, which every Go binary contains.
func goStd(ctx context.Context) (component, error) {
	raw, err := exec.CommandContext(ctx, "go", "env", "GOROOT", "GOVERSION").Output()
	if err != nil {
		return component{}, fmt.Errorf("go env: %w", err)
	}
	lines := strings.Fields(string(raw))
	if len(lines) != 2 {
		return component{}, fmt.Errorf("go env: unexpected output %q", raw)
	}
	// The official distribution keeps LICENSE in GOROOT; Linux distribution packages
	// (Arch, Fedora) move it to /usr/share/licenses.
	var text []byte
	for _, p := range []string{filepath.Join(lines[0], "LICENSE"), "/usr/share/licenses/go/LICENSE", "/usr/share/licenses/golang/LICENSE"} {
		if text, err = os.ReadFile(p); err == nil { //nolint:gosec // Fixed candidate paths.
			break
		}
	}
	if err != nil {
		return component{}, fmt.Errorf("license of the Go distribution (GOROOT %s): %w", lines[0], err)
	}
	return component{
		Kind: kindGo, Name: "Go standard library and runtime", Version: lines[1],
		Files: []file{{Name: "LICENSE", Text: string(text)}},
	}, nil
}

func npmComponents(path string) ([]component, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // A build input named by the caller.
	if err != nil {
		return nil, err
	}
	var pkgs []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		License string `json:"license"`
		Files   []file `json:"files"`
	}
	if err := json.Unmarshal(raw, &pkgs); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(pkgs) == 0 {
		// The web UI always bundles React; an empty list means the recording failed.
		return nil, fmt.Errorf("%s lists no packages", path)
	}
	comps := make([]component, 0, len(pkgs))
	for _, p := range pkgs {
		comps = append(comps, component{Kind: kindNpm, Name: p.Name, Version: p.Version, Declared: p.License, Files: p.Files})
	}
	return comps, nil
}

func readLicenseFiles(dir string) ([]file, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []file
	for _, e := range entries {
		if !e.Type().IsRegular() || !licenseFileName.MatchString(e.Name()) {
			continue
		}
		text, err := os.ReadFile(filepath.Join(dir, e.Name())) //nolint:gosec // A file of the module cache.
		if err != nil {
			return nil, err
		}
		files = append(files, file{Name: e.Name(), Text: string(text)})
	}
	return files, nil
}

// check determines the component's licenses and returns what is wrong: no license
// file, an unrecognized one, or a license that is not allowed for its kind. A
// reviewed override replaces the classification.
func check(c *component) []string {
	label := c.Name + " " + c.Version
	if o, ok := overrides[c.Name]; ok {
		c.Licenses = []string{o.license}
		if !allowedFor(c.Kind, o.license) {
			return []string{fmt.Sprintf("%s: override names %s, which is not allowed", label, o.license)}
		}
		if len(c.Files) == 0 {
			return []string{label + ": no license file to reproduce"}
		}
		return nil
	}
	switch c.Kind {
	case kindCrate:
		return checkCrate(c, label)
	case kindProgram, kindContent, kindVendored:
		return checkManifest(c, label)
	}

	var problems []string
	var licenses []string
	for _, f := range c.Files {
		if noticeFileName.MatchString(f.Name) {
			continue
		}
		ids := classify(f.Text)
		if len(ids) == 0 {
			problems = append(problems, fmt.Sprintf("%s: %s not recognized", label, f.Name))
		}
		for _, id := range ids {
			if !slices.Contains(licenses, id) {
				licenses = append(licenses, id)
			}
		}
	}
	slices.Sort(licenses)
	c.Licenses = licenses
	if len(licenses) == 0 && len(problems) == 0 {
		problems = append(problems, fmt.Sprintf("%s: no license file (declared: %q)", label, c.Declared))
	}
	for _, id := range licenses {
		if !allowedFor(c.Kind, id) {
			problems = append(problems, fmt.Sprintf("%s: %s is not allowed", label, id))
		}
	}
	return problems
}

// checkCrate evaluates the SPDX expression a crate declares in its Cargo.toml (cargo
// requires one; crates.io refuses invalid ones). An OR takes the first allowed
// alternative; a crate that ships no license file gets the generic text of its
// license, so an alternative with a generic text is preferred then.
func checkCrate(c *component, label string) []string {
	expr, err := parseSPDX(c.Declared)
	if err != nil {
		return []string{fmt.Sprintf("%s: license %q: %v", label, c.Declared, err)}
	}
	ok := func(id string) bool { return allowedFor(kindCrate, id) }
	if len(c.Files) == 0 {
		withText := func(id string) bool { return ok(id) && genericText(id) != "" }
		ids, found := expr.choose(withText)
		if !found {
			return []string{fmt.Sprintf("%s: no license file and no generic text for an allowed choice of %q", label, c.Declared)}
		}
		for _, id := range ids {
			c.Files = append(c.Files, file{Name: id + " (generic text; the crate ships no license file)", Text: genericText(id)})
		}
		c.Licenses, c.Generic = ids, true
		return nil
	}
	ids, found := expr.choose(ok)
	if !found {
		return []string{fmt.Sprintf("%s: %s is not allowed", label, c.Declared)}
	}
	c.Licenses = ids
	return nil
}

// checkManifest checks a component of a reviewed manifest: its declared license
// must be allowed for its kind, carry a reason, and come with its license files.
func checkManifest(c *component, label string) []string {
	var problems []string
	if strings.TrimSpace(c.Reason) == "" {
		problems = append(problems, label+": the manifest gives no reason for its license")
	}
	if len(c.Files) == 0 {
		problems = append(problems, label+": no license file to reproduce")
	}
	expr, err := parseSPDX(c.Declared)
	if err != nil {
		return append(problems, fmt.Sprintf("%s: license %q: %v", label, c.Declared, err))
	}
	ids, found := expr.choose(func(id string) bool { return allowedFor(c.Kind, id) })
	if !found {
		return append(problems, fmt.Sprintf("%s: %s is not allowed for %s", label, c.Declared, c.Kind))
	}
	c.Licenses = ids
	return problems
}

// render writes the notice file. A license text that is identical to one already
// reproduced is referenced instead of repeated (most Rust crates ship the same
// Apache-2.0 text); copyright lines are part of the text, so nothing is lost.
func render(title string, comps []component) []byte {
	var b bytes.Buffer
	rule := strings.Repeat("=", 80)
	fmt.Fprintf(&b, "Third-party software in %s\n\n", title)
	b.WriteString("This file lists the third-party components contained in this artifact and\n")
	b.WriteString("reproduces their license and notice files. It is generated at build time by\n")
	b.WriteString("scripts/licenses; do not edit it. Pentmax itself is licensed\n")
	b.WriteString("under the GNU Affero General Public License version 3 (AGPL-3.0-only),\n")
	b.WriteString("pentmax-cli under the Apache License 2.0.\n\n")
	for _, c := range comps {
		fmt.Fprintf(&b, "  %s %s (%s): %s\n", c.Name, c.Version, c.Kind, strings.Join(c.Licenses, ", "))
	}
	seen := map[[32]byte]string{}
	for _, c := range comps {
		fmt.Fprintf(&b, "\n%s\n%s %s (%s)\nLicense: %s\n", rule, c.Name, c.Version, c.Kind, strings.Join(c.Licenses, ", "))
		if c.Source != "" {
			fmt.Fprintf(&b, "Source: %s\n", c.Source)
		}
		if c.Generic {
			fmt.Fprintf(&b, "Authors: %s\n", strings.Join(c.Authors, "; "))
		}
		for _, f := range c.Files {
			text := strings.TrimRight(strings.ReplaceAll(f.Text, "\r\n", "\n"), "\n")
			sum := sha256.Sum256([]byte(text))
			if first, ok := seen[sum]; ok {
				fmt.Fprintf(&b, "\n--- %s: identical to the text reproduced for %s ---\n", f.Name, first)
				continue
			}
			seen[sum] = c.Name + " " + c.Version + " (" + f.Name + ")"
			fmt.Fprintf(&b, "\n--- %s ---\n\n%s\n", f.Name, text)
		}
	}
	return b.Bytes()
}
