package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParseSPDX(t *testing.T) {
	t.Parallel()

	ok := func(id string) bool { return allowedFor(kindCrate, id) }
	tests := []struct {
		expr string
		want []string // nil: not satisfiable
	}{
		{"MIT", []string{"MIT"}},
		{"MIT OR Apache-2.0", []string{"MIT"}},
		{"Apache-2.0 OR MIT", []string{"Apache-2.0"}},
		{"MIT/Apache-2.0", []string{"MIT"}},
		{"Apache-2.0 / MIT", []string{"Apache-2.0"}},
		{"GPL-3.0-only OR MIT", []string{"MIT"}},
		{"MIT AND (MIT OR Apache-2.0)", []string{"MIT"}},
		{"(MIT OR Apache-2.0) AND Unicode-3.0", []string{"MIT", "Unicode-3.0"}},
		{"Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT", []string{"Apache-2.0 WITH LLVM-exception"}},
		{"mit or apache-2.0", nil}, // IDs are case-sensitive; operators are not
		{"MIT or Apache-2.0", []string{"MIT"}},
		{"MIT AND GPL-2.0-only", nil},
		{"GPL-2.0-or-later", nil},
		{"LGPL-2.1-only OR GPL-3.0-only", nil},
		// AND binds tighter than OR: MIT OR (GPL AND Zlib).
		{"MIT OR GPL-3.0-only AND Zlib", []string{"MIT"}},
		{"GPL-3.0-only AND Zlib OR MIT", []string{"MIT"}},
	}
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			t.Parallel()
			e, err := parseSPDX(tt.expr)
			if err != nil {
				t.Fatal(err)
			}
			got, found := e.choose(ok)
			if found != (tt.want != nil) || !slices.Equal(got, tt.want) {
				t.Errorf("choose() = %v, %v; want %v", got, found, tt.want)
			}
		})
	}

	for _, bad := range []string{"", "MIT OR", "(MIT", "MIT)", "AND MIT", "MIT WITH", "MIT WITH OR Zlib", strings.Repeat("(", 40) + "MIT" + strings.Repeat(")", 40), strings.Repeat("MIT OR ", 100) + "MIT"} {
		if _, err := parseSPDX(bad); err == nil {
			t.Errorf("parseSPDX(%q) accepted", bad)
		}
	}
}

func FuzzParseSPDX(f *testing.F) {
	for _, s := range []string{"MIT", "MIT OR Apache-2.0", "(MIT OR Apache-2.0) AND Unicode-3.0", "Apache-2.0 WITH LLVM-exception", "MIT/Apache-2.0"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		e, err := parseSPDX(s)
		if err != nil {
			return
		}
		// Whatever parses must evaluate without panicking, and an expression
		// satisfiable with nothing allowed would be a bug.
		if _, found := e.choose(func(string) bool { return false }); found {
			t.Errorf("%q satisfiable with no license allowed", s)
		}
	})
}

func TestAllowedFor(t *testing.T) {
	t.Parallel()

	tests := []struct {
		kind, id string
		want     bool
	}{
		{kindGoModule, "MIT", true},
		{kindGoModule, "GPL-2.0-or-later", false},
		{kindNpm, "CC-BY-SA-4.0", false},
		{kindCrate, "Apache-2.0 WITH LLVM-exception", true},
		{kindCrate, "GPL-2.0-only WITH Classpath-exception-2.0", false},
		{kindVendored, "GPL-2.0-or-later", false},
		{kindProgram, "GPL-2.0-or-later", true},
		{kindProgram, "GPL-3.0-only", false},
		{kindProgram, "AGPL-3.0-only", false},
		{kindContent, "CC-BY-SA-4.0", true},
		{kindContent, "MIT", true},
		{kindContent, "LicenseRef-MITRE-CWE", true},
		{kindNpm, "LicenseRef-MITRE-CWE", false},
		{kindContent, "CC-BY-NC-4.0", false},
		{kindGoModule, "CC-BY-SA-4.0", false},
	}
	for _, tt := range tests {
		if got := allowedFor(tt.kind, tt.id); got != tt.want {
			t.Errorf("allowedFor(%q, %q) = %v, want %v", tt.kind, tt.id, got, tt.want)
		}
	}
}

// TestCheckCrate covers the crates of a bundled program: the declared expression
// decides, and a crate without license files gets a generic text.
func TestCheckCrate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		comp     component
		licenses []string
		generic  bool
		problem  string
	}{
		{"files", component{Kind: kindCrate, Name: "a", Declared: "MIT OR Apache-2.0", Files: []file{{Name: "LICENSE-MIT", Text: mitText}}}, []string{"MIT"}, false, ""},
		{"no files, generic MIT", component{Kind: kindCrate, Name: "b", Declared: "MIT/Apache-2.0"}, []string{"MIT"}, true, ""},
		{"no files, exception uses the base text", component{Kind: kindCrate, Name: "c", Declared: "Apache-2.0 WITH LLVM-exception OR MIT"}, []string{"Apache-2.0 WITH LLVM-exception"}, true, ""},
		{"no files, only an allowed choice without text", component{Kind: kindCrate, Name: "d", Declared: "Zlib"}, nil, false, "no generic text"},
		{"GPL crate", component{Kind: kindCrate, Name: "e", Declared: "GPL-3.0-or-later", Files: []file{{Name: "COPYING", Text: "x"}}}, nil, false, "GPL-3.0-or-later is not allowed"},
		{"invalid expression", component{Kind: kindCrate, Name: "f", Declared: "MIT OR", Files: []file{{Name: "LICENSE", Text: "x"}}}, nil, false, "unexpected end"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := tt.comp
			got := check(&c)
			if tt.problem != "" {
				if len(got) != 1 || !strings.Contains(got[0], tt.problem) {
					t.Fatalf("check() = %v, want one problem containing %q", got, tt.problem)
				}
				return
			}
			if len(got) != 0 || !slices.Equal(c.Licenses, tt.licenses) || c.Generic != tt.generic {
				t.Fatalf("check() = %v, licenses %v, generic %v", got, c.Licenses, c.Generic)
			}
			if tt.generic && (len(c.Files) == 0 || c.Files[0].Text == "") {
				t.Errorf("no generic text added: %v", c.Files)
			}
		})
	}
}

func writeManifest(t *testing.T, dir string, comps []map[string]any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"components": comps})
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "m.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestManifest(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "COPYING"), []byte(gplText), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(gplText))
	pin := hex.EncodeToString(sum[:])
	entry := func(kind, license, reason, sha string) map[string]any {
		return map[string]any{
			"kind": kind, "name": "prog", "version": "1", "license": license, "reason": reason,
			"files": []map[string]any{{"name": "COPYING", "path": "COPYING", "sha256": sha}},
		}
	}

	tests := []struct {
		name    string
		entry   map[string]any
		loadErr string
		problem string
	}{
		{"GPL program", entry(kindProgram, "GPL-2.0-or-later", "separate process", pin), "", ""},
		{"GPL as vendored code", entry(kindVendored, "GPL-2.0-or-later", "pasted in", pin), "", "not allowed for vendored code"},
		{"GPL-3.0 program", entry(kindProgram, "GPL-3.0-only", "separate process", pin), "", "not allowed for program"},
		{"no reason", entry(kindProgram, "GPL-2.0-or-later", " ", pin), "", "no reason"},
		{"changed file", entry(kindProgram, "GPL-2.0-or-later", "separate process", strings.Repeat("0", 64)), "review the change", ""},
		{"unknown kind", entry("library", "MIT", "x", pin), "unknown kind", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			sub := t.TempDir()
			if err := os.WriteFile(filepath.Join(sub, "COPYING"), []byte(gplText), 0o600); err != nil {
				t.Fatal(err)
			}
			comps, err := manifestComponents(writeManifest(t, sub, []map[string]any{tt.entry}))
			if tt.loadErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.loadErr) {
					t.Fatalf("load error %v, want %q", err, tt.loadErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got := check(&comps[0])
			switch {
			case tt.problem == "" && len(got) != 0:
				t.Errorf("check() = %v, want no problem", got)
			case tt.problem != "" && (len(got) != 1 || !strings.Contains(got[0], tt.problem)):
				t.Errorf("check() = %v, want one problem containing %q", got, tt.problem)
			}
		})
	}
}

// TestRepositoryManifests loads the checked-in manifests and the crate inventory, so
// a changed license file or a stale pin fails here before an image build.
func TestRepositoryManifests(t *testing.T) {
	t.Parallel()

	for _, m := range []string{"../../deploy/licenses/pentmax.json", "../../deploy/licenses/renderer.json"} {
		comps, err := manifestComponents(m)
		if err != nil {
			t.Fatal(err)
		}
		for i := range comps {
			if p := check(&comps[i]); len(p) != 0 {
				t.Errorf("%s: %v", m, p)
			}
		}
	}
	comps, err := crateComponents("../../deploy/licenses/typst-crates.json")
	if err != nil {
		t.Fatal(err)
	}
	for i := range comps {
		if p := check(&comps[i]); len(p) != 0 {
			t.Errorf("typst-crates.json: %v", p)
		}
	}
}

// TestTypstInventoryMatchesDockerfile keeps the crate inventory in step with the
// Typst version the renderer image downloads.
func TestTypstInventoryMatchesDockerfile(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../../deploy/renderer/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	var want string
	for line := range strings.SplitSeq(string(raw), "\n") {
		if v, ok := strings.CutPrefix(line, "ARG TYPST_VERSION="); ok {
			want = strings.TrimSpace(v)
		}
	}
	b, err := os.ReadFile("../../deploy/licenses/typst-crates.json")
	if err != nil {
		t.Fatal(err)
	}
	var inv crateInventory
	if err := json.Unmarshal(b, &inv); err != nil {
		t.Fatal(err)
	}
	if want == "" || inv.Version != want {
		t.Errorf("typst-crates.json is for Typst %q, the Dockerfile downloads %q; run task licenses:typst", inv.Version, want)
	}
}

func TestRenderDeduplicates(t *testing.T) {
	t.Parallel()

	comps := []component{
		{Kind: kindCrate, Name: "a", Version: "1", Licenses: []string{"MIT"}, Files: []file{{Name: "LICENSE", Text: mitText}}},
		{Kind: kindCrate, Name: "b", Version: "2", Licenses: []string{"MIT"}, Files: []file{{Name: "LICENSE-MIT", Text: mitText + "\r\n"}}},
	}
	out := string(render("test", comps))
	if n := strings.Count(out, "Permission is hereby granted"); n != 1 {
		t.Errorf("MIT text reproduced %d times, want once", n)
	}
	if !strings.Contains(out, "--- LICENSE-MIT: identical to the text reproduced for a 1 (LICENSE) ---") {
		t.Errorf("no reference to the first copy:\n%s", out)
	}
}

// TestPlantedGoDependency is the end-to-end check the roadmap asks for: a Go module
// that depends on a GPL-licensed module fails the run, and the same module with an
// MIT license passes and is listed.
func TestPlantedGoDependency(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs go list")
	}

	for _, tt := range []struct {
		name, license, wantErr string
	}{
		{"GPL", gplText, "example.com/planted v0.0.0-00010101000000-000000000000: GPL is not allowed"},
		{"MIT", mitText, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			write := func(rel, text string) {
				t.Helper()
				p := filepath.Join(dir, filepath.FromSlash(rel))
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			write("planted/go.mod", "module example.com/planted\n\ngo 1.27\n")
			write("planted/planted.go", "package planted\n\nfunc Hello() string { return \"hi\" }\n")
			write("planted/LICENSE", tt.license)
			write("app/go.mod", "module example.com/app\n\ngo 1.27\n\nrequire example.com/planted v0.0.0-00010101000000-000000000000\n\nreplace example.com/planted => ../planted\n")
			write("app/main.go", "package main\n\nimport \"example.com/planted\"\n\nfunc main() { println(planted.Hello()) }\n")

			out := filepath.Join(dir, "THIRD_PARTY_LICENSES")
			err := run([]string{"-C", filepath.Join(dir, "app"), "-title", "planted", "-o", out, "."}, os.Stderr)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("run() = %v, want an error containing %q", err, tt.wantErr)
				}
				if _, statErr := os.Stat(out); statErr == nil {
					t.Error("notice file written despite the problem")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(b), "example.com/planted v0.0.0-00010101000000-000000000000 (Go module): MIT") {
				t.Errorf("planted module not listed:\n%.2000s", b)
			}
		})
	}
}

// TestTypstVersionsMatch keeps the Typst source release of the Taskfile
// (task licenses:typst, task vuln:typst) on the version the renderer image
// downloads, so that the crate inventory and the vulnerability scan describe
// the shipped binary.
func TestTypstVersionsMatch(t *testing.T) {
	t.Parallel()

	find := func(path, prefix string) string {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.SplitSeq(string(raw), "\n") {
			if v, ok := strings.CutPrefix(line, prefix); ok {
				return strings.TrimSpace(v)
			}
		}
		t.Fatalf("%s has no line starting with %q", path, prefix)
		return ""
	}
	docker := find("../../deploy/renderer/Dockerfile", "ARG TYPST_VERSION=")
	task := find("../../Taskfile.yml", "  TYPST_VERSION: ")
	if docker != task {
		t.Errorf("Taskfile.yml scans Typst %s, the Dockerfile downloads %s; update TYPST_VERSION and TYPST_SOURCE_SHA256", task, docker)
	}
}
