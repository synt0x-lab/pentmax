// Command cratesinventory lists the Rust crates compiled into a bundled program
// (Typst in the renderer image) with their licenses and license files, for the
// third-party notices (scripts/licenses -crates).
//
// It downloads the program's source release, verifies its SHA-256 and runs cargo in a
// pinned Rust container (cargo fetch, cargo metadata) for every target, so nothing
// from the source runs on the host and no Rust toolchain is needed. The crates are
// those reachable from the program's package through normal dependencies, without
// procedural macros (they run in the compiler and are not part of the binary), plus
// the build dependencies listed in compiledBuildDeps, whose C sources are compiled
// into it. Run it again when the program's version changes:
//
//	task licenses:typst
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// rustImage runs cargo. Pinned by digest like every image of the project; the
// toolchain version does not change the dependency graph of a locked build.
const rustImage = "rust:1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578"

// compiledBuildDeps are build dependencies that compile sources they carry into the
// binary, with the license files of those sources (relative to the crate).
var compiledBuildDeps = map[string][]string{
	// The vendored OpenSSL of Typst's Linux builds (feature vendor-openssl).
	"openssl-src": {"openssl/LICENSE.txt"},
}

// extraFiles are license files of sources that a normal dependency carries below its
// root, which the root-level search does not find.
var extraFiles = map[string][]string{
	// liblzma of XZ Utils, compiled by lzma-sys (public domain; the GPL parts of XZ
	// Utils are tools that are not built).
	"lzma-sys": {"xz-5.2/COPYING"},
}

var licenseFileName = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice)([-._].*)?$`)

type file struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

type crate struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	License string   `json:"license"`
	Authors []string `json:"authors"`
	Files   []file   `json:"-"`
	Refs    []ref    `json:"files"`
}

// ref names a license file of a crate by the SHA-256 of its text: most crates ship
// the same Apache-2.0 and MIT texts, which the inventory stores once.
type ref struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

type inventory struct {
	Program   string  `json:"program"`
	Version   string  `json:"version"`
	SourceURL string  `json:"source_url"`
	SourceSHA string  `json:"source_sha256"`
	Package   string  `json:"package"`
	Features  string  `json:"features"`
	Targets   string  `json:"targets"`
	Crates    []crate `json:"crates"`
	// Texts holds every license file text once, by its SHA-256.
	Texts map[string]string `json:"texts"`
}

func main() {
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "cratesinventory:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("cratesinventory", flag.ContinueOnError)
	program := fs.String("program", "", "name of the program (required)")
	version := fs.String("version", "", "version of the program (required)")
	srcURL := fs.String("source-url", "", "URL of the source release (.tar.gz, required)")
	srcSHA := fs.String("source-sha256", "", "SHA-256 of the source release (required)")
	pkg := fs.String("package", "", "cargo package of the binary (required)")
	manifestPath := fs.String("manifest-path", "Cargo.toml", "Cargo.toml of the package, relative to the source root")
	features := fs.String("features", "", "cargo features of the release build")
	targets := fs.String("targets", "x86_64-unknown-linux-musl,aarch64-unknown-linux-musl", "Rust targets of the shipped binaries")
	out := fs.String("o", "", "output file (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *program == "" || *version == "" || *srcURL == "" || *srcSHA == "" || *pkg == "" || *out == "" {
		fs.Usage()
		return errors.New("-program, -version, -source-url, -source-sha256, -package and -o are required")
	}

	work, err := os.MkdirTemp("", "cratesinventory-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(work) }()
	for _, d := range []string{"cargo", "src"} {
		if err := os.Mkdir(filepath.Join(work, d), 0o700); err != nil {
			return err
		}
	}
	if err := download(ctx, *srcURL, *srcSHA, filepath.Join(work, "source.tar.gz")); err != nil {
		return err
	}

	// Extract and fetch inside the container: the archive is untrusted input, and
	// tar there cannot write outside the mounted directory.
	if _, err := cargo(ctx, work, "tar -xzf /work/source.tar.gz -C /work/src --strip-components=1 && cargo fetch --locked --quiet"); err != nil {
		return err
	}

	crates := map[string]crate{}
	for _, target := range strings.Split(*targets, ",") {
		target = strings.TrimSpace(target)
		raw, err := cargo(ctx, work, fmt.Sprintf(
			"cargo metadata --offline --locked --format-version 1 --manifest-path %q --features %q --filter-platform %q",
			*manifestPath, *features, target))
		if err != nil {
			return err
		}
		if err := collect(raw, *pkg, work, crates); err != nil {
			return fmt.Errorf("%s: %w", target, err)
		}
	}

	inv := inventory{
		Program: *program, Version: *version, SourceURL: *srcURL, SourceSHA: *srcSHA,
		Package: *pkg, Features: *features, Targets: *targets, Texts: map[string]string{},
	}
	for _, key := range slices.Sorted(maps.Keys(crates)) {
		c := crates[key]
		c.Refs = []ref{}
		for _, f := range c.Files {
			sum := sha256.Sum256([]byte(f.Text))
			h := hex.EncodeToString(sum[:])
			inv.Texts[h] = f.Text
			c.Refs = append(c.Refs, ref{Name: f.Name, SHA256: h})
		}
		inv.Crates = append(inv.Crates, c)
	}
	b, err := json.MarshalIndent(inv, "", "  ")
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "%d crates\n", len(inv.Crates))
	return os.WriteFile(*out, append(b, '\n'), 0o644) //nolint:gosec // A public build input.
}

func download(ctx context.Context, url, want, dst string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	f, err := os.Create(dst) //nolint:gosec // A file in our temporary directory.
	if err != nil {
		return err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, 512<<20)); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("%s: SHA-256 %s, want %s", url, got, want)
	}
	return nil
}

// cargo runs a shell command in the Rust container with the work directory mounted
// at /work (source in /work/src, CARGO_HOME in /work/cargo) and returns its output.
func cargo(ctx context.Context, work, script string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "docker", "run", "--rm", //nolint:gosec // Fixed image; script built from flags of the maintainer.
		"--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"--env", "CARGO_HOME=/work/cargo",
		"--volume", work+":/work",
		"--workdir", "/work/src",
		rustImage, "sh", "-ec", script)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", script, err)
	}
	return out, nil
}

type metadata struct {
	Packages []struct {
		ID           string   `json:"id"`
		Name         string   `json:"name"`
		Version      string   `json:"version"`
		License      string   `json:"license"`
		LicenseFile  string   `json:"license_file"`
		Authors      []string `json:"authors"`
		ManifestPath string   `json:"manifest_path"`
		Source       *string  `json:"source"`
		Targets      []struct {
			Kind []string `json:"kind"`
		} `json:"targets"`
	} `json:"packages"`
	Resolve struct {
		Nodes []struct {
			ID   string `json:"id"`
			Deps []struct {
				Pkg      string `json:"pkg"`
				DepKinds []struct {
					Kind *string `json:"kind"`
				} `json:"dep_kinds"`
			} `json:"deps"`
		} `json:"nodes"`
	} `json:"resolve"`
	WorkspaceRoot string `json:"workspace_root"`
}

// collect walks the resolved graph from the package and adds the crates it reaches.
func collect(raw []byte, root, work string, crates map[string]crate) error {
	var m metadata
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("cargo metadata: %w", err)
	}
	type pkgInfo = struct {
		name, version, license, licenseFile, manifest string
		authors                                       []string
		local, procMacro                              bool
	}
	pkgs := map[string]pkgInfo{}
	rootID := ""
	for _, p := range m.Packages {
		info := pkgInfo{
			name: p.Name, version: p.Version, license: p.License, licenseFile: p.LicenseFile,
			manifest: p.ManifestPath, authors: p.Authors, local: p.Source == nil,
		}
		for _, t := range p.Targets {
			if slices.Contains(t.Kind, "proc-macro") {
				info.procMacro = true
			}
		}
		pkgs[p.ID] = info
		if p.Name == root && p.Source == nil {
			rootID = p.ID
		}
	}
	if rootID == "" {
		return fmt.Errorf("package %s not in the workspace", root)
	}
	deps := map[string][]string{}
	for _, n := range m.Resolve.Nodes {
		for _, d := range n.Deps {
			for _, k := range d.DepKinds {
				normal := k.Kind == nil
				build := k.Kind != nil && *k.Kind == "build"
				if normal || (build && compiledBuildDeps[pkgs[d.Pkg].name] != nil) {
					deps[n.ID] = append(deps[n.ID], d.Pkg)
					break
				}
			}
		}
	}

	// Host paths of the container's /work mount.
	hostPath := func(p string) string { return filepath.Join(work, strings.TrimPrefix(p, "/work/")) }
	wsRoot := hostPath(m.WorkspaceRoot)

	seen := map[string]bool{}
	queue := []string{rootID}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if seen[id] {
			continue
		}
		seen[id] = true
		p := pkgs[id]
		if p.procMacro {
			continue
		}
		queue = append(queue, deps[id]...)
		key := p.name + "@" + p.version
		if _, ok := crates[key]; ok {
			continue
		}
		if p.license == "" {
			return fmt.Errorf("%s declares no license expression (license-file: %q)", key, p.licenseFile)
		}
		dir := filepath.Dir(hostPath(p.manifest))
		files, err := licenseFiles(dir)
		if err != nil {
			return err
		}
		if len(files) == 0 && p.local {
			// Crates of the program's own workspace use the workspace's files.
			if files, err = licenseFiles(wsRoot); err != nil {
				return err
			}
		}
		for _, rel := range append(slices.Clone(compiledBuildDeps[p.name]), extraFiles[p.name]...) {
			text, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel))) //nolint:gosec // A file of a fetched crate.
			if err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
			files = append(files, file{Name: rel, Text: string(text)})
		}
		crates[key] = crate{Name: p.name, Version: p.version, License: p.license, Authors: p.authors, Files: files}
	}
	return nil
}

func licenseFiles(dir string) ([]file, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []file
	for _, e := range entries {
		if !e.Type().IsRegular() || !licenseFileName.MatchString(e.Name()) {
			continue
		}
		text, err := os.ReadFile(filepath.Join(dir, e.Name())) //nolint:gosec // A file of a fetched crate.
		if err != nil {
			return nil, err
		}
		files = append(files, file{Name: e.Name(), Text: string(text)})
	}
	return files, nil
}
