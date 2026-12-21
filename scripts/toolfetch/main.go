// Command toolfetch downloads a pinned release binary of a developer tool
// that is not a Go module, verifies its SHA-256 and prints its local path.
//
//	go run ./scripts/toolfetch opengrep      # prints e.g. .tools/opengrep-1.33.1
//
// Binaries are cached in .tools/ (gitignored) under a versioned name; a
// cached file is re-verified on every call. Updating a tool means changing
// the version and every checksum below in one reviewed change, choosing a
// release at least 14 days old.
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type tool struct {
	version string
	// url returns the download URL of the release asset.
	url func(version, asset string) string
	// assets maps GOOS/GOARCH to the release asset name and its SHA-256.
	assets map[string]asset
}

// asset is a release file. If member is set, the file is a .tar.gz, .tar.xz
// or .zip archive and member is the executable inside it; the checksum
// always covers the downloaded file. .tar.xz archives are read by the
// system tar (no xz decoder in the standard library) after verification.
// libs are further members that the executable loads from its own
// directory (Windows DLLs); with libs, the tool gets a directory of its own
// in the cache, so that libraries of different tools or versions never mix.
type asset struct {
	name, sha256, member string
	libs                 []string
}

var tools = map[string]tool{
	// Opengrep v2.1.0 (2026-11-25), LGPL-2.1. Checksums are the digests
	// GitHub records for the release assets (verified for the linux/amd64
	// binary and the Windows archive by download on 2026-12-20). From v2 the
	// Windows build is a zip with the MinGW runtime DLLs next to the
	// executable.
	"opengrep": {
		version: "2.1.0",
		url: func(v, a string) string {
			return "https://github.com/opengrep/opengrep/releases/download/v" + v + "/" + a
		},
		assets: map[string]asset{
			"linux/amd64":  {name: "opengrep_linux_x86", sha256: "d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974"},
			"linux/arm64":  {name: "opengrep_linux_aarch64", sha256: "3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092"},
			"darwin/arm64": {name: "opengrep_osx_arm64", sha256: "0beb60121c3f1702c0aee34c0a7ca02599902f16676f54e4a95f317838f19bdd"},
			"darwin/amd64": {name: "opengrep_osx_x86", sha256: "4009b6fa5c45e027835b54837eedf7aa5ea7d778c77a9f98f27cfbc463b2a0da"},
			"windows/amd64": {
				name: "opengrep_windows_x86.zip", sha256: "de250811f7209619e4fdafff55e5f13cb24a70c9cb0ea86435c2c92393ea04ab",
				member: "opengrep.exe",
				libs: []string{
					"libgcc_s_seh-1.dll", "libgmp-10.dll", "libpcre2-8-0.dll",
					"libstdc++-6.dll", "libwinpthread-1.dll", "libzstd-1.dll",
				},
			},
		},
	},
	// zizmor v1.33.1 (2026-11-22), MIT; GitHub Actions security linter.
	// Checksums are the digests GitHub records for the release assets
	// (verified for the linux/amd64 asset by download on 2026-12-20).
	"zizmor": {
		version: "1.33.1",
		url: func(v, a string) string {
			return "https://github.com/zizmorcore/zizmor/releases/download/v" + v + "/" + a
		},
		assets: map[string]asset{
			"linux/amd64":   {"zizmor-x86_64-unknown-linux-gnu.tar.gz", "3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43", "zizmor", nil},
			"linux/arm64":   {"zizmor-aarch64-unknown-linux-gnu.tar.gz", "aa487c792a7cbbe86e4f8dccd3b66de33b3b51813c090aaa0842d7ea08a3fc35", "zizmor", nil},
			"darwin/arm64":  {"zizmor-aarch64-apple-darwin.tar.gz", "68516d45723aac36e9c87c47d56e8418009fcb919c6ceb44514d85b9d0c1c011", "zizmor", nil},
			"darwin/amd64":  {"zizmor-x86_64-apple-darwin.tar.gz", "8b609d38243c6dd6ddd29bf93d02d886eb507383fe4735b1cde73e66e4de4f29", "zizmor", nil},
			"windows/amd64": {"zizmor-x86_64-pc-windows-msvc.zip", "f02ebeedf651da468b4de19d31f0609050af74e11be41dc46d82e355cf44f68b", "zizmor.exe", nil},
		},
	},
	// Typst v0.15.1 (2026-07-17), Apache-2.0; the renderer's compiler.
	// The renderer image pins the same version and
	// the linux/amd64 and linux/arm64 checksums (deploy/renderer/Dockerfile);
	// the host binary runs the renderer's tests. Checksums computed from the
	// downloaded assets on 2026-11-18 and matching GitHub's digests; the
	// windows/arm64 one is GitHub's digest only.
	"typst": {
		version: "0.15.1",
		url: func(v, a string) string {
			return "https://github.com/typst/typst/releases/download/v" + v + "/" + a
		},
		assets: map[string]asset{
			"linux/amd64":   {"typst-x86_64-unknown-linux-musl.tar.xz", "a6d077d0a95eed5a2eba715b2dae06be954f624ccbf85758a03f389ded33118c", "typst-x86_64-unknown-linux-musl/typst", nil},
			"linux/arm64":   {"typst-aarch64-unknown-linux-musl.tar.xz", "5aa8d74a3d906e60ea12a66ac2f37f8eef1b14cbad7182a745e393a10c23dcee", "typst-aarch64-unknown-linux-musl/typst", nil},
			"darwin/arm64":  {"typst-aarch64-apple-darwin.tar.xz", "48f62ed034aa3a7978309579ac6ca00045e2ef0da73114e8af27cfd8e74dc05a", "typst-aarch64-apple-darwin/typst", nil},
			"darwin/amd64":  {"typst-x86_64-apple-darwin.tar.xz", "7f9fdd9584866245de9a79e0add8f9236fae6f40a8a45e2c4771ccc14db4e0fa", "typst-x86_64-apple-darwin/typst", nil},
			"windows/amd64": {"typst-x86_64-pc-windows-msvc.zip", "19ce3551153c2fe7ee9fa2f95208310c8f4d3209fedb699e0333faf8913f6736", "typst-x86_64-pc-windows-msvc/typst.exe", nil},
			"windows/arm64": {"typst-aarch64-pc-windows-msvc.zip", "4ab28e1b71ec3184d38d580ab797f499b6770d952b6b19167be5cea5c2662e14", "typst-aarch64-pc-windows-msvc/typst.exe", nil},
		},
	},
	// Pandoc 3.14 (2026-11-12), GPL-2.0-or-later; the renderer's DOCX writer.
	// The renderer image pins the same version and the
	// linux/amd64 and linux/arm64 checksums (deploy/renderer/Dockerfile); the
	// host binary runs the renderer's tests. Checksums are the digests GitHub
	// records for the release assets (verified for the Windows asset by
	// download on 2026-11-26).
	"pandoc": {
		version: "3.14",
		url: func(v, a string) string {
			return "https://github.com/jgm/pandoc/releases/download/" + v + "/" + a
		},
		assets: map[string]asset{
			"linux/amd64":   {"pandoc-3.14-linux-amd64.tar.gz", "c5f4720cdefb3f7bdc5d07202ef579feef0d1370773c873804dd8fdaa8c4f1b8", "pandoc-3.14/bin/pandoc", nil},
			"linux/arm64":   {"pandoc-3.14-linux-arm64.tar.gz", "c692f3d78a415741bbbac4cdbbbe26fa7edca1f43d2301b982fbf4009cc8cf7f", "pandoc-3.14/bin/pandoc", nil},
			"darwin/arm64":  {"pandoc-3.14-arm64-macOS.zip", "58d6593884fec9d4424b641b92503c316d9c36decb2891ff8d73ae74dd3b6304", "pandoc-3.14-arm64/bin/pandoc", nil},
			"darwin/amd64":  {"pandoc-3.14-x86_64-macOS.zip", "891708579061e7b1c1a6ce0df30ebb3cb2b6d0ca045ed3c8554ab830c1e0c270", "pandoc-3.14-x86_64/bin/pandoc", nil},
			"windows/amd64": {"pandoc-3.14-windows-x86_64.zip", "0144b96e8c7b023fd382ec5ef5bdc475e873f1019d6fa72502492df2c9a94a3b", "pandoc-3.14/pandoc.exe", nil},
		},
	},
}

const (
	cacheDir = ".tools"
	maxBytes = 512 << 20
)

func main() {
	if len(os.Args) != 2 {
		_, _ = fmt.Fprintln(os.Stderr, "usage: toolfetch TOOL")
		os.Exit(2)
	}
	path, err := fetch(os.Args[1])
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "toolfetch:", err)
		os.Exit(1)
	}
	_, _ = fmt.Println(path)
}

func fetch(name string) (string, error) {
	t, ok := tools[name]
	if !ok {
		return "", fmt.Errorf("unknown tool %q", name)
	}
	platform := runtime.GOOS + "/" + runtime.GOARCH
	a, ok := t.assets[platform]
	if !ok {
		return "", fmt.Errorf("%s: no pinned binary for %s", name, platform)
	}
	exe := filepath.Join(cacheDir, name+"-"+t.version)
	if len(a.libs) > 0 {
		exe = filepath.Join(cacheDir, name+"-"+t.version+".d", name)
	}
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	// The downloaded asset is cached as-is and verified on every call; for
	// archives the executable is re-extracted from the verified archive.
	download := exe
	if a.member != "" {
		download = filepath.Join(cacheDir, t.version+"-"+a.name)
	}

	if err := verify(download, a.sha256); errors.Is(err, os.ErrNotExist) {
		if err := get(t.url(t.version, a.name), download, a.sha256); err != nil {
			return "", fmt.Errorf("%s: %w", name, err)
		}
	} else if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "toolfetch: cached %s is invalid (%v); downloading again\n", download, err)
		if err := get(t.url(t.version, a.name), download, a.sha256); err != nil {
			return "", fmt.Errorf("%s: %w", name, err)
		}
	}

	if a.member != "" {
		if err := extract(download, a.member, exe); err != nil {
			return "", fmt.Errorf("%s: extracting %s: %w", name, a.member, err)
		}
		for _, lib := range a.libs {
			if err := extract(download, lib, filepath.Join(filepath.Dir(exe), lib)); err != nil {
				return "", fmt.Errorf("%s: extracting %s: %w", name, lib, err)
			}
		}
	}
	return exe, nil
}

// get downloads url to path, failing unless the content has the expected
// SHA-256. The file only appears at path after successful verification.
func get(url, path, want string) error {
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(cacheDir, "download-*.part")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()

	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Get(url) //nolint:noctx // one-shot CLI download
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("downloading %s: HTTP %d", url, resp.StatusCode)
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, maxBytes)); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("checksum mismatch for %s: got %s, want %s", url, got, want)
	}
	if err := os.Chmod(tmp.Name(), 0o755); err != nil { //nolint:gosec // G302: executable tool binary
		return err
	}
	return os.Rename(tmp.Name(), path) //nolint:gosec // G703: path built from constants (tool table)
}

// extract copies the archive member to dst.
func extract(archive, member, dst string) error {
	var r io.Reader
	switch {
	case strings.HasSuffix(archive, ".zip"):
		zr, err := zip.OpenReader(archive)
		if err != nil {
			return err
		}
		defer func() { _ = zr.Close() }()
		f, err := zr.Open(member)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		r = f
	case strings.HasSuffix(archive, ".tar.gz"):
		f, err := os.Open(archive) //nolint:gosec // G304: path built from constants
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		gz, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		tr := tar.NewReader(gz)
		for {
			hdr, err := tr.Next()
			if err != nil {
				return fmt.Errorf("member not found: %w", err)
			}
			if hdr.Name == member && hdr.Typeflag == tar.TypeReg {
				r = tr
				break
			}
		}
	case strings.HasSuffix(archive, ".tar.xz"):
		// The archive is verified; tar writes only the member to stdout.
		out, err := exec.Command("tar", "-xJOf", archive, member).Output() //nolint:gosec,noctx // G204: fixed program, paths from the tool table
		if err != nil {
			return fmt.Errorf("tar: %w", err)
		}
		r = bytes.NewReader(out)
	default:
		return fmt.Errorf("unsupported archive %s", archive)
	}

	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil { //nolint:gosec // G703: path built from constants (tool table)
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), "extract-*.part")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() //nolint:gosec // G703: temporary file in the tool's cache directory
	if _, err := io.Copy(tmp, io.LimitReader(r, maxBytes)); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o755); err != nil { //nolint:gosec // G302: executable tool binary
		return err
	}
	_ = os.Remove(dst)                //nolint:gosec // G703: path built from constants; Windows cannot rename over a file
	return os.Rename(tmp.Name(), dst) //nolint:gosec // G703: path built from constants (tool table)
}

// verify checks the SHA-256 of an existing file.
func verify(path, want string) error {
	f, err := os.Open(path) //nolint:gosec // G304: path built from constants
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("checksum mismatch: got %s", got)
	}
	return nil
}
