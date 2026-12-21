package renderer

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/pentmax/internal/render"
)

// blackhole is the proxy Typst is told to use: nothing listens there, so a
// package download fails even where the network would allow it. The
// container's lack of a network route is the real control; this is the
// second one.
const blackhole = "http://127.0.0.1:9"

// Diagnostics limits: Typst's messages are passed back for template
// authors, bounded in size.
const (
	maxDiagnosticBytes = 16 << 10
	maxDiagnosticLines = 50
)

// jobDirs are the directories of one render. Only src is visible to Typst
// as its project root; the package directories exist and stay empty.
type jobDirs struct {
	src, packages, cache, home, output string
}

func makeDirs(job string, format render.Format) (jobDirs, error) {
	d := jobDirs{
		src:      filepath.Join(job, "src"),
		packages: filepath.Join(job, "packages"),
		cache:    filepath.Join(job, "cache"),
		home:     filepath.Join(job, "home"),
	}
	for _, p := range []string{d.src, d.packages, d.cache, d.home, filepath.Join(job, "out")} {
		if err := os.Mkdir(p, 0o700); err != nil {
			return jobDirs{}, err
		}
	}
	d.output = filepath.Join(job, "out", "document."+string(format))
	return d, nil
}

// FontDir is the bundle directory whose fonts Typst may use in addition to
// its embedded ones.
const FontDir = "fonts"

// typstArgs are the arguments of one compile: confined to the source
// directory, no system fonts (only Typst's embedded ones and fonts in the
// bundle's FontDir), empty package directories, a fixed creation time,
// short diagnostics.
func typstArgs(d jobDirs, created int64) []string {
	return []string{
		"compile",
		"--root", d.src,
		"--font-path", filepath.Join(d.src, FontDir),
		"--ignore-system-fonts",
		"--package-path", d.packages,
		"--package-cache-path", d.cache,
		"--creation-timestamp", strconv.FormatInt(created, 10),
		"--diagnostic-format", "short",
		"--format", "pdf",
		filepath.Join(d.src, render.Entry),
		d.output,
	}
}

// typstEnv is the complete environment of Typst: nothing is inherited.
func typstEnv(d jobDirs) []string {
	env := []string{
		"HOME=" + d.home,
		"XDG_CACHE_HOME=" + d.cache,
		"XDG_DATA_HOME=" + d.packages,
		"HTTP_PROXY=" + blackhole, "HTTPS_PROXY=" + blackhole, "ALL_PROXY=" + blackhole,
		"http_proxy=" + blackhole, "https_proxy=" + blackhole, "all_proxy=" + blackhole,
	}
	if runtime.GOOS == "windows" { // development and tests only
		env = append(env, "SystemRoot="+os.Getenv("SystemRoot"))
	}
	return env
}

func (s *Service) typst(ctx context.Context, d jobDirs, created int64) error {
	runCtx, cancel := context.WithTimeout(ctx, s.o.Timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, s.o.Typst, typstArgs(d, created)...) //nolint:gosec // G204: fixed binary, arguments built here
	cmd.Dir = d.src
	cmd.Env = typstEnv(d)
	cmd.Stdin = nil
	cmd.Stdout = nil
	stderr := &capped{max: maxDiagnosticBytes * 4}
	cmd.Stderr = stderr
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return nil
	case errors.Is(runCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil:
		return &render.Error{Code: render.CodeTimeout, Detail: "the render exceeded " + s.o.Timeout.String()}
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.As(err, &exit) && exit.ExitCode() == -1:
		// Killed by a signal, in the container most likely the OOM killer.
		return &render.Error{Code: render.CodeKilled, Detail: "Typst was killed (memory limit?)"}
	case errors.As(err, &exit):
		return &render.Error{Code: render.CodeCompileError, Diagnostics: cleanDiagnostics(stderr.String(), d.src)}
	default:
		return &render.Error{Code: render.CodeInternal, Detail: "Typst could not be started"}
	}
}

// cleanDiagnostics removes the work directory from Typst's messages (paths
// become relative to the bundle) and bounds them.
func cleanDiagnostics(s, src string) string {
	for _, prefix := range []string{`\\?\` + src, src, filepath.ToSlash(src)} {
		s = strings.ReplaceAll(s, prefix+string(filepath.Separator), "")
		s = strings.ReplaceAll(s, prefix+"/", "")
		s = strings.ReplaceAll(s, prefix, "")
	}
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > maxDiagnosticLines {
		lines = append(lines[:maxDiagnosticLines], "…")
	}
	out := strings.Join(lines, "\n")
	if len(out) > maxDiagnosticBytes {
		out = strings.ToValidUTF8(out[:maxDiagnosticBytes], "") + "…"
	}
	return out
}

// capped keeps the first max bytes written and discards the rest.
type capped struct {
	buf bytes.Buffer
	max int
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); room > 0 {
		c.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

func (c *capped) String() string { return c.buf.String() }

// TypstVersion runs `typst --version` (first line, e.g. "typst 0.15.1
// (9dfd3a08)").
func TypstVersion(ctx context.Context, typst string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, typst, "--version")
	cmd.Env = []string{}
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return line, nil
}
