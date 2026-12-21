package renderer

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/synt0x-lab/pentmax/internal/render"
)

// Pandoc renders DOCX bundles: document.json, Pandoc's JSON form
// of its document AST built by pentmax from the report data, and an
// optional reference document with the template's styles. Pandoc never
// parses Markdown or any markup here: user content arrives as Str nodes.

// HeapPattern is the form of Options.PandocMaxHeap: a size for the GHC
// runtime's -M option, e.g. "512m" or "1g".
var HeapPattern = regexp.MustCompile(`^[1-9][0-9]{0,5}[mg]$`)

// heapExhausted is the exit code of a GHC program that ran out of its heap
// limit (+RTS -M).
const heapExhausted = 251

// pandocArgs are the arguments of one conversion:
//   - --sandbox: readers and writers read only the files named on the
//     command line (document.json, reference.docx); images must be data
//     URIs, anything else fails;
//   - --fail-if-warnings: a resource that cannot be read fails the render
//     instead of silently leaving an image out;
//   - --data-dir: an empty directory, so no user data directory (defaults,
//     reference documents, filters) is ever read;
//   - +RTS -M: the heap limit of the Haskell runtime, a per-process memory
//     limit the Typst run does not have.
//
// Under --sandbox Pandoc runs on its pure IO: its clock reads 1970-01-01 and
// ZIP entries carry 1980-01-01, so the same bundle always gives the same
// bytes. pentmax writes the document's dates afterwards (internal/docx).
func pandocArgs(d jobDirs, reference bool, heap string) []string {
	args := []string{
		"--sandbox",
		"--fail-if-warnings",
		"--data-dir", d.packages,
		"--from", "json",
		"--to", "docx",
		"--output", d.output,
	}
	if reference {
		args = append(args, "--reference-doc", filepath.Join(d.src, render.ReferenceDOCX))
	}
	return append(args, filepath.Join(d.src, render.EntryDOCX), "+RTS", "-M"+heap, "-RTS")
}

// pandocEnv is the complete environment of Pandoc: nothing is inherited.
func pandocEnv(d jobDirs) []string {
	env := []string{
		"HOME=" + d.home,
		"XDG_CACHE_HOME=" + d.cache,
		"XDG_DATA_HOME=" + d.packages,
		"XDG_CONFIG_HOME=" + d.home,
		"HTTP_PROXY=" + blackhole, "HTTPS_PROXY=" + blackhole, "ALL_PROXY=" + blackhole,
		"http_proxy=" + blackhole, "https_proxy=" + blackhole, "all_proxy=" + blackhole,
	}
	if runtime.GOOS == "windows" { // development and tests only
		env = append(env, "SystemRoot="+os.Getenv("SystemRoot"), "APPDATA="+d.home)
	}
	return env
}

func (s *Service) pandoc(ctx context.Context, d jobDirs) error {
	_, err := os.Stat(filepath.Join(d.src, render.ReferenceDOCX))
	reference := err == nil
	runCtx, cancel := context.WithTimeout(ctx, s.o.Timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, s.o.Pandoc, pandocArgs(d, reference, s.o.PandocMaxHeap)...) //nolint:gosec // G204: fixed binary, arguments built here
	cmd.Dir = d.src
	cmd.Env = pandocEnv(d)
	cmd.Stdin = nil
	cmd.Stdout = nil
	stderr := &capped{max: maxDiagnosticBytes * 4}
	cmd.Stderr = stderr
	cmd.WaitDelay = 2 * time.Second
	err = cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return nil
	case errors.Is(runCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil:
		return &render.Error{Code: render.CodeTimeout, Detail: "the render exceeded " + s.o.Timeout.String()}
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.As(err, &exit) && exit.ExitCode() == heapExhausted:
		return &render.Error{Code: render.CodeKilled, Detail: "Pandoc exceeded its heap limit of " + s.o.PandocMaxHeap}
	case errors.As(err, &exit) && exit.ExitCode() == -1:
		return &render.Error{Code: render.CodeKilled, Detail: "Pandoc was killed (memory limit?)"}
	case errors.As(err, &exit):
		return &render.Error{Code: render.CodeCompileError, Diagnostics: cleanDiagnostics(stderr.String(), d.src)}
	default:
		return &render.Error{Code: render.CodeInternal, Detail: "Pandoc could not be started"}
	}
}

// rawNodes are the Pandoc AST elements that carry markup in an output
// format verbatim. pentmax never writes them; a document that has one is
// refused before Pandoc runs, because raw OpenXML would put whatever it
// holds (fields, external links, objects) into the DOCX.
var rawNodes = map[string]bool{"RawBlock": true, "RawInline": true}

// checkDocument reads document.json as a stream of JSON tokens and refuses
// it unless it is one JSON value without raw nodes (an object member "t"
// whose value is RawBlock or RawInline). Strings are not kept, so the check
// needs little memory even for a document with large data URIs.
func checkDocument(r io.Reader) error {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	// For each open container: whether it is an object, and whether the
	// next string token in it is a key.
	type frame struct{ object, wantKey bool }
	var stack []frame
	key := ""
	values := 0 // top-level values
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if len(stack) == 0 {
			if values++; values > 1 {
				return &render.Error{Code: render.CodeBundleInvalid, Detail: render.EntryDOCX + " holds more than one JSON value"}
			}
		}
		if err != nil {
			return &render.Error{Code: render.CodeBundleInvalid, Detail: render.EntryDOCX + " is not valid JSON"}
		}
		top := len(stack) - 1
		isKey := top >= 0 && stack[top].object && stack[top].wantKey
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{', '[':
				if top >= 0 && stack[top].object {
					stack[top].wantKey = true // the container is this member's value
				}
				stack = append(stack, frame{object: v == '{', wantKey: v == '{'})
			case '}', ']':
				stack = stack[:top]
			}
			continue
		case string:
			if isKey {
				key = v
				stack[top].wantKey = false
				continue
			}
			if key == "t" && top >= 0 && stack[top].object && rawNodes[v] {
				return &render.Error{Code: render.CodeBundleInvalid, Detail: render.EntryDOCX + " contains a raw " + strings.TrimPrefix(v, "Raw") + " node"}
			}
		}
		if top >= 0 && stack[top].object {
			stack[top].wantKey = true
		}
		key = ""
	}
	if len(stack) != 0 {
		return &render.Error{Code: render.CodeBundleInvalid, Detail: render.EntryDOCX + " is not valid JSON"}
	}
	return nil
}

// PandocVersion runs `pandoc --version` (first line, e.g. "pandoc 3.14").
func PandocVersion(ctx context.Context, pandoc string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, pandoc, "--version")
	cmd.Env = []string{}
	if runtime.GOOS == "windows" {
		cmd.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot")}
	}
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return strings.TrimSpace(line), nil
}
