package renderer_test

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/render"
	"github.com/synt0x-lab/pentmax/internal/render/rendertest"
	"github.com/synt0x-lab/pentmax/internal/renderer"
)

const token = "renderer-test-token-1234567890abcdef"

type fixture struct {
	srv     *httptest.Server
	client  *render.Client
	workDir string
	logs    *bytes.Buffer
}

func newFixture(t *testing.T, mod func(*renderer.Options)) *fixture {
	t.Helper()
	typst := rendertest.Typst(t)
	work := t.TempDir()
	logs := &bytes.Buffer{}
	o := renderer.Options{
		Token: config.NewSecret(token), Typst: typst, TypstVersion: "typst " + rendertest.Version, Version: "test",
		WorkDir: work, Timeout: 30 * time.Second, MaxBundleBytes: 4 << 20, MaxOutputBytes: 16 << 20,
		Log: slog.New(slog.NewJSONHandler(logs, nil)),
	}
	if mod != nil {
		mod(&o)
	}
	srv := httptest.NewServer(renderer.New(o))
	t.Cleanup(srv.Close)
	c, err := render.NewClient(render.ClientOptions{
		URL: srv.URL, Token: token, Timeout: time.Minute, MaxBundleBytes: o.MaxBundleBytes, MaxOutputBytes: 32 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{srv: srv, client: c, workDir: work, logs: logs}
}

func bundle(main string, extra ...string) render.Bundle {
	b := render.Bundle{Files: map[string][]byte{render.Entry: []byte(main)}}
	for i := 0; i+1 < len(extra); i += 2 {
		b.Files[extra[i]] = []byte(extra[i+1])
	}
	return b
}

func renderErr(t *testing.T, f *fixture, b render.Bundle) *render.Error {
	t.Helper()
	_, err := f.client.Render(context.Background(), b, render.Params{CreatedAt: time.Unix(0, 0)}, io.Discard)
	var re *render.Error
	if !errors.As(err, &re) {
		t.Fatalf("Render error = %v, want *render.Error", err)
	}
	return re
}

// assertClean checks that every per-request directory was removed. The
// handler removes it after the response is sent, so it is polled briefly.
func assertClean(t *testing.T, f *fixture) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		entries, err := os.ReadDir(f.workDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("work directory not cleaned up: %d entries", len(entries))
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestSelfTestIsReproducible(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	ctx := context.Background()
	first, err := f.client.SelfTestRun(ctx)
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.client.SelfTestRun(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if first.SHA256 != second.SHA256 || first.Bytes == 0 {
		t.Errorf("two renders differ: %s (%d) vs %s (%d)", first.SHA256, first.Bytes, second.SHA256, second.Bytes)
	}
	if first.Version.Typst != "typst "+rendertest.Version {
		t.Errorf("version = %+v", first.Version)
	}

	var pdf bytes.Buffer
	if _, err := f.client.Render(ctx, render.SelfTestBundle(), render.Params{CreatedAt: time.Unix(1700000000, 0)}, &pdf); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(pdf.Bytes(), []byte("%PDF-")) {
		t.Errorf("not a PDF: %q", pdf.Bytes()[:min(8, pdf.Len())])
	}
	// A per-document limit below the client's.
	_, err = f.client.Render(ctx, render.SelfTestBundle(), render.Params{MaxBytes: int64(pdf.Len() - 1)}, io.Discard)
	if re := (*render.Error)(nil); !errors.As(err, &re) || re.Code != render.CodeOutputTooLarge {
		t.Errorf("below the per-document limit: %v", err)
	}
	// The creation time is the requested one, not the current time.
	if !bytes.Contains(pdf.Bytes(), []byte("2023-11-14")) && !bytes.Contains(pdf.Bytes(), []byte("D:20231114")) {
		t.Error("the PDF does not carry the requested creation time")
	}
	assertClean(t, f)
}

// TestConfinement verifies the Typst properties the renderer relies on: no file
// outside the bundle can be read, absolute paths resolve inside the bundle,
// packages cannot be fetched.
func TestConfinement(t *testing.T) {
	t.Parallel()
	const secret = "pentmax-confinement-canary"
	for name, src := range map[string]func(workDir string) string{
		// The job's source directory is <work>/job-*/src; the canary sits
		// next to the work directory.
		"parent":   func(w string) string { return `#read("../../../` + filepath.Base(w) + `-secret.txt")` },
		"absolute": func(string) string { return `#read("/etc/passwd")` },
		"package":  func(string) string { return `#import "@preview/cetz:0.3.4": *` },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel() // each case has its own renderer (one render at a time)
			f := newFixture(t, nil)
			canary := filepath.Join(f.workDir, "..", filepath.Base(f.workDir)+"-secret.txt")
			if err := os.WriteFile(canary, []byte(secret), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Remove(canary) })
			start := time.Now()
			e := renderErr(t, f, bundle(src(f.workDir)))
			if e.Code != render.CodeCompileError {
				t.Fatalf("code = %q (%s), want compile_error", e.Code, e.Detail)
			}
			if strings.Contains(e.Diagnostics, secret) || strings.Contains(e.Diagnostics, "root:") {
				t.Errorf("diagnostics leak file content: %s", e.Diagnostics)
			}
			if strings.Contains(e.Diagnostics, f.workDir) || strings.Contains(e.Diagnostics, filepath.ToSlash(f.workDir)) {
				t.Errorf("diagnostics contain the work directory: %s", e.Diagnostics)
			}
			if !strings.Contains(e.Diagnostics, "error") {
				t.Errorf("diagnostics without an error: %q", e.Diagnostics)
			}
			if time.Since(start) > 20*time.Second {
				t.Errorf("took %s; a blocked download must fail fast", time.Since(start))
			}
			t.Logf("diagnostics: %s", e.Diagnostics)
		})
	}
}

func TestCompileErrorDiagnostics(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	e := renderErr(t, f, bundle("#let x = \n#unknown-function()\n"))
	if e.Code != render.CodeCompileError || !strings.Contains(e.Diagnostics, "main.typ") {
		t.Fatalf("got %+v", e)
	}
	// The renderer logs the code, never diagnostics or content.
	if strings.Contains(f.logs.String(), "unknown") {
		t.Errorf("log contains diagnostics: %s", f.logs.String())
	}
	assertClean(t, f)
}

func TestRunawayRenderIsKilled(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(o *renderer.Options) { o.Timeout = 2 * time.Second })
	start := time.Now()
	e := renderErr(t, f, bundle(`#for i in range(100000) { for j in range(100000) { } }`))
	if e.Code != render.CodeTimeout || !strings.Contains(e.Detail, "2s") {
		t.Fatalf("got %+v, want timeout", e)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("the render ran %s despite a 2s limit", d)
	}
	assertClean(t, f)
	// The slot is free again.
	if _, err := f.client.Render(context.Background(), bundle("ok"), render.Params{}, io.Discard); err != nil {
		t.Errorf("render after a timeout: %v", err)
	}
}

func TestOutputTooLarge(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(o *renderer.Options) { o.MaxOutputBytes = 100 })
	if e := renderErr(t, f, bundle("hello")); e.Code != render.CodeOutputTooLarge {
		t.Fatalf("got %+v", e)
	}
	assertClean(t, f)
}

func TestFontsFromBundleOnly(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	// A missing font only warns; the embedded fonts are used.
	_, err := f.client.Render(context.Background(), bundle(`#set text(font: "Arial")
Hello`), render.Params{}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
}

func TestAuthentication(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	for name, header := range map[string]string{
		"missing": "", "wrong": "Bearer wrong-token", "prefix": "Bearer " + token[:10], "scheme": "Basic " + token,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel() // refused before the render slot
			for _, path := range []string{render.PathVersion, render.PathRender} {
				method := http.MethodGet
				if path == render.PathRender {
					method = http.MethodPost
				}
				req, _ := http.NewRequestWithContext(context.Background(), method, f.srv.URL+path+"?creation_timestamp=0", strings.NewReader("x"))
				req.Header.Set("Content-Type", render.ContentTypeBundle)
				if header != "" {
					req.Header.Set("Authorization", header)
				}
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				var e render.Error
				_ = json.NewDecoder(resp.Body).Decode(&e)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusUnauthorized || e.Code != render.CodeUnauthorized {
					t.Errorf("%s %s: %d %q", method, path, resp.StatusCode, e.Code)
				}
			}
		})
	}
	// The health check needs no token and reveals nothing.
	resp, err := http.Get(f.srv.URL + render.PathHealth) //nolint:noctx // test
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("healthz = %d", resp.StatusCode)
	}
}

// rawRender posts an archive the client would refuse to build.
func rawRender(t *testing.T, f *fixture, archive []byte, query string) (int, render.Error) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, f.srv.URL+render.PathRender+query, bytes.NewReader(archive))
	req.Header.Set("Content-Type", render.ContentTypeBundle)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var e render.Error
	_ = json.NewDecoder(resp.Body).Decode(&e)
	return resp.StatusCode, e
}

func TestHostileBundles(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	main := tar.Header{Typeflag: tar.TypeReg, Name: render.Entry, Size: 2, Mode: 0o644}
	cases := map[string][]tar.Header{
		"traversal":   {main, {Typeflag: tar.TypeReg, Name: "../evil.typ", Size: 2, Mode: 0o644}},
		"absolute":    {main, {Typeflag: tar.TypeReg, Name: "/tmp/evil.typ", Size: 2, Mode: 0o644}},
		"symlink":     {main, {Typeflag: tar.TypeSymlink, Name: "link", Linkname: "/etc/passwd"}},
		"hardlink":    {main, {Typeflag: tar.TypeLink, Name: "link", Linkname: render.Entry}},
		"backslash":   {main, {Typeflag: tar.TypeReg, Name: `a\..\..\b`, Size: 2, Mode: 0o644}},
		"duplicate":   {main, main},
		"no entry":    {{Typeflag: tar.TypeReg, Name: "other.typ", Size: 2, Mode: 0o644}},
		"hidden":      {main, {Typeflag: tar.TypeReg, Name: ".hidden", Size: 2, Mode: 0o644}},
		"device":      {main, {Typeflag: tar.TypeChar, Name: "dev"}},
		"file as dir": {main, {Typeflag: tar.TypeReg, Name: "a", Size: 2, Mode: 0o644}, {Typeflag: tar.TypeReg, Name: "a/b", Size: 2, Mode: 0o644}},
	}
	for name, headers := range cases {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			tw := tar.NewWriter(&buf)
			for _, h := range headers {
				if err := tw.WriteHeader(&h); err != nil {
					t.Fatal(err)
				}
				if h.Size > 0 {
					_, _ = tw.Write([]byte("hi"))
				}
			}
			_ = tw.Close()
			status, e := rawRender(t, f, buf.Bytes(), "?creation_timestamp=0")
			if status != http.StatusBadRequest || e.Code != render.CodeBundleInvalid {
				t.Errorf("got %d %+v", status, e)
			}
		})
	}
	t.Run("not tar", func(t *testing.T) {
		if status, e := rawRender(t, f, []byte("this is not a tar archive at all, not even close........"), "?creation_timestamp=0"); e.Code != render.CodeBundleInvalid {
			t.Errorf("got %d %+v", status, e)
		}
	})
	t.Run("timestamp", func(t *testing.T) {
		var buf bytes.Buffer
		_ = bundle("x").WriteTar(&buf)
		for _, q := range []string{"", "?creation_timestamp=-1", "?creation_timestamp=abc", "?creation_timestamp=99999999999"} {
			if status, e := rawRender(t, f, buf.Bytes(), q); e.Code != render.CodeBundleInvalid {
				t.Errorf("%q: got %d %+v", q, status, e)
			}
		}
	})
	assertClean(t, f)
	t.Run("too large", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, nil)
		var buf bytes.Buffer
		_ = bundle("x", "big.bin", strings.Repeat("a", 5<<20)).WriteTar(&buf)
		if status, e := rawRender(t, f, buf.Bytes(), "?creation_timestamp=0"); e.Code != render.CodeBundleTooLarge || status != http.StatusRequestEntityTooLarge {
			t.Errorf("got %d %+v", status, e)
		}
		assertClean(t, f)
	})
}

func TestBusy(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(o *renderer.Options) { o.Timeout = 3 * time.Second })
	done := make(chan *render.Error, 1)
	go func() {
		for {
			// Retried while a probe below holds the slot.
			_, err := f.client.Render(context.Background(), bundle(`#for i in range(100000) { for j in range(100000) { } }`), render.Params{}, io.Discard)
			var e *render.Error
			errors.As(err, &e)
			if e == nil || e.Code != render.CodeBusy {
				done <- e
				return
			}
		}
	}()
	// Wait until the first render holds the slot.
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err := f.client.Render(context.Background(), bundle("second"), render.Params{}, io.Discard)
		var e *render.Error
		if errors.As(err, &e) && e.Code == render.CodeBusy {
			if !e.Temporary() {
				t.Error("busy must be temporary")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("never busy; last %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if e := <-done; e == nil || e.Code != render.CodeTimeout {
		t.Errorf("first render: %+v", e)
	}
}

func TestClientUnavailable(t *testing.T) {
	t.Parallel()
	c, err := render.NewClient(render.ClientOptions{URL: "http://127.0.0.1:1", Token: token, Timeout: 5 * time.Second, MaxBundleBytes: 1 << 20, MaxOutputBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Version(context.Background())
	var e *render.Error
	if !errors.As(err, &e) || e.Code != render.CodeUnavailable || !e.Temporary() {
		t.Errorf("got %v", err)
	}
	// A redirect is not followed (the token would go elsewhere).
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.invalid/steal", http.StatusFound)
	}))
	defer redirect.Close()
	c, _ = render.NewClient(render.ClientOptions{URL: redirect.URL, Token: token, Timeout: 5 * time.Second, MaxBundleBytes: 1 << 20, MaxOutputBytes: 1 << 20})
	if _, err := c.Version(context.Background()); render.CodeOf(err) != render.CodeUnavailable {
		t.Errorf("redirect: %v", err)
	}
	for _, u := range []string{"", "renderer:8090", "ftp://renderer", "http://"} {
		if _, err := render.NewClient(render.ClientOptions{URL: u}); err == nil {
			t.Errorf("NewClient(%q) accepted", u)
		}
	}
}
