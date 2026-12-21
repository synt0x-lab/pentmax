package report

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/docx"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// soffice returns the LibreOffice executable: $PENTMAX_TEST_SOFFICE, else
// soffice on the PATH. Without one the test is skipped, unless
// PENTMAX_REQUIRE_LIBREOFFICE=1 (CI), where it fails.
func soffice(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("PENTMAX_TEST_SOFFICE"); p != "" {
		return p
	}
	if p, err := exec.LookPath("soffice"); err == nil {
		return p
	}
	msg := "LibreOffice (soffice) not found; install it or set PENTMAX_TEST_SOFFICE"
	if os.Getenv("PENTMAX_REQUIRE_LIBREOFFICE") == "1" {
		t.Fatal(msg)
	}
	t.Skip(msg)
	return ""
}

// convert runs a headless LibreOffice conversion of in into dir and returns
// the output. LibreOffice may exit 0 although it could not load the file,
// so the result is checked by its presence. Each call gets its own profile,
// so nothing of the developer's LibreOffice setup is used or changed.
func convert(t *testing.T, bin, in, dir, filter, ext string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	profile := "file://" + filepath.ToSlash(filepath.Join(dir, "profile-"+ext))
	if !strings.HasPrefix(profile, "file:///") {
		profile = "file:///" + strings.TrimPrefix(profile, "file://") // Windows drive letters
	}
	cmd := exec.CommandContext(ctx, bin, //nolint:gosec // G204: the test's LibreOffice binary
		"-env:UserInstallation="+profile, "--headless", "--norestore", "--nolockcheck",
		"--convert-to", filter, "--outdir", dir, in)
	ownGroup(cmd)
	msg, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("soffice --convert-to %s: %v\n%s", filter, err, msg)
	}
	out := filepath.Join(dir, strings.TrimSuffix(filepath.Base(in), filepath.Ext(in))+"."+ext)
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("LibreOffice wrote no %s (it could not load the DOCX?): %v\n%s", ext, err, msg)
	}
	return b
}

// TestDOCXOpensInLibreOffice is the automated part of the DOCX check:
// the documents that pentmax delivers, rendered by the real
// Pandoc through the production bundling path from the template preview's
// sample data, load in LibreOffice and convert to PDF and text with their
// content. It covers the default template, a template with declared
// sections and the retest template. Whether Microsoft Word opens
// them without a repair prompt is checked by hand before a release; set
// PENTMAX_DOCX_OUT to a directory to keep the files for that.
func TestDOCXOpensInLibreOffice(t *testing.T) {
	bin := soffice(t)
	keep := os.Getenv("PENTMAX_DOCX_OUT")
	if keep != "" {
		// go test runs in the package directory: a relative path would
		// land in the source tree.
		if !filepath.IsAbs(keep) {
			t.Fatalf("PENTMAX_DOCX_OUT must be an absolute path, not %q", keep)
		}
		if err := os.MkdirAll(keep, 0o750); err != nil { //nolint:gosec // G703: a directory named by the developer (task test:docx)
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name     string
		template func(*testing.T) map[string][]byte
		fallback string
		sample   *Snapshot
		want     []string // text LibreOffice must find
	}{
		{
			name:     "default",
			template: func(t *testing.T) map[string][]byte { return builtinTemplate(t, "default") },
			fallback: "default",
			sample:   Sample("en", now),
			want:     []string{"Management summary", "Findings", "Scope"},
		},
		{
			name:     "declared-sections",
			template: sectionTemplate,
			fallback: "default",
			sample:   Sample("en", now),
			want:     []string{"About the testers", "Final findings", "Prepared for", "We test"},
		},
		{
			name:     "retest",
			template: func(t *testing.T) map[string][]byte { return builtinTemplate(t, "retest") },
			fallback: "retest",
			sample:   RetestSample("en", now),
			want:     []string{"Results"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			files := c.template(t)
			bu := NewBundler(nil, 16<<20)
			b, _, err := bu.DOCXBundle(t.Context(), policy.InternalScope{}, audit.Actor{}, c.sample, files,
				builtinTemplate(t, c.fallback))
			if err != nil {
				t.Fatal(err)
			}
			out := renderDOCX(t, b) // also runs docx.Check
			dated, err := docx.Finish(out, now)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			in := filepath.Join(dir, "pentmax-"+c.name+".docx")
			if err := os.WriteFile(in, dated, 0o600); err != nil {
				t.Fatal(err)
			}
			if keep != "" {
				if err := os.WriteFile(filepath.Join(keep, filepath.Base(in)), dated, 0o600); err != nil { //nolint:gosec // G703: as above
					t.Fatal(err)
				}
			}

			pdf := convert(t, bin, in, dir, "pdf", "pdf")
			if !bytes.HasPrefix(pdf, []byte("%PDF-")) || len(pdf) < 10_000 {
				t.Errorf("LibreOffice's PDF is not a plausible document (%d bytes)", len(pdf))
			}
			// The text export also proves the body ends cleanly: it never
			// finished on a body ending with a table (docx.EndWithParagraph).
			text := string(convert(t, bin, in, dir, "txt:Text (encoded):UTF8", "txt"))
			for _, w := range c.want {
				if !strings.Contains(text, w) {
					t.Errorf("LibreOffice does not show %q in the document", w)
				}
			}
			if t.Failed() {
				t.Logf("text LibreOffice read:\n%.3000s", text)
			}
		})
	}
}
