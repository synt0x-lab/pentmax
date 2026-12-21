package pdftext_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/render/rendertest"
	"github.com/synt0x-lab/pentmax/internal/report/pdftext"
)

// compile renders a Typst document with the pinned binary.
func compile(t *testing.T, src string) []byte {
	t.Helper()
	typst := rendertest.Typst(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.typ"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out.pdf")
	//nolint:gosec // G204: the pinned test binary on a file the test wrote.
	cmd := exec.CommandContext(t.Context(), typst, "compile", "--root", dir, "--ignore-system-fonts",
		"--creation-timestamp", "0", filepath.Join(dir, "main.typ"), out)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("typst: %v\n%s", err, b)
	}
	pdf, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return pdf
}

func TestText(t *testing.T) {
	t.Parallel()
	pdf := compile(t, `#set page(width: 12cm, height: 8cm)
Árvíztűrő tükörfúrógép, office find *bold* and _italic_ run on.

#raw("mono  code  spaced")

#table(columns: 2, [cell one], [cell two])
#pagebreak()
Second page αβγ.
`)
	pages, err := pdftext.Pages(pdf)
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) != 2 {
		t.Fatalf("pages = %d, want 2: %q", len(pages), pages)
	}
	for _, want := range []string{
		"Árvíztűrő tükörfúrógép, office find bold and italic run on.",
		"mono  code  spaced",
		"cell one", "cell two",
	} {
		if !strings.Contains(pages[0], want) {
			t.Errorf("page 1 lacks %q:\n%s", want, pages[0])
		}
	}
	if !strings.Contains(pages[1], "Second page αβγ.") {
		t.Errorf("page 2 = %q", pages[1])
	}
	// Different baselines are different lines.
	if !strings.Contains(pages[0], "\n") || strings.Contains(pages[0], "\uFFFD") {
		t.Errorf("unexpected layout of page 1: %q", pages[0])
	}
	text, err := pdftext.Text(pdf)
	if err != nil || strings.Count(text, "\f") != 1 {
		t.Errorf("Text = %q, %v", text, err)
	}
}

func TestWrappedLines(t *testing.T) {
	t.Parallel()
	words := strings.Repeat("word ", 60)
	pdf := compile(t, "#set page(width: 8cm, height: auto)\n"+words)
	text, err := pdftext.Text(pdf)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(text, "\n") < 5 {
		t.Errorf("expected several lines: %q", text)
	}
	if got := strings.Join(strings.Fields(text), " "); got != strings.TrimSpace(words) {
		t.Errorf("text = %q", got)
	}
}

func TestRuns(t *testing.T) {
	t.Parallel()
	pdf := compile(t, `#set page(width: 12cm, height: auto)
plain #text(fill: rgb(255, 0, 0))[red] plain again
`)
	runs, err := pdftext.Runs(pdf)
	if err != nil {
		t.Fatal(err)
	}
	fills := map[string]string{}
	for _, r := range runs {
		fills[strings.TrimSpace(r.Text)] = r.Fill
	}
	if fills["red"] == "" || fills["red"] == fills["plain"] {
		t.Errorf("fills = %q", fills)
	}
	if fills["plain"] != fills["plain again"] {
		t.Errorf("the fill was not restored: %q", fills)
	}
}

func TestInfo(t *testing.T) {
	t.Parallel()
	pdf := compile(t, `#set text(lang: "de")
= First
== Nested ő
= Second
#heading(outlined: false)[Hidden]
`)
	info, err := pdftext.Info(pdf)
	if err != nil {
		t.Fatal(err)
	}
	if info.Lang != "de" {
		t.Errorf("Lang = %q", info.Lang)
	}
	want := []string{"First", "  Nested ő", "Second"}
	if strings.Join(info.Bookmarks, "|") != strings.Join(want, "|") {
		t.Errorf("Bookmarks = %q, want %q", info.Bookmarks, want)
	}
}

func TestRefusesOtherInput(t *testing.T) {
	t.Parallel()
	for name, in := range map[string]string{
		"not a PDF":             "hello",
		"no objects":            "%PDF-1.7\n%%EOF",
		"truncated":             "%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R",
		"stream without length": "%PDF-1.7\n1 0 obj\n<< /Length 2 0 R >>\nstream\nabc\nendstream\nendobj\n",
	} {
		if _, err := pdftext.Text([]byte(in)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
