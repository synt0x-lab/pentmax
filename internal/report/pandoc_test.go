package report

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/docx"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/render"
	"github.com/synt0x-lab/pentmax/internal/render/rendertest"
	"github.com/synt0x-lab/pentmax/internal/templates/refdocx"
)

// builtinTemplate reads a built-in template from its directory (the
// templates package imports this one, so it cannot be imported here).
func builtinTemplate(t *testing.T, name string) map[string][]byte {
	t.Helper()
	root := filepath.Join("..", "templates", "builtin", name)
	files := map[string][]byte{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p) //nolint:gosec // G304: test files of the repository
		rel, _ := filepath.Rel(root, p)
		files[filepath.ToSlash(rel)] = b
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	// As templates.Builtins adds it.
	files[ReferenceDOCXPath] = refdocx.Build()
	return files
}

// renderDOCX renders a DOCX bundle with the pinned Pandoc and checks the
// result as pentmax does before storing it.
func renderDOCX(t *testing.T, b render.Bundle) []byte {
	t.Helper()
	rendertest.Pandoc(t)
	c := rendertest.Client(t, 16<<20)
	var out bytes.Buffer
	if _, err := c.Render(t.Context(), b, render.Params{CreatedAt: time.Unix(1_700_000_000, 0)}, &out); err != nil {
		var re *render.Error
		if errors.As(err, &re) {
			t.Fatalf("render: %s %s\n%s", re.Code, re.Detail, re.Diagnostics)
		}
		t.Fatal(err)
	}
	if err := docx.Check(out.Bytes(), docx.Output); err != nil {
		t.Fatalf("the DOCX fails the output check: %v", err)
	}
	return out.Bytes()
}

// docxText returns the text of the document's runs (w:t), in order.
func docxText(t *testing.T, b []byte) string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	f, err := zr.Open("word/document.xml")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	dec := xml.NewDecoder(f)
	var out strings.Builder
	inText := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		switch v := tok.(type) {
		case xml.StartElement:
			inText = v.Name.Local == "t"
			if v.Name.Local == "p" {
				out.WriteString("\n")
			}
		case xml.EndElement:
			inText = false
		case xml.CharData:
			if inText {
				out.Write(v)
			}
		}
	}
	return out.String()
}

// docxShown are the texts of shown that the DOCX shows too. The others
// are written by the PDF test template only (its date format, file names)
// or are list numbers, which Word draws from the list's numbering.
func docxShown() []string {
	var out []string
	for _, s := range shown {
		if !slices.Contains([]string{"2026-11-19 10:00:00", "2026-01-02 03:04:05", "0. zero #z", "1. one", "evil[1].png #x"}, s) {
			out = append(out, s)
		}
	}
	return append(out, "zero #z", "November 19, 2026", "Appendix A Authorization", "Penetration test report")
}

// TestDOCXHostileContentIsShownVerbatim is the DOCX counterpart of the PDF
// acceptance test: every text of the hostile data reaches the
// DOCX as text, with the default template's texts and nothing taken from a
// fallback catalog.
func TestDOCXHostileContentIsShownVerbatim(t *testing.T) {
	t.Parallel()
	def := builtinTemplate(t, "default")
	bu := NewBundler(fakeEvidence{content: testPNG(t)}, 16<<20)
	b, used, err := bu.DOCXBundle(t.Context(), policy.InternalScope{}, audit.Actor{}, hostileSnapshot(t), def, def)
	if err != nil {
		t.Fatal(err)
	}
	if len(used) != 0 {
		t.Errorf("the default template needed fallback keys: %v", used)
	}
	if strings.Contains(string(b.Files[render.EntryDOCX]), `"t":"Raw`) {
		t.Error("the document has raw nodes")
	}
	out := renderDOCX(t, b)
	text := docxText(t, out)
	flat := squeeze(text)
	for _, want := range docxShown() {
		if !strings.Contains(flat, squeeze(want)) {
			t.Errorf("the DOCX does not show %q", want)
		}
	}
	if strings.ContainsAny(text, "\u202e\a") {
		t.Error("a control character reached the DOCX")
	}
	if t.Failed() {
		t.Logf("DOCX text:\n%s", text)
	}
	// The evidence image is embedded; the link to evil.example is text only.
	zr, _ := zip.NewReader(bytes.NewReader(out), int64(len(out)))
	images := 0
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, "word/media/") {
			images++
		}
	}
	if images != 1 {
		t.Errorf("%d embedded images, want 1", images)
	}
	rels, _ := zr.Open("word/_rels/document.xml.rels")
	rb, _ := io.ReadAll(rels)
	if strings.Contains(string(rb), "evil.example") || strings.Contains(string(rb), "javascript:") {
		t.Error("an unsafe link became a relationship")
	}
	if !strings.Contains(string(rb), "https://example.com/a?b=c") {
		t.Error("the safe link is not a hyperlink")
	}
}

func TestDOCXIsReproducible(t *testing.T) {
	t.Parallel()
	def := builtinTemplate(t, "default")
	bu := NewBundler(fakeEvidence{content: testPNG(t)}, 16<<20)
	s := hostileSnapshot(t)
	first, _, err := bu.DOCXBundle(t.Context(), policy.InternalScope{}, audit.Actor{}, s, def, def)
	if err != nil {
		t.Fatal(err)
	}
	second, _, _ := bu.DOCXBundle(t.Context(), policy.InternalScope{}, audit.Actor{}, s, def, def)
	if !bytes.Equal(first.Files[render.EntryDOCX], second.Files[render.EntryDOCX]) {
		t.Error("the same snapshot gave different documents")
	}
}

// TestDOCXRetest renders the retest sample with the retest template.
func TestDOCXRetest(t *testing.T) {
	t.Parallel()
	rt := builtinTemplate(t, "retest")
	bu := NewBundler(fakeEvidence{}, 16<<20)
	b, used, err := bu.DOCXBundle(t.Context(), policy.InternalScope{}, audit.Actor{}, RetestSample("en", time.Unix(1_700_000_000, 0)), rt, rt)
	if err != nil {
		t.Fatal(err)
	}
	if len(used) != 0 {
		t.Errorf("the retest template needed fallback keys: %v", used)
	}
	text := squeeze(docxText(t, renderDOCX(t, b)))
	for _, want := range []string{SampleOriginalSHA256, "Retest report", "Retest round 1", "Not resolved", "Resolved", "Not tested"} {
		if !strings.Contains(text, squeeze(want)) {
			t.Errorf("the DOCX does not show %q", want)
		}
	}
}

// TestDOCXFallback: a template that lacks the keys the DOCX layout uses
// gets them from the fallback catalog, and says which; a key neither has
// fails the bundle.
func TestDOCXFallback(t *testing.T) {
	t.Parallel()
	def := builtinTemplate(t, "default")
	bu := NewBundler(fakeEvidence{content: testPNG(t)}, 16<<20)
	_, used, err := bu.DOCXBundle(t.Context(), policy.InternalScope{}, audit.Actor{}, hostileSnapshot(t), everythingTemplate(t), def)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(used, "section.findings") || slices.Contains(used, "pentmax.date") {
		t.Errorf("fallback keys = %v", used)
	}
	_, _, err = bu.DOCXBundle(t.Context(), policy.InternalScope{}, audit.Actor{}, hostileSnapshot(t), everythingTemplate(t), everythingTemplate(t))
	var te *TemplateError
	if !errors.As(err, &te) || !strings.Contains(te.Detail, "no message") {
		t.Errorf("without the keys: %v", err)
	}
}

// TestDOCXReferenceDocument: the template's reference document goes into
// the bundle; a template without one gets the fallback template's (the
// built-in one of its kind); with neither, Pandoc's styles.
func TestDOCXReferenceDocument(t *testing.T) {
	t.Parallel()
	def := builtinTemplate(t, "default")
	own := map[string][]byte{}
	for k, v := range def {
		own[k] = v
	}
	own[ReferenceDOCXPath] = []byte("PK reference")
	without := map[string][]byte{}
	for k, v := range def {
		if k != ReferenceDOCXPath {
			without[k] = v
		}
	}
	bu := NewBundler(fakeEvidence{content: testPNG(t)}, 16<<20)
	b, _, err := bu.DOCXBundle(t.Context(), policy.InternalScope{}, audit.Actor{}, hostileSnapshot(t), own, def)
	if err != nil {
		t.Fatal(err)
	}
	if string(b.Files[render.ReferenceDOCX]) != "PK reference" || len(b.Files) != 2 || b.Format != render.FormatDOCX {
		t.Errorf("bundle files: %v", slices.Sorted(func(yield func(string) bool) {
			for k := range b.Files {
				if !yield(k) {
					return
				}
			}
		}))
	}
	b, _, _ = bu.DOCXBundle(t.Context(), policy.InternalScope{}, audit.Actor{}, hostileSnapshot(t), without, def)
	if !bytes.Equal(b.Files[render.ReferenceDOCX], refdocx.Build()) {
		t.Error("a template without a reference document did not get the built-in one")
	}
	b, _, _ = bu.DOCXBundle(t.Context(), policy.InternalScope{}, audit.Actor{}, hostileSnapshot(t), without, without)
	if _, ok := b.Files[render.ReferenceDOCX]; ok {
		t.Error("a reference document without either template having one")
	}
	// A bundle over the limit.
	small := NewBundler(fakeEvidence{content: testPNG(t)}, 1000)
	if _, _, err := small.DOCXBundle(t.Context(), policy.InternalScope{}, audit.Actor{}, hostileSnapshot(t), def, def); !errors.Is(err, ErrTooLarge) {
		t.Errorf("over the limit: %v", err)
	}
}
