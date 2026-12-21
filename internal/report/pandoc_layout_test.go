package report

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// paragraph is what the layout tests need of a w:p of a rendered DOCX.
type paragraph struct {
	style     string
	text      string
	anchors   []string // w:hyperlink w:anchor (internal links)
	bookmarks []string // w:bookmarkStart w:name
	inTable   bool
}

// docxParts returns the parts of a package by name.
func docxParts(t *testing.T, b []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, f := range zr.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		c, err := io.ReadAll(r)
		_ = r.Close()
		if err != nil {
			t.Fatal(err)
		}
		out[f.Name] = c
	}
	return out
}

// docxParagraphs returns the paragraphs of word/document.xml in order.
func docxParagraphs(t *testing.T, doc []byte) []paragraph {
	t.Helper()
	dec := xml.NewDecoder(bytes.NewReader(doc))
	var out []paragraph
	var cur *paragraph
	tables, inText := 0, false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		switch v := tok.(type) {
		case xml.StartElement:
			attr := func(name string) string {
				for _, a := range v.Attr {
					if a.Name.Local == name {
						return a.Value
					}
				}
				return ""
			}
			inText = false
			switch v.Name.Local {
			case "tbl":
				tables++
			case "p":
				cur = &paragraph{inTable: tables > 0}
			case "pStyle":
				if cur != nil {
					cur.style = attr("val")
				}
			case "hyperlink":
				if a := attr("anchor"); cur != nil && a != "" {
					cur.anchors = append(cur.anchors, a)
				}
			case "bookmarkStart":
				if cur != nil {
					cur.bookmarks = append(cur.bookmarks, attr("name"))
				}
			case "t":
				inText = true
			}
		case xml.EndElement:
			inText = false
			switch v.Name.Local {
			case "tbl":
				tables--
			case "p":
				if cur != nil {
					out = append(out, *cur)
				}
				cur = nil
			}
		case xml.CharData:
			if inText && cur != nil {
				cur.text += string(v)
			}
		}
	}
}

// styleXML returns the w:style element of styleID in styles.xml.
func styleXML(t *testing.T, styles []byte, styleID string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)<w:style\b[^>]*w:styleId="` + regexp.QuoteMeta(styleID) + `"[^>]*>.*?</w:style>`).Find(styles)
	if m == nil {
		t.Errorf("styles.xml has no style %q", styleID)
	}
	return string(m)
}

// TestDOCXLayout is the acceptance test of the DOCX layout on the rendered
// packages of both kinds with the built-in reference document: the cover
// ends and every main section starts on a new page, severity and result
// styles carry colours, the footer has a PAGE field and the cover none,
// and the static table of contents links every section and finding to its
// bookmark.
func TestDOCXLayout(t *testing.T) {
	t.Parallel()
	bu := NewBundler(fakeEvidence{content: testPNG(t)}, 16<<20)
	def, rt := builtinTemplate(t, "default"), builtinTemplate(t, "retest")
	for _, tc := range []struct {
		name   string
		snap   *Snapshot
		files  map[string][]byte
		badges []string
	}{
		{"report", hostileSnapshot(t), def, []string{
			"PentmaxSeverityCritical", "PentmaxSeverityHigh", "PentmaxSeverityMedium", "PentmaxSeverityLow", "PentmaxSeverityInfo",
		}},
		{"retest", RetestSample("en", time.Unix(1_700_000_000, 0)), rt, []string{
			"PentmaxSeverityHigh", "PentmaxResultResolved", "PentmaxResultNotResolved", "PentmaxResultNotTested",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b, _, err := bu.DOCXBundle(t.Context(), policy.InternalScope{}, audit.Actor{}, tc.snap, tc.files, tc.files)
			if err != nil {
				t.Fatal(err)
			}
			parts := docxParts(t, renderDOCX(t, b))
			doc, styles := parts["word/document.xml"], parts["word/styles.xml"]
			ps := docxParagraphs(t, doc)

			// Page breaks come from the styles.
			for _, id := range []string{"Heading1", "PentmaxContentsTitle"} {
				if !strings.Contains(styleXML(t, styles, id), "<w:pageBreakBefore") {
					t.Errorf("%s does not start a new page", id)
				}
			}
			// The cover: title, then the facts, then the contents' title.
			contents, firstH1 := -1, -1
			for i, p := range ps {
				if p.style == "PentmaxContentsTitle" && contents < 0 {
					contents = i
				}
				if p.style == "Heading1" && firstH1 < 0 {
					firstH1 = i
				}
			}
			if len(ps) == 0 || ps[0].style != "Title" {
				t.Error("the document does not start with the title")
			}
			if contents < 0 || firstH1 < contents {
				t.Fatalf("contents at %d, first section at %d", contents, firstH1)
			}
			facts := 0
			for _, p := range ps[:contents] {
				if p.style == "PentmaxCoverFacts" && p.inTable {
					facts++
				}
			}
			if facts < 8 {
				t.Errorf("%d cover fact cells", facts)
			}
			if !strings.Contains(string(doc), `<w:tblStyle w:val="PentmaxCoverTable"`) {
				t.Error("the cover facts are not in the cover table style")
			}

			// Badges carry colours: white on a fill.
			for _, id := range tc.badges {
				s := styleXML(t, styles, id)
				if !strings.Contains(s, `w:fill="`) || !strings.Contains(s, `<w:color w:val="FFFFFF"`) {
					t.Errorf("%s has no colours: %s", id, s)
				}
				if !strings.Contains(string(doc), `<w:rStyle w:val="`+id+`"`) {
					t.Errorf("the document does not use %s", id)
				}
			}

			// The footer: page numbers on every page but the cover.
			if !strings.Contains(string(doc), "<w:titlePg") {
				t.Error("the cover has the same footer as the other pages")
			}
			pageFields := 0
			for name, c := range parts {
				if strings.HasPrefix(name, "word/footer") && regexp.MustCompile(`w:instr=" PAGE "`).Match(c) {
					pageFields++
				}
			}
			if pageFields != 1 {
				t.Errorf("%d footers with a PAGE field, want 1", pageFields)
			}

			// The table of contents: one entry per heading 1 and 2, in order,
			// each linking to the bookmark of its own heading.
			bookmarks := map[string]paragraph{}
			var headings []paragraph
			for _, p := range ps[contents+1:] {
				for _, bm := range p.bookmarks {
					bookmarks[bm] = p
				}
				if p.style == "Heading1" || p.style == "Heading2" {
					headings = append(headings, p)
				}
			}
			var entries []paragraph
			for _, p := range ps[contents+1 : firstH1] {
				if p.style != "PentmaxTOC1" && p.style != "PentmaxTOC2" {
					t.Errorf("a paragraph in the contents with the style %q: %q", p.style, p.text)
					continue
				}
				entries = append(entries, p)
			}
			if len(entries) != len(headings) || len(entries) < 5 {
				t.Fatalf("%d contents entries for %d headings", len(entries), len(headings))
			}
			for i, e := range entries {
				h := headings[i]
				if len(e.anchors) != 1 {
					t.Errorf("entry %q has links %v", e.text, e.anchors)
					continue
				}
				target, ok := bookmarks[e.anchors[0]]
				switch {
				case !ok:
					t.Errorf("entry %q links to no bookmark", e.text)
				case target.text != h.text || target.style != h.style:
					t.Errorf("entry %q links to %q, want heading %q", e.text, target.text, h.text)
				case e.text != h.text:
					t.Errorf("entry %q for heading %q", e.text, h.text)
				case (h.style == "Heading1") != (e.style == "PentmaxTOC1"):
					t.Errorf("entry %q has the style %s for a %s", e.text, e.style, h.style)
				}
			}
			// No field may make Word ask to update the document.
			if strings.Contains(string(doc), "fldSimple") || strings.Contains(string(doc), "instrText") {
				t.Error("the document body has a field")
			}
		})
	}
}
