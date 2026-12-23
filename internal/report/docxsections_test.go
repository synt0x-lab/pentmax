package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/render"
)

// sectionCatalogs is a set of catalogs with the keys the refusal tests use.
var sectionCatalogs = map[string]map[string]string{
	"en": {"c.title": "Title", "c.body": "Body", "c.none": "None", "c.args": "Hello {name}"},
	"de": {"c.title": "Titel {x}"},
}

func raws(t *testing.T, decls ...string) []json.RawMessage {
	t.Helper()
	out := make([]json.RawMessage, 0, len(decls))
	for _, d := range decls {
		out = append(out, json.RawMessage(d))
	}
	return out
}

func TestParseDOCXSections(t *testing.T) {
	t.Parallel()
	en := map[string]map[string]string{"en": sectionCatalogs["en"]}
	secs, problems := ParseDOCXSections(KindReport, raws(t,
		`{"position":"start","title":"c.title","text":"c.body"}`,
		`{"position":"after:summary","title":"c.title","findings":{"severity":["critical","high"],"status":["final"],"mode":"details"},"empty":"c.none"}`,
		`{"position":"end","title":"c.title","scope":{"in_scope":false}}`,
		`{"position":"after:risk","title":"c.title","data":"management_summary"}`,
	), en)
	if len(problems) != 0 || len(secs) != 4 {
		t.Fatalf("sections = %+v, problems %v", secs, problems)
	}
	if f := secs[1].Findings; f == nil || f.Mode != ModeDetails || len(f.Severity) != 2 || secs[1].Empty != "c.none" {
		t.Errorf("findings section = %+v", secs[1])
	}
	if s := secs[2].Scope; s == nil || s.InScope == nil || *s.InScope {
		t.Errorf("scope section = %+v", secs[2])
	}
	if _, problems := ParseDOCXSections(KindRetest, raws(t,
		`{"position":"after:results","title":"c.title","results":{"result":["not_resolved"]}}`), en); len(problems) != 0 {
		t.Errorf("retest results: %v", problems)
	}
}

func TestParseDOCXSectionsRefusals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, kind, decl, want string
	}{
		{"malformed", KindReport, `{"position":`, "not a valid section declaration"},
		{"unknown key", KindReport, `{"position":"start","title":"c.title","text":"c.body","code":"x"}`, `unknown field "code"`},
		{"no position", KindReport, `{"title":"c.title","text":"c.body"}`, "position is missing"},
		{"unknown position", KindReport, `{"position":"after:cover","title":"c.title","text":"c.body"}`, `unknown position "after:cover"`},
		{"position of the other kind", KindRetest, `{"position":"after:risk","title":"c.title","text":"c.body"}`, `unknown position "after:risk"`},
		{"no title", KindReport, `{"position":"start","text":"c.body"}`, "title (a message key) is missing"},
		{"bad key", KindReport, `{"position":"start","title":"C Title","text":"c.body"}`, `"C Title" is not a message key`},
		{"missing key", KindReport, `{"position":"start","title":"c.title","text":"c.other"}`, `the message "c.other" is missing from i18n/en.json`},
		{"key with placeholder", KindReport, `{"position":"start","title":"c.title","text":"c.args"}`, `"c.args" in i18n/en.json has placeholders`},
		{"placeholder in another locale", KindReport, `{"position":"start","title":"c.title","text":"c.body"}`, `"c.title" in i18n/de.json has placeholders`},
		{"no source", KindReport, `{"position":"start","title":"c.title"}`, "one content source is needed"},
		{"two sources", KindReport, `{"position":"start","title":"c.title","text":"c.body","data":"engagement.name"}`, "only one content source is allowed, found text, data"},
		{"unknown data path", KindReport, `{"position":"start","title":"c.title","data":"engagement.client.notes"}`, `unknown data path "engagement.client.notes"`},
		{"data path of the other kind", KindRetest, `{"position":"start","title":"c.title","data":"management_summary"}`, `unknown data path "management_summary"`},
		{"findings in a retest", KindRetest, `{"position":"start","title":"c.title","findings":{}}`, "findings is not a content source of retest templates"},
		{"results in a report", KindReport, `{"position":"start","title":"c.title","results":{}}`, "results is not a content source of report templates"},
		{"unknown severity", KindReport, `{"position":"start","title":"c.title","findings":{"severity":["urgent"]}}`, `findings.severity: unknown value "urgent"`},
		{"repeated status", KindReport, `{"position":"start","title":"c.title","findings":{"status":["final","final"]}}`, `findings.status: "final" appears twice`},
		{"unknown mode", KindReport, `{"position":"start","title":"c.title","findings":{"mode":"full"}}`, `findings.mode must be "table" or "details"`},
		{"unknown result", KindRetest, `{"position":"start","title":"c.title","results":{"result":["fixed"]}}`, `results.result: unknown value "fixed"`},
		{"filter expression", KindReport, `{"position":"start","title":"c.title","findings":{"where":"severity > 3"}}`, `unknown field "where"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, problems := ParseDOCXSections(tc.kind, raws(t, tc.decl), sectionCatalogs)
			if !strings.Contains(strings.Join(problems, "\n"), tc.want) {
				t.Errorf("problems = %q, want %q", problems, tc.want)
			}
		})
	}
}

// TestParseDOCXSectionsListsEveryProblem: one upload names every problem,
// each with its section.
func TestParseDOCXSectionsListsEveryProblem(t *testing.T) {
	t.Parallel()
	_, problems := ParseDOCXSections(KindReport, raws(t,
		`{"position":"start","title":"c.title","text":"c.body"}`,
		`{"position":"start","title":"c.missing","text":"c.body"}`,
		`{"position":"nowhere","title":"c.title","data":"secret"}`,
	), map[string]map[string]string{"en": sectionCatalogs["en"]})
	want := []string{
		`docx_sections[1]: position "start" is already taken by docx_sections[0]`,
		`docx_sections[1]: the message "c.missing" is missing`,
		`docx_sections[2]: unknown position "nowhere"`,
		`docx_sections[2]: unknown data path "secret"`,
	}
	all := strings.Join(problems, "\n")
	for _, w := range want {
		if !strings.Contains(all, w) {
			t.Errorf("problems lack %q:\n%s", w, all)
		}
	}
	if len(problems) != len(want) {
		t.Errorf("%d problems: %q", len(problems), problems)
	}
}

// Hashes of document.json before declared sections existed (recorded from
// that code on 2026-11-27). A template without declarations
// must give exactly the same document; a deliberate layout
// change updates them.
const (
	docxHashReport = "fa44d90e81e9c95f537ee9f3e90f5e2dd59e285256c4ca7f810c2fec81a48137"
	docxHashRetest = "3fe5696cc56e2f0a7a9efe7ee5af416fd23701071cf1a3961827a4a2ea1a009a"
)

func withManifest(t *testing.T, files map[string][]byte, manifest string) map[string][]byte {
	t.Helper()
	out := maps.Clone(files)
	out[ManifestPath] = []byte(manifest)
	return out
}

func TestDOCXWithoutSectionsIsUnchanged(t *testing.T) {
	t.Parallel()
	def, rt := builtinTemplate(t, "default"), builtinTemplate(t, "retest")
	bu := NewBundler(fakeEvidence{content: testPNG(t)}, 16<<20)
	hash := func(s *Snapshot, files map[string][]byte) string {
		b, _, err := bu.DOCXBundle(t.Context(), policy.InternalScope{}, audit.Actor{}, s, files, files)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b.Files[render.EntryDOCX])
		return hex.EncodeToString(sum[:])
	}
	// The hashes are older than the CWE, which is left out without its option.
	withoutCWE := func() *Snapshot {
		s := hostileSnapshot(t)
		s.Data.Options.IncludeCWE, s.Data.Findings[0].CWE = false, nil
		return s
	}
	retest := RetestSample("en", time.Unix(1_700_000_000, 0))
	for name, got := range map[string][2]string{
		"report":                   {hash(withoutCWE(), def), docxHashReport},
		"report, empty sections":   {hash(withoutCWE(), withManifest(t, def, `{"format":1,"name":"a","title":"A","data_schema":1,"docx_sections":[]}`)), docxHashReport},
		"retest":                   {hash(retest, rt), docxHashRetest},
		"retest, without manifest": {hash(retest, withManifest(t, rt, `{"format":1,"name":"a","title":"A","data_schema":1,"kind":"retest"}`)), docxHashRetest},
	} {
		if got[0] != got[1] {
			t.Errorf("%s: document.json %s, want %s", name, got[0], got[1])
		}
	}
}

// sectionTemplate is the default template with declared sections and
// their messages.
func sectionTemplate(t *testing.T) map[string][]byte {
	t.Helper()
	files := builtinTemplate(t, "default")
	var en map[string]string
	if err := json.Unmarshal(files[CatalogPath(FallbackLocale)], &en); err != nil {
		t.Fatal(err)
	}
	maps.Copy(en, map[string]string{
		"custom.about.title":    "About the testers",
		"custom.about.body":     "We test #eval(\"x\") <b>safely</b>.\n\nSecond paragraph\nstill second.",
		"custom.critical.title": "Critical findings in detail",
		"custom.critical.none":  "No critical findings.",
		"custom.table.title":    "Final findings",
		"custom.out.title":      "Excluded targets",
		"custom.out.none":       "Nothing was excluded.",
		"custom.lows.title":     "Low findings",
		"custom.client.title":   "Prepared for",
	})
	b, err := json.Marshal(en)
	if err != nil {
		t.Fatal(err)
	}
	files[CatalogPath(FallbackLocale)] = b
	files[ManifestPath] = []byte(`{"format":1,"name":"sections","title":"Sections","data_schema":1,"docx_sections":[
		{"position":"end","title":"custom.client.title","data":"engagement.client.name"},
		{"position":"start","title":"custom.about.title","text":"custom.about.body"},
		{"position":"after:summary","title":"custom.critical.title","findings":{"severity":["critical"],"mode":"details"},"empty":"custom.critical.none"},
		{"position":"after:risk","title":"custom.table.title","findings":{"status":["final"]}},
		{"position":"after:scope","title":"custom.out.title","scope":{"in_scope":false},"empty":"custom.out.none"},
		{"position":"after:methodology","title":"custom.lows.title","findings":{"severity":["low"]}}
	]}`)
	return files
}

// TestDOCXDeclaredSections is the acceptance test of declared DOCX sections through
// real Pandoc: declared sections at their positions and in the contents,
// hostile report content verbatim in them, an empty source with its message
// and one without left out.
func TestDOCXDeclaredSections(t *testing.T) {
	t.Parallel()
	files := sectionTemplate(t)
	bu := NewBundler(fakeEvidence{content: testPNG(t)}, 16<<20)
	b, used, err := bu.DOCXBundle(t.Context(), policy.InternalScope{}, audit.Actor{}, hostileSnapshot(t), files, files)
	if err != nil {
		t.Fatal(err)
	}
	if len(used) != 0 {
		t.Errorf("fallback keys: %v", used)
	}
	if strings.Contains(string(b.Files[render.EntryDOCX]), `"t":"Raw`) {
		t.Error("the document has raw nodes")
	}
	out := renderDOCX(t, b)
	ps := docxParagraphs(t, docxParts(t, out)["word/document.xml"])
	var h1, toc []string
	for _, p := range ps {
		switch p.style {
		case "Heading1":
			h1 = append(h1, p.text)
		case "PentmaxTOC1":
			toc = append(toc, p.text)
		}
	}
	wantH1 := []string{
		"About the testers", "Management summary", "Critical findings in detail", "Risk overview", "Final findings",
		"Scope", "Excluded targets", "Methodology", "Findings", "Appendix A Authorization", "Prepared for",
	}
	if strings.Join(h1, "|") != strings.Join(wantH1, "|") {
		t.Errorf("sections:\n got %q\nwant %q", h1, wantH1)
	}
	if strings.Join(toc, "|") != strings.Join(h1, "|") {
		t.Errorf("contents %q for sections %q", toc, h1)
	}
	// The empty low findings section is left out; the empty scope filter
	// shows its message.
	text := docxText(t, out)
	flat := squeeze(text)
	for _, want := range []string{
		`We test #eval("x") <b>safely</b>.`, "Second paragraph still second.", "Nothing was excluded.",
		"Client $math$ *x* _y_",
	} {
		if !strings.Contains(flat, squeeze(want)) {
			t.Errorf("the DOCX does not show %q", want)
		}
	}
	// The detailed finding appears twice: in its own section and the
	// declared one; its hostile title stays text both times.
	title := squeeze("#set page(width: 1cm) *T* <!-- c --> [U+0007] bell [U+202E] override")
	if n := strings.Count(flat, title); n < 4 { // two headings, two contents entries
		t.Errorf("the finding title appears %d times", n)
	}
	if strings.ContainsAny(text, "\u202e\a") {
		t.Error("a control character reached the DOCX")
	}
	// Two paragraphs from the text's blank line.
	paras := 0
	for _, p := range ps {
		if strings.Contains(p.text, "safely") || strings.Contains(p.text, "still second") {
			paras++
		}
	}
	if paras != 2 {
		t.Errorf("%d paragraphs of the section text, want 2", paras)
	}
	if t.Failed() {
		t.Logf("DOCX text:\n%s", text)
	}
}

// TestDeclaredSectionsLeaveThePDFAlone: the PDF bundle reads no
// declaration; only the manifest file differs.
func TestDeclaredSectionsLeaveThePDFAlone(t *testing.T) {
	t.Parallel()
	def, own := builtinTemplate(t, "default"), sectionTemplate(t)
	bu := NewBundler(fakeEvidence{content: testPNG(t)}, 16<<20)
	s := hostileSnapshot(t)
	a, err := bu.Bundle(t.Context(), policy.InternalScope{}, audit.Actor{}, s, def)
	if err != nil {
		t.Fatal(err)
	}
	b, err := bu.Bundle(t.Context(), policy.InternalScope{}, audit.Actor{}, s, own)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{DataFile, render.Entry} {
		if !bytes.Equal(a.Files[p], b.Files[p]) {
			t.Errorf("%s differs", p)
		}
	}
}

// TestRetestDeclaredSection: a retest template's results section.
func TestRetestDeclaredSection(t *testing.T) {
	t.Parallel()
	files := builtinTemplate(t, "retest")
	var en map[string]string
	if err := json.Unmarshal(files[CatalogPath(FallbackLocale)], &en); err != nil {
		t.Fatal(err)
	}
	en["custom.open.title"] = "Still open"
	b, _ := json.Marshal(en)
	files[CatalogPath(FallbackLocale)] = b
	files[ManifestPath] = []byte(`{"format":1,"name":"r","title":"R","data_schema":1,"kind":"retest","docx_sections":[
		{"position":"after:summary","title":"custom.open.title","results":{"result":["not_resolved"]}}]}`)
	bu := NewBundler(fakeEvidence{}, 16<<20)
	bundle, _, err := bu.DOCXBundle(t.Context(), policy.InternalScope{}, audit.Actor{}, RetestSample("en", time.Unix(1_700_000_000, 0)), files, files)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(bundle.Files[render.EntryDOCX])
	i, j := strings.Index(doc, `"Still"`), strings.Index(doc, `"Results"`)
	if i < 0 || j < 0 || i > j {
		t.Errorf("the section is not before the results (%d, %d)", i, j)
	}
}
