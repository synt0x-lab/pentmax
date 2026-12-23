package templates

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/render"
	"github.com/synt0x-lab/pentmax/internal/render/rendertest"
	"github.com/synt0x-lab/pentmax/internal/report"
	"github.com/synt0x-lab/pentmax/internal/report/pdftext"
)

// minimal returns the files of a small valid template.
func minimal(t *testing.T) map[string][]byte {
	t.Helper()
	en := report.LibraryMessages()
	en["hello"] = "Hello {name}"
	b, err := json.Marshal(en)
	if err != nil {
		t.Fatal(err)
	}
	return map[string][]byte{
		ManifestFile:   []byte(`{"format": 1, "name": "acme", "title": "ACME report", "description": "", "data_schema": 1}`),
		"main.typ":     []byte("#import \"pentmax/i18n.typ\": t\n#let data = json(\"data.json\")\n#t(\"hello\", name: data.engagement.name)\n"),
		"i18n/en.json": b,
	}
}

type zipEntry struct {
	name    string
	content []byte
	mode    fs.FileMode
	method  uint16
	flags   uint16
}

func makeZip(t *testing.T, entries ...zipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: e.method}
		if e.mode != 0 {
			h.SetMode(e.mode)
		}
		h.Flags |= e.flags
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.content); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func zipOf(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteZip(&buf, files); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestReadZip(t *testing.T) {
	t.Parallel()
	files := minimal(t)
	got, err := ReadZip(zipOf(t, files), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if !maps.EqualFunc(got, files, bytes.Equal) {
		t.Errorf("files differ after a round trip")
	}
	// Directory entries are ignored.
	if got, err := ReadZip(makeZip(t, zipEntry{name: "fonts/", mode: fs.ModeDir | 0o755}, zipEntry{name: "main.typ", content: []byte("x")}), 1<<20); err != nil || len(got) != 1 {
		t.Errorf("directory entry: %v, %v", got, err)
	}

	bomb := bytes.Repeat([]byte{0}, 4<<20)
	for name, tc := range map[string]struct {
		zip  []byte
		max  int64
		want string
	}{
		"not a zip":   {zip: []byte("PK no"), max: 1 << 20, want: "not a ZIP"},
		"too large":   {zip: zipOf(t, files), max: 10, want: "larger than"},
		"bomb":        {zip: makeZip(t, zipEntry{name: "a.txt", content: bomb, method: zip.Deflate}), max: 1 << 20, want: "too large"},
		"traversal":   {zip: makeZip(t, zipEntry{name: "../main.typ", content: []byte("x")}), max: 1 << 20, want: "invalid path"},
		"absolute":    {zip: makeZip(t, zipEntry{name: "/etc/x.typ", content: []byte("x")}), max: 1 << 20, want: "invalid path"},
		"backslash":   {zip: makeZip(t, zipEntry{name: `a\b.typ`, content: []byte("x")}), max: 1 << 20, want: "invalid path"},
		"hidden":      {zip: makeZip(t, zipEntry{name: ".git/config", content: []byte("x")}), max: 1 << 20, want: "invalid path"},
		"symlink":     {zip: makeZip(t, zipEntry{name: "link.typ", content: []byte("/etc/passwd"), mode: fs.ModeSymlink | 0o777}), max: 1 << 20, want: "regular files"},
		"encrypted":   {zip: makeZip(t, zipEntry{name: "a.typ", content: []byte("x"), flags: 0x1}), max: 1 << 20, want: "encrypted"},
		"case":        {zip: makeZip(t, zipEntry{name: "Main.typ", content: []byte("x")}, zipEntry{name: "main.typ", content: []byte("y")}), max: 1 << 20, want: "only in case"},
		"duplicate":   {zip: makeZip(t, zipEntry{name: "main.typ", content: []byte("x")}, zipEntry{name: "main.typ", content: []byte("y")}), max: 1 << 20, want: "only in case"},
		"reserved":    {zip: makeZip(t, zipEntry{name: "data.json", content: []byte("{}")}), max: 1 << 20, want: "reserved"},
		"library":     {zip: makeZip(t, zipEntry{name: "pentmax/doc.typ", content: []byte("x")}), max: 1 << 20, want: "reserved"},
		"evidence":    {zip: makeZip(t, zipEntry{name: "evidence/f1-e1.png", content: []byte("x")}), max: 1 << 20, want: "reserved"},
		"file as dir": {zip: makeZip(t, zipEntry{name: "a", content: []byte("x")}, zipEntry{name: "a/b.typ", content: []byte("y")}), max: 1 << 20, want: "both a file and a directory"},
	} {
		_, err := ReadZip(tc.zip, tc.max)
		var ie *InvalidError
		if !errors.As(err, &ie) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an InvalidError with %q", name, err, tc.want)
		}
	}
	many := make([]zipEntry, MaxFiles+1)
	for i := range many {
		many[i] = zipEntry{name: "f" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + "-" + itoa(i) + ".txt"}
	}
	if _, err := ReadZip(makeZip(t, many...), 1<<20); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("too many files: %v", err)
	}
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}

func TestCheck(t *testing.T) {
	t.Parallel()
	pkg, warnings, err := Check(minimal(t), []string{"en"})
	if err != nil {
		t.Fatal(err)
	}
	if pkg.Manifest.Name != "acme" || len(pkg.Locales) != 1 || pkg.Locales[0] != "en" || len(warnings) != 0 {
		t.Errorf("package = %+v, warnings %v", pkg.Manifest, warnings)
	}

	for name, tc := range map[string]struct {
		change func(map[string][]byte)
		want   string
	}{
		"no manifest": {func(f map[string][]byte) { delete(f, ManifestFile) }, "template.json: is missing"},
		"no main":     {func(f map[string][]byte) { delete(f, "main.typ") }, "main.typ: is missing"},
		"no en":       {func(f map[string][]byte) { delete(f, "i18n/en.json") }, "i18n/en.json: is missing"},
		"unknown field": {func(f map[string][]byte) {
			f[ManifestFile] = []byte(`{"format":1,"name":"acme","title":"x","data_schema":1,"x":1}`)
		}, "unknown field"},
		"bad name": {func(f map[string][]byte) {
			f[ManifestFile] = []byte(`{"format":1,"name":"ACME","title":"x","data_schema":1}`)
		}, "name must be"},
		"other schema": {func(f map[string][]byte) {
			f[ManifestFile] = []byte(`{"format":1,"name":"acme","title":"x","data_schema":2}`)
		}, "data_schema is 2"},
		"no title": {func(f map[string][]byte) {
			f[ManifestFile] = []byte(`{"format":1,"name":"acme","title":"","data_schema":1}`)
		}, "title must be"},
		"executable":        {func(f map[string][]byte) { f["run.sh"] = []byte("x") }, "not accepted"},
		"html":              {func(f map[string][]byte) { f["x.html"] = []byte("x") }, "not accepted"},
		"bad utf8":          {func(f map[string][]byte) { f["notes.txt"] = []byte{0xff} }, "not valid UTF-8"},
		"catalog name":      {func(f map[string][]byte) { f["i18n/EN.json"] = []byte(`{}`) }, "canonical locales"},
		"catalog nested":    {func(f map[string][]byte) { f["i18n/x/de.json"] = []byte(`{}`) }, "canonical locales"},
		"bad catalog":       {func(f map[string][]byte) { f["i18n/de.json"] = []byte(`{"a": 1}`) }, "i18n/de.json: the value"},
		"library message":   {func(f map[string][]byte) { f["i18n/en.json"] = []byte(`{"hello": "x"}`) }, `"pentmax.date"`},
		"unknown key":       {func(f map[string][]byte) { f["main.typ"] = append(f["main.typ"], "#t(\"nope\")\n"...) }, `main.typ:4: the message "nope"`},
		"eval in code":      {func(f map[string][]byte) { f["main.typ"] = []byte("#eval(data.engagement.name)") }, `"eval" is not allowed`},
		"eval in more code": {func(f map[string][]byte) { f["lib.typ"] = []byte("#let x = 1\n#let f = eval\n") }, `lib.typ:2: "eval"`},
	} {
		files := minimal(t)
		tc.change(files)
		_, _, err := Check(files, []string{"en"})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

// TestCheckDOCXSections: declared DOCX sections are checked at
// upload with the other manifest rules, every problem listed.
func TestCheckDOCXSections(t *testing.T) {
	t.Parallel()
	with := func(sections string) map[string][]byte {
		files := minimal(t)
		var en map[string]string
		if err := json.Unmarshal(files["i18n/en.json"], &en); err != nil {
			t.Fatal(err)
		}
		en["custom.title"] = "About"
		en["custom.body"] = "Text"
		b, _ := json.Marshal(en)
		files["i18n/en.json"] = b
		files[ManifestFile] = []byte(`{"format": 1, "name": "acme", "title": "ACME report", "data_schema": 1, "docx_sections": ` + sections + `}`)
		return files
	}
	pkg, _, err := Check(with(`[{"position": "start", "title": "custom.title", "text": "custom.body"}]`), []string{"en"})
	if err != nil {
		t.Fatal(err)
	}
	if pkg.Manifest.Format != 1 || len(pkg.Manifest.DOCXSections) != 1 {
		t.Errorf("manifest = %+v", pkg.Manifest)
	}
	// Declarations are optional.
	if _, _, err := Check(minimal(t), []string{"en"}); err != nil {
		t.Errorf("without declarations: %v", err)
	}

	files := with(`[
		{"position": "start", "title": "custom.title", "text": "custom.body"},
		{"position": "start", "title": "custom.title", "text": "custom.nope"},
		{"position": "after:cover", "title": "custom.title", "data": "engagement.client.notes"},
		{"position": "end", "title": "custom.title"},
		{"position": "end", "title": "custom.title", "text": "custom.body", "eval": "x"}
	]`)
	_, _, err = Check(files, []string{"en"})
	var ie *InvalidError
	if !errors.As(err, &ie) {
		t.Fatalf("Check = %v", err)
	}
	var got []string
	for _, p := range ie.Problems {
		if p.File != ManifestFile {
			t.Errorf("problem in %q: %s", p.File, p.Message)
		}
		got = append(got, p.Message)
	}
	all := strings.Join(got, "\n")
	for _, want := range []string{
		`docx_sections[1]: position "start" is already taken by docx_sections[0]`,
		`docx_sections[1]: the message "custom.nope" is missing from i18n/en.json`,
		`docx_sections[2]: unknown position "after:cover"`,
		`docx_sections[2]: unknown data path "engagement.client.notes"`,
		`docx_sections[3]: one content source is needed`,
		`docx_sections[4]: not a valid section declaration: json: unknown field "eval"`,
	} {
		if !strings.Contains(all, want) {
			t.Errorf("problems lack %q:\n%s", want, all)
		}
	}

	for name, tc := range map[string]struct{ manifest, want string }{
		"format 2":   {`{"format":2,"name":"acme","title":"x","data_schema":1}`, "format must be 1"},
		"not a list": {`{"format":1,"name":"acme","title":"x","data_schema":1,"docx_sections":{}}`, "not a valid manifest"},
	} {
		files := minimal(t)
		files[ManifestFile] = []byte(tc.manifest)
		if _, _, err := Check(files, []string{"en"}); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

// referenceDocx returns a minimal reference document with extra parts.
func referenceDocx(t *testing.T, extra map[string]string) []byte {
	t.Helper()
	files := map[string][]byte{
		"[Content_Types].xml": []byte(`<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
			`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
			`<Default Extension="xml" ContentType="application/xml"/><Default Extension="bin" ContentType="application/octet-stream"/></Types>`),
		"_rels/.rels": []byte(`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
			`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>`),
		"word/document.xml": []byte(`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body/></w:document>`),
		"word/styles.xml":   []byte(`<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"/>`),
	}
	for k, v := range extra {
		files[k] = []byte(v)
	}
	return zipOf(t, files)
}

func TestReferenceDocument(t *testing.T) {
	t.Parallel()
	files := minimal(t)
	files["docx/reference.docx"] = referenceDocx(t, nil)
	pkg, _, err := Check(files, []string{"en"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := pkg.Files["docx/reference.docx"]; !ok {
		t.Error("the reference document is not kept")
	}
	files["docx/reference.docx"] = append(referenceDocx(t, nil), make([]byte, MaxReferenceBytes)...)
	if _, _, err := Check(files, []string{"en"}); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversized reference: %v", err)
	}
}

func TestCatalogWarnings(t *testing.T) {
	t.Parallel()
	files := minimal(t)
	de := report.LibraryMessages()
	delete(de, "pentmax.month.5")
	de["hello"] = "Hallo {nom}"
	de["only.de"] = "x"
	files["i18n/de.json"] = mustJSON(t, de)
	files["i18n/fr.json"] = mustJSON(t, report.LibraryMessages())
	pkg, warnings, err := Check(files, []string{"en", "de"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(pkg.Locales, ",") != "en,de,fr" {
		t.Errorf("locales = %v", pkg.Locales)
	}
	var all []string
	for _, w := range warnings {
		all = append(all, w.String())
	}
	got := strings.Join(all, "\n")
	for _, want := range []string{
		"i18n/de.json: 1 messages fall back to en: pentmax.month.5",
		"i18n/de.json: 1 messages are not in en: only.de",
		"i18n/de.json: 1 messages use other placeholders than en: hello",
		"i18n/fr.json: 1 messages fall back to en: hello",
		"i18n/fr.json: the locale is not configured",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("warnings lack %q:\n%s", want, got)
		}
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestCheckCode plants every kind of violation the code check knows and
// some code that must pass (an acceptance criterion of templates).
func TestCheckCode(t *testing.T) {
	t.Parallel()
	refused := map[string]string{
		`#eval(data.x)`:                         `"eval"`,
		`#let run = eval`:                       `"eval"`,
		`#std.eval("1")`:                        `"eval"`,
		`#my-eval(x)`:                           `"eval"`,
		"// eval is mentioned in a comment":     `"eval"`,
		`#let s = "eval"`:                       `"eval"`,
		`#plugin("x.wasm")`:                     `"plugin"`,
		`#let s = std; #s.json(data.x)`:         `"std"`,
		`#image(data.findings.first().title)`:   "image must be called",
		`#image("/" + ev.image.path)`:           "image must be called",
		`#image(path)`:                          "image must be called",
		`#let f = image`:                        "image must be called",
		`#image.with(width: 1cm)("a.png")`:      "image must be called",
		`#read(data.engagement.name)`:           "read must be called",
		`#json(data.x)`:                         "json must be called",
		`#json(bytes(data.x))`:                  "json must be called",
		`#yaml(x)`:                              "yaml must be called",
		`#toml(x)`:                              "toml must be called",
		`#csv(x)`:                               "csv must be called",
		`#xml(x)`:                               "xml must be called",
		`#cbor(x)`:                              "cbor must be called",
		`#bibliography(x)`:                      "bibliography must be called",
		`#pdf.embed(data.x)`:                    "pdf.embed must be called",
		`#pdf.attach(x)`:                        "pdf.attach must be called",
		`#include data.x`:                       "include takes a literal",
		`#include "chapter.txt"`:                "include takes a literal",
		`#import data.x: y`:                     "import takes a literal",
		`#import "@preview/cetz:0.3.0": canvas`: "packages cannot be imported",
		`#raw("x", theme: data.x)`:              "theme: takes",
		`#raw("x", syntaxes: x)`:                "syntaxes: takes",
		// A markup quote must not hide code from the scanner.
		"He said \"hi #image(data.x) there\"":       "image must be called",
		"{ [He said \"hi] ; image(data.x) ; [\"] }": "image must be called",
	}
	for src, want := range refused {
		p := CheckCode(map[string][]byte{"main.typ": []byte(src)})
		var all []string
		for _, x := range p {
			all = append(all, x.String())
		}
		if !strings.Contains(strings.Join(all, "\n"), want) {
			t.Errorf("%q: problems %v, want %q", src, all, want)
		}
	}
	accepted := []string{
		`#let data = json("data.json")`,
		`#image("logo.png", width: 3cm)`,
		`#image( "logo.svg" )`,
		`#read("notes.txt")`,
		`#import "pentmax/doc.typ": doc, evidence-of`,
		`#import "lib/parts.typ" as parts`,
		`#include "chapter.typ"`,
		`#let ev = (image: none); #ev.image`,
		`#for e in f.evidence { evidence-figure(e) }`,
		`#raw("x", theme: none, syntaxes: "a.sublime-syntax")`,
		`#text(fill: rgb("#ff0000"))[evaluate the standard]`,
		`#let u = "https://example.com/a"`,
		`#t("severity." + f.severity)`,
	}
	for _, src := range accepted {
		if p := CheckCode(map[string][]byte{"main.typ": []byte(src)}); len(p) > 0 {
			t.Errorf("%q: refused: %v", src, p)
		}
	}
	// Non-Typst files are not scanned; line numbers are reported.
	p := CheckCode(map[string][]byte{"notes.txt": []byte("eval"), "a.typ": []byte("x\ny\n#eval(1)")})
	if len(p) != 1 || p[0].File != "a.typ" || p[0].Line != 3 {
		t.Errorf("problems = %v", p)
	}
}

// TestBuiltinTemplates is the CI check of the shipped templates:
// they pass the code check, have no catalog warnings for any locale they
// ship, and render the sample data.
func TestBuiltinTemplates(t *testing.T) {
	t.Parallel()
	builtins := Builtins()
	for _, name := range []string{"default", "retest"} {
		if _, ok := builtins[name]; !ok {
			t.Fatalf("no %s template", name)
		}
	}
	for name, files := range builtins {
		pkg, warnings, err := Check(files, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, w := range warnings {
			if !strings.Contains(w.Message, "not configured") {
				t.Errorf("%s: warning %s", name, w)
			}
		}
		if pkg.Manifest.Name != name {
			t.Errorf("%s: the manifest names %q", name, pkg.Manifest.Name)
		}
		// The hostile content of the sample data (report.Sample,
		// report.RetestSample), as text.
		hostile := []string{
			`#eval("1+1")`, "<script>alert(1)</script>", "[U+202E]{{7*7}}", `#figure() ] caption`, `evil[1].png #x`,
			`#read("/etc/passwd")`, `#panic("boom")`, `= Not a heading`, `<div onclick="x()">block html</div>`,
			`{"a":"#eval(1)","long":"`,
		}
		wants := map[string][]string{
			report.KindReport: append([]string{
				"Sample web application test", "Example Corp", "SQL injection in the login form",
				"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-89: Improper Neutralization", `Rated by hand: // #panic("no") $x$`, `#{1+1} <b>x</b>`,
				"Jordan Lee, CISO of Example Corp",
				// The written management summary.
				`Summary markup stays text: #eval("2+2") $y$ <i>z</i>`,
			}, hostile...),
			// The original report's hash and the results.
			report.KindRetest: append([]string{
				"Sample web application test", "Example Corp", "SQL injection in the login form", report.SampleOriginalSHA256,
				"Sam Reviewer #{x}", "Resolved", "Not resolved", "Not tested", "Normal error page after a single quote",
			}, hostile...),
		}
		for _, loc := range pkg.Locales {
			t.Run(name+"/"+loc, func(t *testing.T) {
				t.Parallel()
				pdf := renderSample(t, files, report.SampleFor(pkg.Manifest.Kind, loc, sampleTime))
				text, err := pdftext.Text(pdf)
				if err != nil {
					t.Fatal(err)
				}
				flat := squeeze(text)
				if len(wants[pkg.Manifest.Kind]) == 0 {
					t.Fatalf("no expectations for kind %q", pkg.Manifest.Kind)
				}
				for _, want := range wants[pkg.Manifest.Kind] {
					if !strings.Contains(flat, squeeze(want)) {
						t.Errorf("the PDF does not show %q", want)
					}
				}
				if t.Failed() {
					t.Logf("PDF text:\n%s", text)
				}
			})
		}
	}
}

var sampleTime = time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)

func renderSample(t *testing.T, files map[string][]byte, s *report.Snapshot) []byte {
	t.Helper()
	b, err := report.NewBundler(nil, 64<<20).Bundle(t.Context(), policy.InternalScope{}, audit.Actor{}, s, files)
	if err != nil {
		t.Fatal(err)
	}
	var pdf bytes.Buffer
	if _, err := rendertest.Client(t, 64<<20).Render(t.Context(), b, render.Params{CreatedAt: sampleTime}, &pdf); err != nil {
		var re *render.Error
		if errors.As(err, &re) {
			t.Fatalf("render: %s\n%s", re.Code, re.Diagnostics)
		}
		t.Fatal(err)
	}
	return pdf.Bytes()
}

// TestDefaultTemplate is the acceptance test for the
// structure of the default report: document language, bookmarks for the
// sections and findings only, and the authorization appendix only when the
// report asks for it.
func TestDefaultTemplate(t *testing.T) {
	t.Parallel()
	files := Builtins()["default"]
	for _, appendix := range []bool{true, false} {
		t.Run(map[bool]string{true: "with appendix", false: "without appendix"}[appendix], func(t *testing.T) {
			t.Parallel()
			s := report.Sample("en", sampleTime)
			s.Data.Options.IncludeAuthorizations = appendix
			if !appendix {
				s.Data.Authorizations = nil
				// Nor the CWEs, which are an option as well.
				s.Data.Options.IncludeCWE = false
				for i := range s.Data.Findings {
					s.Data.Findings[i].CWE = nil
				}
			}
			pdf := renderSample(t, files, s)
			info, err := pdftext.Info(pdf)
			if err != nil {
				t.Fatal(err)
			}
			if info.Lang != "en" {
				t.Errorf("document language = %q", info.Lang)
			}
			want := []string{
				"1 Management summary", "  Key findings", "2 Risk overview", "3 Scope", "  Testing windows",
				"4 Methodology", "  Severity rating", "  Limitations", "5 Findings",
			}
			for _, f := range s.Data.Findings {
				want = append(want, "  "+strconv.Itoa(f.Ref)+". "+f.Title)
			}
			if appendix {
				want = append(want, "Appendix A Authorization")
			}
			got := make([]string, len(info.Bookmarks))
			for i, b := range info.Bookmarks {
				// Bookmarks keep the characters of the title; spaces as
				// Typst writes them.
				got[i] = strings.Join(strings.Fields(b), " ")
				if strings.HasPrefix(b, "  ") {
					got[i] = "  " + got[i]
				}
			}
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("bookmarks:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			text, err := pdftext.Text(pdf)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(text, "Jordan Lee") != appendix {
				t.Errorf("appendix %v, but the authorization record shown = %v", appendix, !appendix)
			}
			if strings.Contains(text, "CWE-614") != appendix {
				t.Errorf("CWE in the data %v, but shown = %v", appendix, !appendix)
			}
		})
	}
}

// TestRetestTemplate checks the structure of the built-in retest report:
// document language, bookmarks for the sections and results,
// and the original's hash on the cover and in its section.
func TestRetestTemplate(t *testing.T) {
	t.Parallel()
	pkg, _, err := Check(Builtins()["retest"], nil)
	if err != nil {
		t.Fatal(err)
	}
	if pkg.Manifest.Kind != report.KindRetest {
		t.Fatalf("kind = %q", pkg.Manifest.Kind)
	}
	s := report.RetestSample("en", sampleTime)
	pdf := renderSample(t, pkg.Files, s)
	info, err := pdftext.Info(pdf)
	if err != nil {
		t.Fatal(err)
	}
	if info.Lang != "en" {
		t.Errorf("document language = %q", info.Lang)
	}
	want := []string{"1 Summary", "  Original report", "2 Results"}
	for _, r := range s.Retest.Results {
		want = append(want, "  "+strconv.Itoa(r.Ref)+". "+r.Title)
	}
	got := make([]string, len(info.Bookmarks))
	for i, b := range info.Bookmarks {
		got[i] = strings.Join(strings.Fields(b), " ")
		if strings.HasPrefix(b, "  ") {
			got[i] = "  " + got[i]
		}
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("bookmarks:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	pages, err := pdftext.Pages(pdf)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(squeeze(pages[0]), report.SampleOriginalSHA256) {
		t.Error("the cover does not show the original's SHA-256")
	}
	// A report template refuses retest data: it would stop at a missing
	// member, which is why a version's template must match its kind.
	b, err := report.NewBundler(nil, 64<<20).Bundle(t.Context(), policy.InternalScope{}, audit.Actor{}, s, Builtins()["default"])
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if _, err := rendertest.Client(t, 64<<20).Render(t.Context(), b, render.Params{CreatedAt: sampleTime}, &out); err == nil {
		t.Error("the default template rendered retest data")
	}
}

// TestHundredFindings is the performance acceptance test of the default template: a report
// with 100 findings renders within the 30-second target.
func TestHundredFindings(t *testing.T) {
	t.Parallel()
	s := report.Sample("en", sampleTime)
	base := s.Data.Findings
	var counts report.SeverityCounts
	s.Data.Findings = nil
	for i := range 100 {
		f := base[i%len(base)]
		f.Ref = i + 1
		f.Title = "Finding " + strconv.Itoa(i+1) + ": " + f.Title
		s.Data.Findings = append(s.Data.Findings, f)
		switch f.Severity {
		case "critical":
			counts.Critical++
		case "high":
			counts.High++
		case "medium":
			counts.Medium++
		case "low":
			counts.Low++
		default:
			counts.Info++
		}
	}
	s.Data.Summary = report.Summary{Findings: 100, BySeverity: counts}
	start := time.Now()
	pdf := renderSample(t, Builtins()["default"], s)
	took := time.Since(start)
	pages, err := pdftext.Pages(pdf)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("100 findings: %d pages, %d bytes, %s", len(pages), len(pdf), took)
	if took > 30*time.Second {
		t.Errorf("rendering took %s, the limit is 30s", took)
	}
	if !strings.Contains(squeeze(pages[len(pages)-1]), "AppendixAAuthorization") {
		t.Error("the report is incomplete")
	}
}

func squeeze(s string) string {
	return strings.Join(strings.Fields(s), "")
}

func TestCanonicalTarIsStable(t *testing.T) {
	t.Parallel()
	a, err := CanonicalTar(minimal(t))
	if err != nil {
		t.Fatal(err)
	}
	b, err := CanonicalTar(minimal(t))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Error("the same files give different archives")
	}
	files, err := untar(a)
	if err != nil || !maps.EqualFunc(files, minimal(t), bytes.Equal) {
		t.Errorf("untar: %v", err)
	}
}
