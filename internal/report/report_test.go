package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/render"
	"github.com/synt0x-lab/pentmax/internal/render/rendertest"
	"github.com/synt0x-lab/pentmax/internal/report/pdftext"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// shown are texts the PDF must contain (whitespace aside) for the hostile
// data: every one was interpreted by nothing but Markdown.
var shown = []string{
	`Typst #eval("1+1") and #read("/etc/passwd") and $x^2$ and @ref <label> #escaped`,
	`HTML <script>alert(1)</script> <img src=x onerror=alert(1)> em #e strong #s strike #k`,
	`after a hard break`,
	`<div onclick="x()">block html</div>`,
	`#raw("code") ] [ inline code`,
	`#panic("boom")`, `= Not a heading`, `indented #{1}`,
	`{"a":"#eval(1)","long":"` + longCodeRun + `","n":[1,2,3]}`,
	`click (javascript:alert(1))`, `text (https://example.com/a?b=c)`, `https://auto.example.org/p`,
	`a #b x y`,
	`[x] task #done`, `plain item`,
	`0. zero #z`, `1. one`,
	`quote #quote`,
	`Heading #h`,
	`[image: other] (https://evil.example/x.png)`,
	`[evidence 9: gone]`,
	`Summary #summary("s") $z$`, `[evidence 4: x]`,
	`Acme #eval("x") <b>name</b>`,
	`Client $math$ *x* _y_`,
	`Eve = heading`, `Owner @label`,
	`#{panic()}`, `80,443 #p`,
	`#import "@preview/evil:1.0.0"`,
	`#set page(width: 1cm) *T* <!-- c -->`,
	`// c /* c */`,
	`#figure() ] caption`,
	`evil[1].png #x`, `notes.txt #y`, `not shown (not an image)`,
	`#{1+1}`,
	`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`,
	`#eval("cwe") $n$ <i>name</i>`,
	`2026-11-19 10:00:00`, `2026-01-02 03:04:05`,
	`[U+0007]`, `[U+202E]`,
}

func hostileData() Data {
	tree := markdown.Parse(hostileMarkdown)
	small := markdown.Parse("plain #p")
	at := At(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	d := Data{
		Schema: SchemaVersion, Kind: KindReport, GeneratedAt: At(time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)), Locale: "en",
		Options: Options{IncludeAuthorizations: true, IncludeCWE: true},
		Engagement: Engagement{
			ID: "0b9e8a52-6a8c-4d43-9c2e-5f1d3b7a9e10", Name: `Acme #eval("x") <b>name</b>`, State: "reporting",
			Client: Client{Name: "Client $math$ *x* _y_"}, Owner: Person{Name: "Owner @label"},
			Team: []Person{{Name: "Eve = heading"}},
		},
		ManagementSummary: markdown.Parse("Summary #summary(\"s\") **$z$**\n\n![x](evidence:4)"),
		Scope:             []ScopeItem{{Type: "url", Target: "https://x.example/#{panic()}", Ports: "80,443 #p", InScope: true}},
		TestingWindows:    []Window{{StartsAt: at, EndsAt: At(at.Add(time.Hour))}},
		Authorizations:    []Authorization{{Type: "verbal", GrantedBy: `#import "@preview/evil:1.0.0"`, GrantedAt: at, Documents: 1}},
		Findings: []Finding{{
			ID: "5c0f6a3e-1d2b-4c5d-8e9f-0a1b2c3d4e5f", Ref: 1,
			Title:    "#set page(width: 1cm) *T* <!-- c --> \a bell \u202e override",
			Severity: "critical", SeveritySource: "manual", SeverityReason: "// c /* c */", Status: "final",
			CVSS: &CVSS{
				Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Score: "9.8", ScoreTenths: 98,
				Rating: "critical", Kind: "base",
			},
			CWE:         &CWE{ID: 89, Name: `#eval("cwe") $n$ <i>name</i>`},
			Description: tree, Impact: small, Recommendation: small, References: small,
			Assets: []Asset{{Type: "other", Target: "#{1+1}", Ports: "", Coverage: "not_in_scope"}},
			Evidence: []Evidence{
				{
					Number: 1, Caption: "#figure() ] caption", FileName: "evil[1].png #x",
					Image: &Image{Path: "evidence/f1-e1.png", Format: "png", Width: 40, Height: 30},
				},
				{Number: 2, Caption: "", FileName: "notes.txt #y", Missing: "not_image"},
			},
		}},
		Summary: Summary{Findings: 1, BySeverity: SeverityCounts{Critical: 1}},
	}
	validate.MakeVisible(&d)
	return d
}

func testPNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 40, 30))
	for y := range 30 {
		for x := range 40 {
			img.Set(x, y, color.NRGBA{R: uint8(x * 6), G: uint8(y * 8), B: 120, A: 255})
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// fakeEvidence serves one rendition for every request.
type fakeEvidence struct {
	content []byte
	err     error
}

func (f fakeEvidence) OpenEvidence(_ context.Context, _ policy.InternalScope, _ audit.Actor, _, _, _ id.ID, preview bool) (*attachments.Download, error) {
	if f.err != nil {
		return nil, f.err
	}
	if !preview {
		return nil, errors.New("an original was requested")
	}
	return attachments.NewDownload(attachments.File{ContentType: "image/png", Size: int64(len(f.content))},
		bytes.NewReader(f.content), io.NopCloser(nil)), nil
}

func (f fakeEvidence) OpenRetestEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, _, fid, vid id.ID, preview bool) (*attachments.Download, error) {
	return f.OpenEvidence(ctx, sc, a, eid, fid, vid, preview)
}

func everythingTemplate(t *testing.T) map[string][]byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "everything.typ"))
	if err != nil {
		t.Fatal(err)
	}
	return map[string][]byte{render.Entry: b, CatalogPath(FallbackLocale): enCatalog(t)}
}

// enCatalog is an en catalog with the library's messages.
func enCatalog(t *testing.T) []byte {
	t.Helper()
	b, err := json.Marshal(LibraryMessages())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newID(t *testing.T) id.ID {
	t.Helper()
	v, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func hostileSnapshot(t *testing.T) *Snapshot {
	t.Helper()
	fid, vid := newID(t), newID(t)
	return &Snapshot{EngagementID: newID(t), Data: hostileData(), images: []imageRef{
		{path: "evidence/f1-e1.png", findingID: fid, evidenceID: vid, contentType: "image/png"},
	}}
}

func renderPDF(t *testing.T, b render.Bundle) ([]byte, error) {
	t.Helper()
	c := rendertest.Client(t, 16<<20)
	var pdf bytes.Buffer
	_, err := c.Render(t.Context(), b, render.Params{CreatedAt: time.Unix(1_700_000_000, 0)}, &pdf)
	return pdf.Bytes(), err
}

func squeeze(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
}

// TestHostileContentIsShownVerbatim is the acceptance test:
// template-language syntax, HTML and control characters in every text of
// the report data reach the PDF as text and are never interpreted.
func TestHostileContentIsShownVerbatim(t *testing.T) {
	t.Parallel()
	bu := NewBundler(fakeEvidence{content: testPNG(t)}, 16<<20)
	b, err := bu.Bundle(t.Context(), policy.InternalScope{}, audit.Actor{}, hostileSnapshot(t), everythingTemplate(t))
	if err != nil {
		t.Fatal(err)
	}
	pdf, err := renderPDF(t, b)
	if err != nil {
		var re *render.Error
		if errors.As(err, &re) {
			t.Fatalf("render: %s %s\n%s", re.Code, re.Detail, re.Diagnostics)
		}
		t.Fatal(err)
	}
	text, err := pdftext.Text(pdf)
	if err != nil {
		t.Fatal(err)
	}
	flat := squeeze(text)
	for _, want := range shown {
		if !strings.Contains(flat, squeeze(want)) {
			t.Errorf("the PDF does not show %q", want)
		}
	}
	if strings.Contains(text, "\u202e") || strings.Contains(text, "\a") {
		t.Error("a control character reached the PDF")
	}
	// The long run wraps instead of leaving the page: it spans lines.
	long := hostileMarkdown[strings.LastIndex(hostileMarkdown, "\n\n")+2:]
	if !strings.Contains(flat, long) {
		t.Error("the long run is incomplete")
	}
	for line := range strings.SplitSeq(text, "\n") {
		for _, c := range []string{"Z", "Y"} {
			if strings.Contains(line, strings.Repeat(c, 100)) {
				t.Errorf("a line holds 100 characters of a run, it did not wrap: %q", line)
			}
		}
	}
	if t.Failed() {
		t.Logf("PDF text:\n%s", text)
	}
}

// TestCodeBlocksAreHighlighted is the acceptance test for code
// blocks: a block with a known language is highlighted, one
// without a language is not, and a long line still wraps without losing or
// adding a character.
func TestCodeBlocksAreHighlighted(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("W", 150)
	d := hostileData()
	d.Findings[0].Description = markdown.Parse("Plain paragraph.\n\n```go\nfunc main() { x := \"" + long + "\"; return }\n```\n\n" +
		"```\nnolang keyword func return\n```")
	s := hostileSnapshot(t)
	s.Data = d
	b, err := NewBundler(fakeEvidence{content: testPNG(t)}, 16<<20).Bundle(t.Context(), policy.InternalScope{}, audit.Actor{}, s, everythingTemplate(t))
	if err != nil {
		t.Fatal(err)
	}
	pdf, err := renderPDF(t, b)
	if err != nil {
		t.Fatal(err)
	}
	runs, err := pdftext.Runs(pdf)
	if err != nil {
		t.Fatal(err)
	}
	fill := func(text string) []string {
		var out []string
		for _, r := range runs {
			if strings.TrimSpace(r.Text) == text {
				out = append(out, r.Fill)
			}
		}
		return out
	}
	var plain []string
	for _, r := range runs {
		if strings.Contains(r.Text, "Plain") {
			plain = append(plain, r.Fill)
		}
	}
	if len(plain) != 1 {
		t.Fatalf("plain paragraph runs = %q", plain)
	}
	// "func" and "return" appear twice: highlighted in the Go block, plain in
	// the block without a language.
	funcs, returns := fill("func"), fill("return")
	if len(funcs) != 2 || funcs[0] == plain[0] || funcs[1] != plain[0] || !slices.Equal(returns, funcs) {
		t.Errorf("keywords of the Go block: func %q, return %q, plain %q", funcs, returns, plain[0])
	}
	for _, r := range runs {
		if strings.Contains(r.Text, "nolang") && r.Fill != plain[0] {
			t.Errorf("a block without a language is colored: %+v", r)
		}
	}
	text, err := pdftext.Text(pdf)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(squeeze(text), `funcmain(){x:="`+long+`";return}`) {
		t.Errorf("the Go line is not complete:\n%s", text)
	}
	lines := 0
	for line := range strings.SplitSeq(text, "\n") {
		if strings.Contains(line, "W") {
			lines++
		}
		if strings.Contains(line, strings.Repeat("W", 100)) {
			t.Errorf("the long line did not wrap: %q", line)
		}
	}
	if lines < 2 {
		t.Errorf("the long token spans %d lines", lines)
	}
}

func TestEveryNodeTypeIsCovered(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	var walk func(markdown.Node)
	walk = func(n markdown.Node) {
		seen[n.Type] = true
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(markdown.Parse(hostileMarkdown))
	for _, typ := range []string{
		markdown.TypeDocument, markdown.TypeParagraph, markdown.TypeHeading, markdown.TypeBlockquote, markdown.TypeList,
		markdown.TypeListItem, markdown.TypeCodeBlock, markdown.TypeThematicBreak, markdown.TypeTable, markdown.TypeTableRow,
		markdown.TypeTableCell, markdown.TypeText, markdown.TypeEmphasis, markdown.TypeStrong, markdown.TypeStrikethrough,
		markdown.TypeCode, markdown.TypeLink, markdown.TypeBreak, markdown.TypeTask, markdown.TypeEvidence,
	} {
		if !seen[typ] {
			t.Errorf("the hostile document has no %s node", typ)
		}
	}
	// The library handles exactly the types of the schema.
	lib := string(Library()[LibraryFile])
	for typ := range seen {
		if !strings.Contains(lib, `"`+typ+`"`) {
			t.Errorf("the Typst library does not handle %s", typ)
		}
	}
}

func TestUnknownNodeTypeStopsTheRender(t *testing.T) {
	t.Parallel()
	d := hostileData()
	d.Findings[0].Impact = markdown.Node{Type: markdown.TypeDocument, Children: []markdown.Node{{Type: "marquee", Text: "x"}}}
	s := hostileSnapshot(t)
	s.Data = d
	b, err := NewBundler(fakeEvidence{content: testPNG(t)}, 16<<20).Bundle(t.Context(), policy.InternalScope{}, audit.Actor{}, s, everythingTemplate(t))
	if err != nil {
		t.Fatal(err)
	}
	_, err = renderPDF(t, b)
	var re *render.Error
	if !errors.As(err, &re) || re.Code != render.CodeCompileError || !strings.Contains(re.Diagnostics, "unknown node type") {
		t.Fatalf("render error = %v, want a compile error naming the unknown node type", err)
	}
}

func TestBundle(t *testing.T) {
	t.Parallel()
	png := testPNG(t)
	bu := NewBundler(fakeEvidence{content: png}, 16<<20)
	tmpl := map[string][]byte{
		render.Entry: []byte("#let d = json(\"data.json\")"), "fonts/a.otf": []byte("font"),
		CatalogPath(FallbackLocale): enCatalog(t),
	}
	b, err := bu.Bundle(t.Context(), policy.InternalScope{}, audit.Actor{}, hostileSnapshot(t), tmpl)
	if err != nil {
		t.Fatal(err)
	}
	got := slices.Sorted(func(yield func(string) bool) {
		for p := range b.Files {
			if !yield(p) {
				return
			}
		}
	})
	want := []string{DataFile, "evidence/f1-e1.png", "fonts/a.otf", CatalogPath(FallbackLocale), render.Entry, CatalogFile, LibraryFile, I18nFile}
	if !slices.Equal(got, want) {
		t.Errorf("files = %v, want %v", got, want)
	}
	if !bytes.Equal(b.Files["evidence/f1-e1.png"], png) {
		t.Error("the rendition differs")
	}

	// The same snapshot gives the same archive.
	var first, second bytes.Buffer
	if err := b.WriteTar(&first); err != nil {
		t.Fatal(err)
	}
	again, err := bu.Bundle(t.Context(), policy.InternalScope{}, audit.Actor{}, hostileSnapshot(t), tmpl)
	if err != nil {
		t.Fatal(err)
	}
	if err := again.WriteTar(&second); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.Bytes(), second.Bytes()) {
		t.Error("two bundles of the same snapshot differ")
	}

	// Too large, deleted evidence, bad templates.
	if _, err := NewBundler(fakeEvidence{content: png}, 2000).Bundle(t.Context(), policy.InternalScope{}, audit.Actor{}, hostileSnapshot(t), tmpl); !errors.Is(err, ErrTooLarge) {
		t.Errorf("small limit: %v, want ErrTooLarge", err)
	}
	if _, err := NewBundler(fakeEvidence{err: attachments.ErrNotFound}, 16<<20).Bundle(t.Context(), policy.InternalScope{}, audit.Actor{}, hostileSnapshot(t), tmpl); !errors.Is(err, ErrChanged) {
		t.Errorf("deleted evidence: %v, want ErrChanged", err)
	}
	for name, files := range map[string]map[string][]byte{
		"no main":      {"x.typ": nil, "i18n/en.json": enCatalog(t)},
		"no catalog":   {render.Entry: nil},
		"bad catalog":  {render.Entry: nil, "i18n/en.json": []byte(`{"a": 1}`)},
		"data.json":    {render.Entry: nil, "i18n/en.json": enCatalog(t), DataFile: nil},
		"library":      {render.Entry: nil, "i18n/en.json": enCatalog(t), LibraryFile: nil},
		"library dir":  {render.Entry: nil, "i18n/en.json": enCatalog(t), "pentmax/other.typ": nil},
		"evidence":     {render.Entry: nil, "i18n/en.json": enCatalog(t), "evidence/f1-e1.png": nil},
		"invalid path": {render.Entry: nil, "i18n/en.json": enCatalog(t), "../x": nil},
	} {
		var te *TemplateError
		if _, err := bu.Bundle(t.Context(), policy.InternalScope{}, audit.Actor{}, hostileSnapshot(t), files); !errors.As(err, &te) {
			t.Errorf("%s: %v, want a TemplateError", name, err)
		}
	}
}

// compileSchema compiles the schema of report data.
func compileSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	return compileSchemaFile(t, "report-data.v1.json")
}

// compileRetestSchema compiles the schema of retest report data, which
// refers to definitions of the report data schema.
func compileRetestSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	return compileSchemaFile(t, "retest-data.v1.json")
}

func compileSchemaFile(t *testing.T, name string) *jsonschema.Schema {
	t.Helper()
	const base = "https://pentmax.invalid/schema/"
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	for _, file := range []string{"report-data.v1.json", "retest-data.v1.json"} {
		f, err := os.Open(filepath.Join("schema", file))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(f)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
		if err := c.AddResource(base+file, doc); err != nil {
			t.Fatal(err)
		}
	}
	s, err := c.Compile(base + name)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func validateJSON(t *testing.T, s *jsonschema.Schema, data []byte) error {
	t.Helper()
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return s.Validate(inst)
}

func TestSchema(t *testing.T) {
	t.Parallel()
	s := compileSchema(t)
	valid := map[string]Data{
		"hostile": hostileData(),
		"empty": {
			Schema: SchemaVersion, Kind: KindReport, GeneratedAt: At(time.Unix(0, 0)), Locale: "de",
			Engagement: Engagement{
				ID: "0b9e8a52-6a8c-4d43-9c2e-5f1d3b7a9e10", Name: "E", State: "draft",
				Client: Client{Name: "C"}, Owner: Person{Name: "O"}, Team: []Person{},
			},
			ManagementSummary: markdown.Parse(""),
			Scope:             []ScopeItem{}, TestingWindows: []Window{}, Authorizations: []Authorization{}, Findings: []Finding{},
		},
	}
	for name, d := range valid {
		b, err := MarshalData(d)
		if err != nil {
			t.Fatal(err)
		}
		if err := validateJSON(t, s, b); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	b, err := MarshalData(hostileData())
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string][2]string{
		"extra field":       {`"in_scope":true`, `"in_scope":true,"notes":"internal"`},
		"unknown node type": {`"type":"thematic_break"`, `"type":"marquee"`},
		"wrong schema":      {`"schema":1`, `"schema":2`},
		"unsafe link":       {`"href":"https://example.com/a?b=c"`, `"href":"javascript:alert(1)"`},
		"purged":            {`"state":"reporting"`, `"state":"purged"`},
		"unknown option":    {`"include_authorizations":true`, `"include_authorizations":true,"notes":true`},
		"CWE without id":    {`"cwe":{"id":89,`, `"cwe":{`},
		"summary not a doc": {`"management_summary":{"type":"document"`, `"management_summary":{"type":"paragraph"`},
	} {
		if !bytes.Contains(b, []byte(edit[0])) {
			t.Fatalf("%s: %q not in the data", name, edit[0])
		}
		changed := bytes.Replace(b, []byte(edit[0]), []byte(edit[1]), 1)
		if err := validateJSON(t, s, changed); err == nil {
			t.Errorf("%s: the schema accepts it", name)
		}
	}
}

// TestSchemaAcceptsOlderData: the data of versions made before a field was
// added to schema 1 stays valid.
func TestSchemaAcceptsOlderData(t *testing.T) {
	t.Parallel()
	d := hostileData()
	d.Options.IncludeCWE, d.Findings[0].CWE = false, nil
	b, err := MarshalData(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, added := range []string{`,"include_cwe":false`, `"cwe":null,`} {
		if !bytes.Contains(b, []byte(added)) {
			t.Fatalf("%s not in the data", added)
		}
		b = bytes.Replace(b, []byte(added), nil, 1)
	}
	if err := validateJSON(t, compileSchema(t), b); err != nil {
		t.Error(err)
	}
}

func TestTreeFormatMatchesMarkdown(t *testing.T) {
	t.Parallel()
	if markdown.Version != TreeFormat {
		t.Fatalf("markdown.Version = %d, the report schema documents tree format %d: write schema %d and bump SchemaVersion",
			markdown.Version, TreeFormat, SchemaVersion+1)
	}
}

func TestTimeJSON(t *testing.T) {
	t.Parallel()
	at := At(time.Date(2026, 2, 3, 4, 5, 6, 789, time.FixedZone("x", 3600)))
	b, err := at.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"iso":"2026-02-03T03:05:06Z","year":2026,"month":2,"day":3,"hour":3,"minute":5,"second":6}`
	if string(b) != want {
		t.Errorf("Time = %s, want %s", b, want)
	}
	var back Time
	if err := back.UnmarshalJSON(b); err != nil || !back.Equal(at.Time) {
		t.Errorf("round trip = %v, %v", back, err)
	}
}
