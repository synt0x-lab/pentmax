package report

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/render"
	"github.com/synt0x-lab/pentmax/internal/report/pdftext"
)

func TestParseCatalog(t *testing.T) {
	t.Parallel()
	got, err := ParseCatalog([]byte(`{"a.b": "x {n}", "c_1": "line\nnext\ttab"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got["a.b"] != "x {n}" || got["c_1"] != "line\nnext\ttab" {
		t.Errorf("catalog = %v", got)
	}
	for name, in := range map[string]string{
		"not an object":  `["a"]`,
		"number":         `{"a": 1}`,
		"nested":         `{"a": {"b": "c"}}`,
		"duplicate":      `{"a": "x", "a": "y"}`,
		"upper case key": `{"A": "x"}`,
		"empty segment":  `{"a..b": "x"}`,
		"control":        `{"a": "bell \u0007"}`,
		"bidi":           `{"a": "x \u202e y"}`,
		"trailing":       `{"a": "x"} {}`,
		"invalid utf8":   "{\"a\": \"\xff\"}",
		"long":           `{"a": "` + strings.Repeat("x", MaxMessageLength+1) + `"}`,
	} {
		if _, err := ParseCatalog([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPlaceholders(t *testing.T) {
	t.Parallel()
	if got := Placeholders("{b} and {a} and {b} but not {A} or { a }"); !slices.Equal(got, []string{"a", "b"}) {
		t.Errorf("placeholders = %v", got)
	}
}

func TestCheckLibraryMessages(t *testing.T) {
	t.Parallel()
	if p := CheckLibraryMessages(LibraryMessages()); len(p) != 0 {
		t.Errorf("the library's own messages: %v", p)
	}
	en := LibraryMessages()
	delete(en, "pentmax.month.3")
	en["pentmax.date"] = "{day} {weekday}"
	en["pentmax.extra"] = "x"
	p := strings.Join(CheckLibraryMessages(en), "\n")
	for _, want := range []string{`"pentmax.month.3"`, `{weekday}`, `"pentmax.extra"`} {
		if !strings.Contains(p, want) {
			t.Errorf("problems do not name %s:\n%s", want, p)
		}
	}
}

func TestResolveCatalog(t *testing.T) {
	t.Parallel()
	files := map[string][]byte{
		"i18n/en.json": []byte(`{"a": "A", "b": "B", "c": "C"}`),
		"i18n/de.json": []byte(`{"a": "Ä", "d": "only de"}`),
	}
	b, fallback, err := ResolveCatalog(files, "de")
	if err != nil {
		t.Fatal(err)
	}
	var got catalogJSON
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"a": "Ä", "b": "B", "c": "C", "d": "only de"}
	if got.Locale != "de" || len(got.Messages) != len(want) {
		t.Errorf("catalog = %+v", got)
	}
	for k, v := range want {
		if got.Messages[k] != v {
			t.Errorf("%s = %q, want %q", k, got.Messages[k], v)
		}
	}
	if !slices.Equal(fallback, []string{"b", "c"}) {
		t.Errorf("fallback = %v", fallback)
	}

	// No catalog for the locale: everything falls back.
	if _, fallback, err := ResolveCatalog(files, "fr"); err != nil || len(fallback) != 3 {
		t.Errorf("fr: fallback %v, %v", fallback, err)
	}
	// en itself never falls back.
	if _, fallback, err := ResolveCatalog(files, "en"); err != nil || len(fallback) != 0 {
		t.Errorf("en: fallback %v, %v", fallback, err)
	}
	var te *TemplateError
	if _, _, err := ResolveCatalog(map[string][]byte{"i18n/de.json": []byte(`{}`)}, "de"); !errors.As(err, &te) {
		t.Errorf("no en catalog: %v", err)
	}
	if _, _, err := ResolveCatalog(map[string][]byte{"i18n/en.json": []byte(`{}`), "i18n/de.json": []byte(`[]`)}, "de"); !errors.As(err, &te) {
		t.Errorf("bad de catalog: %v", err)
	}
}

// TestMessagesInTypst renders t(), the date and number formats and a
// message argument that looks like a placeholder and like Typst code.
func TestMessagesInTypst(t *testing.T) {
	t.Parallel()
	de := map[string]string{
		"greet":                     "Hallo {name}, {name}!",
		"pentmax.date":              "{day}. {month_name} {year}",
		"pentmax.datetime":          "{day}.{month}.{year} {hour}:{minute}",
		"pentmax.month.11":          "November (de)",
		"pentmax.decimal_separator": ",",
	}
	en := LibraryMessages()
	en["greet"] = "Hello {name}"
	en["only.en"] = "from en"
	main := `#import "pentmax/i18n.typ": t, fmt-date, fmt-datetime, fmt-decimal, locale
#let data = json("data.json")
LOCALE #locale

#t("greet", name: data.engagement.name)

#fmt-date(data.generated_at) / #fmt-datetime(data.generated_at) / #fmt-decimal("9.8")

#t("only.en")
`
	files := map[string][]byte{render.Entry: []byte(main), "i18n/en.json": mustJSON(t, en), "i18n/de.json": mustJSON(t, de)}
	s := hostileSnapshot(t)
	s.Data.Locale = "de"
	s.Data.Engagement.Name = `{name} #eval("1") <b>`
	b, err := NewBundler(fakeEvidence{content: testPNG(t)}, 16<<20).Bundle(t.Context(), policy.InternalScope{}, audit.Actor{}, s, files)
	if err != nil {
		t.Fatal(err)
	}
	pdf, err := renderPDF(t, b)
	if err != nil {
		var re *render.Error
		if errors.As(err, &re) {
			t.Fatalf("render: %s\n%s", re.Code, re.Diagnostics)
		}
		t.Fatal(err)
	}
	text, err := pdftext.Text(pdf)
	if err != nil {
		t.Fatal(err)
	}
	flat := squeeze(text)
	for _, want := range []string{
		"LOCALE de",
		`Hallo {name} #eval("1") <b>, {name} #eval("1") <b>!`,
		"19. November (de) 2026 / 19.11.2026 10:00 / 9,8",
		"from en",
	} {
		if !strings.Contains(flat, squeeze(want)) {
			t.Errorf("the PDF does not show %q:\n%s", want, text)
		}
	}

	// A message missing in both catalogs stops the render and names the key.
	files[render.Entry] = []byte(`#import "pentmax/i18n.typ": t
#t("severity.hihg")`)
	b, err = NewBundler(fakeEvidence{content: testPNG(t)}, 16<<20).Bundle(t.Context(), policy.InternalScope{}, audit.Actor{}, s, files)
	if err != nil {
		t.Fatal(err)
	}
	_, err = renderPDF(t, b)
	var re *render.Error
	if !errors.As(err, &re) || re.Code != render.CodeCompileError || !strings.Contains(re.Diagnostics, "severity.hihg") {
		t.Errorf("missing message: %v, want a compile error naming the key", err)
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

// TestSampleRenders renders the sample data with the test template: the
// preview data is valid and complete.
func TestSampleRenders(t *testing.T) {
	t.Parallel()
	s := Sample("en", hostileData().GeneratedAt.Time)
	data, err := MarshalData(s.Data)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateJSON(t, compileSchema(t), data); err != nil {
		t.Errorf("the sample data does not match the schema: %v", err)
	}
	seen := map[string]bool{}
	for _, f := range s.Data.Findings {
		seen["severity:"+f.Severity] = true
		seen["status:"+f.Status] = true
		for _, a := range f.Assets {
			seen["coverage:"+a.Coverage] = true
		}
	}
	for _, want := range []string{
		"severity:critical", "severity:high", "severity:medium", "severity:low", "severity:info",
		"status:draft", "status:in_review", "status:final",
		"coverage:in_scope", "coverage:out_of_scope", "coverage:not_in_scope",
	} {
		if !seen[want] {
			t.Errorf("the sample data has no %s", want)
		}
	}
	b, err := NewBundler(nil, 16<<20).Bundle(t.Context(), policy.InternalScope{}, audit.Actor{}, s, everythingTemplate(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := renderPDF(t, b); err != nil {
		var re *render.Error
		if errors.As(err, &re) {
			t.Fatalf("render: %s\n%s", re.Code, re.Diagnostics)
		}
		t.Fatal(err)
	}
}
