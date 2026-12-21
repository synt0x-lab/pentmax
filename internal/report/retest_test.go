package report

import (
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/render"
)

// TestRetestSample checks the preview data of retest templates:
// it matches the retest schema, has every result, and bundles with its
// evidence image under the retest path.
func TestRetestSample(t *testing.T) {
	t.Parallel()
	s := RetestSample("en", hostileData().GeneratedAt.Time)
	if s.Kind() != KindRetest || s.Locale() != "en" {
		t.Errorf("kind %q, locale %q", s.Kind(), s.Locale())
	}
	data, err := s.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if err := validateJSON(t, compileRetestSchema(t), data); err != nil {
		t.Errorf("the retest sample does not match the schema: %v", err)
	}
	if err := validateJSON(t, compileSchema(t), data); err == nil {
		t.Error("retest data passes the report schema")
	}
	seen := map[string]bool{}
	for _, r := range s.Retest.Results {
		seen[r.Result] = true
	}
	for _, want := range []string{resultResolved, resultNotResolved, resultNotTested} {
		if !seen[want] {
			t.Errorf("the retest sample has no %s result", want)
		}
	}
	// Control and bidi characters are made visible, as in report data.
	if !strings.Contains(string(data), "[U+202E]") {
		t.Error("the bidi override of the hostile title is not made visible")
	}
	tmpl := map[string][]byte{
		render.Entry:                []byte(`#let d = json("data.json")` + "\n" + `#d.original.pdf_sha256`),
		CatalogPath(FallbackLocale): enCatalog(t),
	}
	b, err := NewBundler(nil, 16<<20).Bundle(t.Context(), policy.InternalScope{}, audit.Actor{}, s, tmpl)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := b.Files["evidence/r1-f1-e1.png"]; !ok {
		t.Error("the evidence image is not in the bundle")
	}
	if string(b.Files[DataFile]) != string(data) {
		t.Error("the bundle's data.json differs from the snapshot's")
	}
}

// TestRetestDataMatchesSchemaWhenEmpty checks a round without results
// against the schema (impossible for a completed round, but the schema must
// not depend on it).
func TestRetestDataMatchesSchemaWhenEmpty(t *testing.T) {
	t.Parallel()
	s := RetestSample("de", hostileData().GeneratedAt.Time)
	s.Retest.Results = []Result{}
	s.Retest.Summary = RetestSummary{}
	data, err := s.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if err := validateJSON(t, compileRetestSchema(t), data); err != nil {
		t.Error(err)
	}
	for name, edit := range map[string][2]string{
		"short hash":     {`"pdf_sha256":"` + SampleOriginalSHA256 + `"`, `"pdf_sha256":"abc"`},
		"wrong kind":     {`"kind":"retest"`, `"kind":"report"`},
		"unknown result": {`"requested_via":"portal"`, `"requested_via":"email"`},
	} {
		bad := strings.Replace(string(data), edit[0], edit[1], 1)
		if bad == string(data) {
			t.Fatalf("%s: the edit does not apply", name)
		}
		if err := validateJSON(t, compileRetestSchema(t), []byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
