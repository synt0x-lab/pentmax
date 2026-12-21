package questionnaire

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/scope"
)

func TestExampleTemplateIsValid(t *testing.T) {
	t.Parallel()
	tpl, err := ParseTemplate(Example())
	if err != nil {
		t.Fatalf("ParseTemplate(example) = %v", err)
	}
	if tpl.Title == "" || len(tpl.Questions) != 11 {
		t.Fatalf("example = %q with %d questions", tpl.Title, len(tpl.Questions))
	}
	want := []Kind{
		KindTargets, KindTargets, KindTargets, KindTargets, KindChoice, KindBoolean, KindMultiChoice,
		KindInteger, KindDate, KindText, KindLongText,
	}
	for i, q := range tpl.Questions {
		if q.Kind != want[i] {
			t.Errorf("question %d (%s) kind = %s, want %s", i, q.Name, q.Kind, want[i])
		}
	}
	// Document order, not alphabetical.
	if tpl.Questions[0].Name != "applications" || tpl.Questions[10].Name != "notes" {
		t.Errorf("order = %s … %s", tpl.Questions[0].Name, tpl.Questions[10].Name)
	}
	if q := tpl.Questions[3]; q.ScopeType != scope.TypeDomain || q.InScope {
		t.Errorf("exclusions = %s in_scope %v", q.ScopeType, q.InScope)
	}
	if !tpl.Questions[0].Required || tpl.Questions[1].Required {
		t.Error("required flags are wrong")
	}
}

// minimal wraps question schemas into a template.
func minimal(props string) string {
	return `{"title":"T","type":"object","additionalProperties":false,"properties":{` + props + `}}`
}

func TestParseTemplateRefusals(t *testing.T) {
	t.Parallel()
	text := `"a":{"title":"A","type":"string","maxLength":10}`
	for _, tc := range []struct {
		name, doc, path, reason string
	}{
		{"not JSON", `{`, "", ReasonMalformed},
		{"duplicate key", `{"title":"T","title":"U"}`, "", ReasonMalformed},
		{"trailing data", minimal(text) + `{}`, "", ReasonMalformed},
		{"array", `[]`, "", ReasonInvalid},
		{"ref", `{"$ref":"https://example.test/x.json"}`, "/$ref", ReasonUnknownKeyword},
		{"other dialect", `{"$schema":"http://json-schema.org/draft-07/schema#"}`, "/$schema", ReasonUnsupported},
		{"no title", `{"type":"object","additionalProperties":false,"properties":{` + text + `}}`, "/title", ReasonRequired},
		{"open object", `{"title":"T","type":"object","properties":{` + text + `}}`, "/additionalProperties", ReasonRequired},
		{"no questions", minimal(``), "/properties", ReasonInvalid},
		{"bad name", minimal(`"A b":{"title":"A","type":"boolean"}`), "/properties/A b", ReasonInvalid},
		{"nested ref", minimal(`"a":{"title":"A","type":"string","maxLength":5,"$ref":"#"}`), "/properties/a/$ref", ReasonUnknownKeyword},
		{"pattern", minimal(`"a":{"title":"A","type":"string","maxLength":5,"pattern":"(a+)+$"}`), "/properties/a/pattern", ReasonUnknownKeyword},
		{"allOf", minimal(`"a":{"title":"A","type":"boolean","allOf":[]}`), "/properties/a/allOf", ReasonUnknownKeyword},
		{"object question", minimal(`"a":{"title":"A","type":"object"}`), "/properties/a/type", ReasonUnsupported},
		{"unbounded text", minimal(`"a":{"title":"A","type":"string"}`), "/properties/a/maxLength", ReasonRequired},
		{"huge text", minimal(`"a":{"title":"A","type":"string","maxLength":20001}`), "/properties/a/maxLength", ReasonInvalid},
		{"other format", minimal(`"a":{"title":"A","type":"string","format":"email"}`), "/properties/a/format", ReasonUnsupported},
		{"duplicate option", minimal(`"a":{"title":"A","type":"string","enum":["x","x"]}`), "/properties/a/enum/1", ReasonDuplicate},
		{"empty enum", minimal(`"a":{"title":"A","type":"string","enum":[]}`), "/properties/a/enum", ReasonInvalid},
		{"min above max", minimal(`"a":{"title":"A","type":"integer","minimum":5,"maximum":1}`), "/properties/a/maximum", ReasonInvalid},
		{"fraction", minimal(`"a":{"title":"A","type":"integer","minimum":1.5}`), "/properties/a/minimum", ReasonInvalid},
		{
			"targets without scope", minimal(`"a":{"title":"A","type":"array","items":{"type":"string","maxLength":9},"maxItems":5}`),
			"/properties/a/x-pentmax-scope", ReasonRequired,
		},
		{
			"targets unbounded", minimal(`"a":{"title":"A","type":"array","items":{"type":"string","maxLength":9},"x-pentmax-scope":{"type":"ip","in_scope":true}}`),
			"/properties/a/maxItems", ReasonRequired,
		},
		{
			"targets too many", minimal(`"a":{"title":"A","type":"array","items":{"type":"string","maxLength":9},"maxItems":1001,"x-pentmax-scope":{"type":"ip","in_scope":true}}`),
			"/properties/a/maxItems", ReasonInvalid,
		},
		{
			"unknown scope type", minimal(`"a":{"title":"A","type":"array","items":{"type":"string","maxLength":9},"maxItems":5,"x-pentmax-scope":{"type":"host","in_scope":true}}`),
			"/properties/a/x-pentmax-scope/type", ReasonUnsupported,
		},
		{
			"multi without unique", minimal(`"a":{"title":"A","type":"array","items":{"type":"string","enum":["x"]}}`),
			"/properties/a/uniqueItems", ReasonRequired,
		},
		{
			"unknown widget", minimal(`"a":{"title":"A","type":"string","maxLength":5,"x-pentmax-widget":"html"}`),
			"/properties/a/x-pentmax-widget", ReasonUnsupported,
		},
		{
			"required unknown", `{"title":"T","type":"object","additionalProperties":false,"required":["b"],"properties":{` + text + `}}`,
			"/required/0", ReasonUnknownQuestion,
		},
		{"control character in title", minimal(`"a":{"title":"A\u0007","type":"boolean"}`), "/properties/a/title", ReasonInvalid},
		{"too large", minimal(`"a":{"title":"A","type":"boolean","description":"` + strings.Repeat("x", MaxTemplateBytes) + `"}`), "", ReasonTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := ParseTemplate([]byte(tc.doc))
			var te *TemplateError
			if !errors.As(err, &te) || te.Path != tc.path || te.Reason != tc.reason {
				t.Fatalf("ParseTemplate = %v, want %s %s", err, tc.path, tc.reason)
			}
		})
	}
}

func TestTooManyQuestions(t *testing.T) {
	t.Parallel()
	var props []string
	for i := range MaxQuestions + 1 {
		props = append(props, `"q`+strings.Repeat("a", i%5)+string(rune('a'+i/26))+string(rune('a'+i%26))+`":{"title":"Q","type":"boolean"}`)
	}
	_, err := ParseTemplate([]byte(minimal(strings.Join(props, ","))))
	var te *TemplateError
	if !errors.As(err, &te) || te.Reason != ReasonTooMany {
		t.Fatalf("ParseTemplate = %v", err)
	}
}

func TestValidateAnswers(t *testing.T) {
	t.Parallel()
	tpl, err := ParseTemplate(Example())
	if err != nil {
		t.Fatal(err)
	}
	full := `{"applications":["https://app.example.test/"],"environment":"Staging","contact_during_test":"Jane, +36 1 234 5678",` +
		`"notes":"Line one\nLine two","roles":["Customer"],"user_count":1200,"preferred_start":"2026-12-01","authenticated":true}`
	got, err := tpl.Validate([]byte(full), false)
	if err != nil {
		t.Fatalf("Validate(full) = %v", err)
	}
	// Canonical: keys sorted, compact, no HTML escaping.
	if !strings.HasPrefix(got, `{"applications":["https://app.example.test/"],"authenticated":true,`) {
		t.Errorf("canonical = %s", got)
	}

	for _, tc := range []struct {
		name, answers string
		draft         bool
		want          []FieldError
	}{
		{"empty draft", `{}`, true, nil},
		{"empty submission", `{}`, false, []FieldError{
			{"applications", ReasonRequired}, {"environment", ReasonRequired}, {"contact_during_test", ReasonRequired},
		}},
		{"empty list in a draft", `{"applications":[]}`, true, nil},
		{
			"empty list submitted", `{"applications":[],"environment":"Test","contact_during_test":"x"}`, false,
			[]FieldError{{"applications", ReasonInvalid}},
		},
		{"unknown question", `{"secret":1}`, true, []FieldError{{"secret", ReasonUnknown}}},
		{"unknown odd key", `{"Not a name!":1}`, true, []FieldError{{"answers", ReasonUnknown}}},
		{"wrong option", `{"environment":"Mars"}`, true, []FieldError{{"environment", ReasonInvalid}}},
		{"wrong type", `{"user_count":"many"}`, true, []FieldError{{"user_count", ReasonInvalid}}},
		{"fraction", `{"user_count":1.5}`, true, []FieldError{{"user_count", ReasonInvalid}}},
		{"bad date", `{"preferred_start":"2026-13-45"}`, true, []FieldError{{"preferred_start", ReasonInvalid}}},
		{"repeated choice", `{"roles":["Customer","Customer"]}`, true, []FieldError{{"roles", ReasonInvalid}}},
		{"line break in a line", `{"contact_during_test":"a\nb"}`, true, []FieldError{{"contact_during_test", ReasonInvalid}}},
		{"control character", `{"notes":"a\u0000b"}`, true, []FieldError{{"notes", ReasonInvalid}}},
		{"bidi override", `{"applications":["https://a.test/\u202e"]}`, true, []FieldError{{"applications", ReasonInvalid}}},
		{"too long", `{"contact_during_test":"` + strings.Repeat("x", 301) + `"}`, true, []FieldError{{"contact_during_test", ReasonInvalid}}},
		{"not an object", `[]`, true, []FieldError{{"answers", ReasonMalformed}}},
		{"duplicate key", `{"notes":"a","notes":"b"}`, true, []FieldError{{"answers", ReasonMalformed}}},
		{"too large", `{"notes":"` + strings.Repeat("x", MaxAnswerBytes) + `"}`, true, []FieldError{{"answers", ReasonTooLarge}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := tpl.Validate([]byte(tc.answers), tc.draft)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("Validate = %v", err)
				}
				return
			}
			var ae *AnswerError
			if !errors.As(err, &ae) {
				t.Fatalf("Validate = %v", err)
			}
			for _, w := range tc.want {
				if !slices.Contains(ae.Fields, w) {
					t.Errorf("errors = %v, want %v", ae.Fields, tc.want)
				}
			}
			if len(ae.Fields) != len(tc.want) {
				t.Errorf("errors = %v, want %v", ae.Fields, tc.want)
			}
		})
	}
}

func TestProposals(t *testing.T) {
	t.Parallel()
	tpl, err := ParseTemplate(Example())
	if err != nil {
		t.Fatal(err)
	}
	answers, err := tpl.Validate([]byte(`{"applications":["https://app.example.test/","not a url"],`+
		`"domains":["Example.TEST","example.test"],"exclusions":["mail.example.test"],"networks":["203.0.113.0/28"]}`), true)
	if err != nil {
		t.Fatal(err)
	}
	existing := []scope.Item{{Type: scope.TypeCIDR, Value: "203.0.113.0/28", InScope: true}}
	got, err := tpl.Proposals(answers, existing)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 6 {
		t.Fatalf("proposals = %+v", got)
	}
	if p := got[0]; p.Question != "applications" || p.Line != 1 || p.Type != scope.TypeURL || !p.InScope || p.Value == "" || p.Reason != "" {
		t.Errorf("first = %+v", p)
	}
	if p := got[1]; p.Reason == "" || p.Value != "" {
		t.Errorf("invalid URL = %+v", p)
	}
	if p := got[2]; p.Value != "example.test" || p.Repeated {
		t.Errorf("domain = %+v", p)
	}
	if p := got[3]; !p.Repeated {
		t.Errorf("repeated domain = %+v", p)
	}
	// Question order: networks before exclusions.
	if p := got[4]; p.Question != "networks" || !p.Exists {
		t.Errorf("existing network = %+v", p)
	}
	if p := got[5]; p.Question != "exclusions" || p.InScope || p.Type != scope.TypeDomain {
		t.Errorf("exclusion = %+v", p)
	}
}
