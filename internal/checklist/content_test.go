package checklist

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/id"
)

func TestExampleIsValid(t *testing.T) {
	t.Parallel()

	in, err := normalize(Example())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseGuidance(context.Background(), "test", in.Content); err != nil {
		t.Fatal(err)
	}
	if in.Content.ItemCount() < 10 {
		t.Errorf("example has %d items", in.Content.ItemCount())
	}
}

func TestNormalizeRefuses(t *testing.T) {
	t.Parallel()

	valid := func() TemplateInput {
		return TemplateInput{Name: "List", Content: Content{Sections: []Section{{Title: "S", Items: []Item{{Title: "I"}}}}}}
	}
	many := func(n int) []Item {
		out := make([]Item, n)
		for i := range out {
			out[i] = Item{Title: "x"}
		}
		return out
	}
	for _, tc := range []struct {
		name          string
		change        func(*TemplateInput)
		field, reason string
	}{
		{"no name", func(in *TemplateInput) { in.Name = " " }, "name", ReasonRequired},
		{"long name", func(in *TemplateInput) { in.Name = strings.Repeat("n", MaxNameLength+1) }, "name", ReasonTooLong},
		{"name line break", func(in *TemplateInput) { in.Name = "a\nb" }, "name", ReasonInvalid},
		{"long description", func(in *TemplateInput) { in.Description = strings.Repeat("d", MaxDescription+1) }, "description", ReasonTooLong},
		{"no sections", func(in *TemplateInput) { in.Content.Sections = nil }, "sections", ReasonRequired},
		{"empty section", func(in *TemplateInput) { in.Content.Sections[0].Items = nil }, "sections[0].items", ReasonRequired},
		{"untitled section", func(in *TemplateInput) { in.Content.Sections[0].Title = "" }, "sections[0].title", ReasonRequired},
		{"untitled item", func(in *TemplateInput) { in.Content.Sections[0].Items[0].Title = "" }, "sections[0].items[0].title", ReasonRequired},
		{"long ref", func(in *TemplateInput) { in.Content.Sections[0].Items[0].Ref = strings.Repeat("r", MaxRefLength+1) }, "sections[0].items[0].ref", ReasonTooLong},
		{"long guidance", func(in *TemplateInput) { in.Content.Sections[0].Items[0].Guidance = strings.Repeat("g", MaxGuidance+1) }, "sections[0].items[0].guidance", ReasonTooLong},
		{"bidi guidance", func(in *TemplateInput) { in.Content.Sections[0].Items[0].Guidance = "a" + string(rune(0x202e)) + "b" }, "sections[0].items[0].guidance", ReasonInvalid},
		{"too many items", func(in *TemplateInput) { in.Content.Sections[0].Items = many(MaxItems + 1) }, "sections", ReasonTooMany},
	} {
		in := valid()
		tc.change(&in)
		_, err := normalize(in)
		var fe *FieldError
		if !errors.As(err, &fe) || fe.Field != tc.field || fe.Reason != tc.reason {
			t.Errorf("%s: %v, want %s %s", tc.name, err, tc.field, tc.reason)
		}
	}
}

func TestGuidanceWithEvidenceIsRefused(t *testing.T) {
	t.Parallel()

	c := Content{Sections: []Section{{Title: "S", Items: []Item{{Title: "a"}, {Title: "b", Guidance: "![x](evidence:1)"}}}}}
	_, err := parseGuidance(context.Background(), "test", c)
	var fe *FieldError
	if !errors.As(err, &fe) || fe.Field != "sections[0].items[1].guidance" || fe.Reason != ReasonUnknownEvidence {
		t.Errorf("err = %v", err)
	}
}

func TestNormalizeItem(t *testing.T) {
	t.Parallel()

	f1, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	f2, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		in            ItemInput
		field, reason string
	}{
		{ItemInput{Status: "done"}, "status", ReasonInvalid},
		{ItemInput{Status: StatusPassed, FindingIDs: []id.ID{f1}}, "finding_ids", ReasonNotAllowed},
		{ItemInput{Status: StatusFinding}, "finding_ids", ReasonRequired},
		{ItemInput{Status: StatusFinding, FindingIDs: []id.ID{f1, f1}}, "finding_ids", ReasonDupe},
		{ItemInput{Status: StatusOpen, Note: strings.Repeat("n", MaxNote+1)}, "note", ReasonTooLong},
		{ItemInput{Status: StatusFinding, FindingIDs: []id.ID{f2, f1}, Note: "  ok  "}, "", ""},
	} {
		out, err := normalizeItem(tc.in)
		if tc.field == "" {
			if err != nil || out.Note != "ok" || !sameIDs(out.FindingIDs, []id.ID{f1, f2}) {
				t.Errorf("%+v: %v %+v", tc.in, err, out)
			}
			continue
		}
		var fe *FieldError
		if !errors.As(err, &fe) || fe.Field != tc.field || fe.Reason != tc.reason {
			t.Errorf("%+v: %v, want %s %s", tc.in, err, tc.field, tc.reason)
		}
	}
}
