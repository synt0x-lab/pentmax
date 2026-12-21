package search

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestParseQuery(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		in, expr string
		ignored  []string
	}{
		{"xss", "+xss*", nil},
		{"Reflected XSS", "+reflected* +xss*", nil},
		{"reflected reflected", "+reflected*", nil},
		{"app.example.test", "+app* +example* +test*", nil},
		{"www.example.com", "+example*", []string{"www", "com"}},
		{`"cross site scripting" login`, `+"cross site scripting" +login*`, nil},
		{`"to be" xss`, "+xss*", []string{"to", "be"}},
		{`"unclosed phrase`, `+"unclosed phrase"`, nil},
		{"10.0.0.1", "", []string{"10", "0", "1"}},
		{"Árvíztűrő tükörfúrógép", "+árvíztűrő* +tükörfúrógép*", nil},
		// Operators of the user's have no effect: they are not word characters.
		{`+xss -csrf ~foo <bar >baz (qux) @3 name*`, "+xss* +csrf* +foo* +bar* +baz* +qux* +name*", []string{"3"}},
		{`xss" OR "1"="1`, "+xss*", []string{"or", "1"}},
	} {
		q, err := ParseQuery(tc.in)
		if err != nil {
			t.Errorf("%q: %v", tc.in, err)
			continue
		}
		if q.Expr != tc.expr || !slices.Equal(q.Ignored, tc.ignored) {
			t.Errorf("%q: expr %q ignored %q, want %q %q", tc.in, q.Expr, q.Ignored, tc.expr, tc.ignored)
		}
	}
}

func TestParseQueryRefuses(t *testing.T) {
	t.Parallel()

	for in, reason := range map[string]string{
		"":                          "required",
		"   ":                       "required",
		"x":                         "invalid",
		"a\x00b":                    "invalid",
		"line\nbreak":               "invalid",
		strings.Repeat("x", 201):    "too_long",
		strings.Repeat("word ", 11): "", // duplicates collapse
		"one two three four five six seven eight nine ten eleven": "too_many",
	} {
		_, err := ParseQuery(in)
		var fe *FieldError
		switch {
		case reason == "" && err != nil:
			t.Errorf("%q: %v", in, err)
		case reason != "" && (!errors.As(err, &fe) || fe.Reason != reason || fe.Field != "query"):
			t.Errorf("%q: %v, want %s", in, err, reason)
		}
	}
}

func TestExcerpt(t *testing.T) {
	t.Parallel()

	text := strings.Repeat("filler ", 30) + "The Login form\nreflects input. " + strings.Repeat("tail ", 60)
	e, ok := Excerpt(text, []string{"login"})
	if !ok || !strings.HasPrefix(e, "…") || !strings.HasSuffix(e, "…") || !strings.Contains(e, "The Login form reflects input.") {
		t.Errorf("excerpt = %q", e)
	}
	if e, ok := Excerpt("short text", []string{"absent"}); ok || e != "short text" {
		t.Errorf("no match: %q %v", e, ok)
	}
}

var exprShape = regexp.MustCompile(`^(\+"[^"+*]+"|\+[^ "+*]+\*)( (\+"[^"+*]+"|\+[^ "+*]+\*))*$`)

// FuzzParseQuery: whatever the input, the expression only holds what this
// package writes: words, '+', '*', '"' and single spaces.
func FuzzParseQuery(f *testing.F) {
	for _, s := range []string{"xss", `"a b c" d`, `+-~<>()@*"`, "Árvíz", string(rune(0x202e)) + " x", "a\"b\"c"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		q, err := ParseQuery(s)
		if err != nil {
			return
		}
		if q.Expr == "" {
			return
		}
		if !exprShape.MatchString(q.Expr) || strings.Count(q.Expr, "+") > MaxTerms {
			t.Fatalf("%q: expr %q", s, q.Expr)
		}
		rest := strings.Map(func(r rune) rune {
			if r == '+' || r == '*' || r == '"' || r == ' ' {
				return -1
			}
			return r
		}, q.Expr)
		if strings.IndexFunc(rest, func(r rune) bool { return !isWordRune(r) }) >= 0 {
			t.Fatalf("%q: expr %q holds a non-word character", s, q.Expr)
		}
	})
}
