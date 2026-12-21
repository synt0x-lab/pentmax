package questionnaire

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// Questions used by the condition tests: a yes/no, a choice and a multiple
// choice to refer to, and a text that cannot be referred to.
const (
	qBool  = `"web":{"title":"Web?","type":"boolean"}`
	qEnv   = `"env":{"title":"Env","type":"string","enum":["Production","Staging","Test"]}`
	qRoles = `"roles":{"title":"Roles","type":"array","items":{"type":"string","enum":["Admin","User"]},"uniqueItems":true}`
	qText  = `"note":{"title":"Note","type":"string","maxLength":50}`
)

func showIf(name, cond string) string {
	return `"` + name + `":{"title":"T","type":"string","maxLength":50,"x-pentmax-show-if":` + cond + `}`
}

func TestParseConditions(t *testing.T) {
	t.Parallel()
	doc := minimal(strings.Join([]string{
		qBool, qEnv, qRoles,
		showIf("a", `{"question":"web","equals":true}`),
		showIf("b", `{"question":"env","in":["Production","Staging"]}`),
		showIf("c", `{"question":"roles","contains":"Admin"}`),
	}, ","))
	tpl, err := ParseTemplate([]byte(doc))
	if err != nil {
		t.Fatalf("ParseTemplate = %v", err)
	}
	want := []Condition{
		{Question: "web", Op: OpEquals, Bool: true, depth: 1},
		{Question: "env", Op: OpIn, Values: []string{"Production", "Staging"}, depth: 1},
		{Question: "roles", Op: OpContains, Values: []string{"Admin"}, depth: 1},
	}
	for i, w := range want {
		got := tpl.Questions[3+i].ShowIf
		if got == nil || got.Question != w.Question || got.Op != w.Op || got.Bool != w.Bool || !slices.Equal(got.Values, w.Values) {
			t.Errorf("condition %d = %+v, want %+v", i, got, w)
		}
	}
	if tpl.Questions[0].ShowIf != nil {
		t.Error("an unconditional question got a condition")
	}
}

func TestParseConditionRefusals(t *testing.T) {
	t.Parallel()
	const cond = "/properties/x/x-pentmax-show-if"
	// chain builds web ← c1 ← c2 … ← cn, each a yes/no question shown if
	// the previous one is yes.
	chain := func(n int) string {
		parts := []string{qBool}
		prev := "web"
		for i := 1; i <= n; i++ {
			name := "c" + string(rune('0'+i))
			parts = append(parts, `"`+name+`":{"title":"C","type":"boolean","x-pentmax-show-if":{"question":"`+prev+`","equals":true}}`)
			prev = name
		}
		return strings.Join(parts, ",")
	}
	for _, tc := range []struct {
		name, props, path, reason string
	}{
		{"not an object", qBool + "," + showIf("x", `true`), cond, ReasonInvalid},
		{"no question", qBool + "," + showIf("x", `{"equals":true}`), cond + "/question", ReasonRequired},
		{"question not a string", qBool + "," + showIf("x", `{"question":1,"equals":true}`), cond + "/question", ReasonInvalid},
		{"unknown question", qBool + "," + showIf("x", `{"question":"nope","equals":true}`), cond + "/question", ReasonUnknownQuestion},
		{"forward reference", showIf("x", `{"question":"web","equals":true}`) + "," + qBool, cond + "/question", ReasonForwardReference},
		{"self reference", `"x":{"title":"X","type":"boolean","x-pentmax-show-if":{"question":"x","equals":true}}`, cond + "/question", ReasonForwardReference},
		{"text question", qText + "," + showIf("x", `{"question":"note","equals":true}`), cond + "/question", ReasonUnsupported},
		{"wrong operator for yes/no", qBool + "," + showIf("x", `{"question":"web","in":["true"]}`), cond + "/in", ReasonUnknownKeyword},
		{"two operators", qEnv + "," + showIf("x", `{"question":"env","in":["Test"],"equals":true}`), cond + "/equals", ReasonUnknownKeyword},
		{"no operator", qBool + "," + showIf("x", `{"question":"web"}`), cond + "/equals", ReasonRequired},
		{"equals not a boolean", qBool + "," + showIf("x", `{"question":"web","equals":"yes"}`), cond + "/equals", ReasonInvalid},
		{"empty in", qEnv + "," + showIf("x", `{"question":"env","in":[]}`), cond + "/in", ReasonInvalid},
		{"unknown option", qEnv + "," + showIf("x", `{"question":"env","in":["Test","Mars"]}`), cond + "/in/1", ReasonInvalid},
		{"repeated option", qEnv + "," + showIf("x", `{"question":"env","in":["Test","Test"]}`), cond + "/in/1", ReasonDuplicate},
		{"contains unknown", qRoles + "," + showIf("x", `{"question":"roles","contains":"Root"}`), cond + "/contains", ReasonInvalid},
		{"contains a list", qRoles + "," + showIf("x", `{"question":"roles","contains":["Admin"]}`), cond + "/contains", ReasonInvalid},
		{"extra key", qBool + "," + showIf("x", `{"question":"web","equals":true,"not":true}`), cond + "/not", ReasonUnknownKeyword},
		{
			"chain too deep",
			chain(3) + "," + `"x":{"title":"X","type":"boolean","x-pentmax-show-if":{"question":"c3","equals":true}}`,
			cond, ReasonTooDeep,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := ParseTemplate([]byte(minimal(tc.props)))
			var te *TemplateError
			if !errors.As(err, &te) || te.Path != tc.path || te.Reason != tc.reason {
				t.Fatalf("ParseTemplate = %v, want %s %s", err, tc.path, tc.reason)
			}
		})
	}
	// Three conditions in a chain are allowed.
	if _, err := ParseTemplate([]byte(minimal(chain(3)))); err != nil {
		t.Fatalf("chain of 3 = %v", err)
	}
}

func TestValidateConditions(t *testing.T) {
	t.Parallel()
	doc := `{"title":"T","type":"object","additionalProperties":false,"required":["web","a","b","c","d"],"properties":{` +
		strings.Join([]string{
			qBool, qEnv, qRoles,
			showIf("a", `{"question":"web","equals":true}`),
			showIf("b", `{"question":"env","in":["Production","Staging"]}`),
			showIf("c", `{"question":"roles","contains":"Admin"}`),
			// d depends on a conditional yes/no question.
			`"sub":{"title":"Sub","type":"boolean","x-pentmax-show-if":{"question":"web","equals":true}}`,
			showIf("d", `{"question":"sub","equals":false}`),
		}, ",") + `}}`
	tpl, err := ParseTemplate([]byte(doc))
	if err != nil {
		t.Fatalf("ParseTemplate = %v", err)
	}
	for _, tc := range []struct {
		name, answers string
		draft         bool
		want          []FieldError
	}{
		// Required conditional questions are required only while shown.
		{"all hidden", `{"web":false}`, false, nil},
		{"shown and missing", `{"web":true,"sub":false}`, false, []FieldError{{"a", ReasonRequired}, {"d", ReasonRequired}}},
		{"shown and missing in a draft", `{"web":true,"sub":false}`, true, nil},
		{"shown and answered", `{"web":true,"a":"x","sub":false,"d":"y"}`, false, nil},
		{"unconditional still required", `{}`, false, []FieldError{{"web", ReasonRequired}}},
		{"choice shown", `{"web":false,"env":"Staging"}`, false, []FieldError{{"b", ReasonRequired}}},
		{"choice hidden", `{"web":false,"env":"Test","b":"x"}`, true, []FieldError{{"b", ReasonHidden}}},
		{"multi shown", `{"web":false,"roles":["User","Admin"],"c":"x"}`, false, nil},
		{"multi hidden", `{"web":false,"roles":["User"],"c":"x"}`, false, []FieldError{{"c", ReasonHidden}}},
		// Hidden answers are refused in drafts too.
		{"hidden in a draft", `{"web":false,"a":"x"}`, true, []FieldError{{"a", ReasonHidden}}},
		{"referred question unanswered", `{"a":"x"}`, true, []FieldError{{"a", ReasonHidden}}},
		// A hidden question hides the questions depending on it, whatever
		// its own (refused) answer says.
		{"chain through a hidden question", `{"web":false,"sub":false,"d":"x"}`, true, []FieldError{{"sub", ReasonHidden}, {"d", ReasonHidden}}},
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
			if !errors.As(err, &ae) || !slices.Equal(ae.Fields, tc.want) {
				t.Fatalf("Validate = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestExampleCondition(t *testing.T) {
	t.Parallel()
	tpl, err := ParseTemplate(Example())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tpl.Validate([]byte(`{"authenticated":false,"roles":["Customer"]}`), true); err == nil {
		t.Fatal("roles accepted while authenticated is no")
	}
	if _, err := tpl.Validate([]byte(`{"authenticated":true,"roles":["Customer"]}`), true); err != nil {
		t.Fatalf("roles refused while authenticated is yes: %v", err)
	}
}

// FuzzConditions checks that templates with arbitrary conditions are
// either refused or validate answers without panicking, and that a
// question answered while hidden is never accepted.
func FuzzConditions(f *testing.F) {
	f.Add(`{"question":"web","equals":true}`, `{"web":true,"x":"a"}`)
	f.Add(`{"question":"env","in":["Test"]}`, `{"env":"Test","x":"a"}`)
	f.Add(`{"question":"roles","contains":"Admin"}`, `{"roles":["Admin"],"x":"a"}`)
	f.Add(`{"question":"x","equals":true}`, `{}`)
	f.Fuzz(func(t *testing.T, cond, answers string) {
		doc := minimal(strings.Join([]string{qBool, qEnv, qRoles, showIf("x", cond)}, ","))
		tpl, err := ParseTemplate([]byte(doc))
		if err != nil {
			return
		}
		for _, draft := range []bool{true, false} {
			if _, err := tpl.Validate([]byte(answers), draft); err != nil {
				continue
			}
			tree, err := parseTree([]byte(answers))
			if err != nil {
				t.Fatalf("accepted unreadable answers %q", answers)
			}
			if _, answered := tree.obj["x"]; answered && !tpl.shown(tree)["x"] {
				t.Fatalf("accepted a hidden answer: %s / %s", cond, answers)
			}
		}
	})
}
