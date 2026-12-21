package questionnaire

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/synt0x-lab/pentmax/internal/scope"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// Limits of templates.
const (
	MaxTemplateBytes    = 64 << 10
	MaxQuestions        = 100
	MaxTitle            = 200
	MaxDescription      = 4000
	MaxQuestionTitle    = 300
	MaxQuestionText     = 2000
	MaxOptions          = 100
	MaxOption           = 200
	MaxTextLength       = 20000
	MaxIntegerMagnitude = 1_000_000_000
	// MaxTargets bounds a target list question, like a scope import.
	MaxTargets = scope.MaxImportRows
)

// SchemaDialect is the only "$schema" a template may name.
const SchemaDialect = "https://json-schema.org/draft/2020-12/schema"

// Extension keywords. The schema validator ignores them; they tell the
// forms and the conversion what a question means.
const (
	keywordWidget = "x-pentmax-widget"
	keywordScope  = "x-pentmax-scope"
	keywordShowIf = "x-pentmax-show-if"
	widgetText    = "textarea"
)

// MaxConditionDepth bounds a chain of conditions: a question whose
// condition refers to a conditional question, and so on.
const MaxConditionDepth = 3

// Condition operators, one per kind of the question referred to.
const (
	OpEquals   = "equals"   // yes/no question: the answer is the value
	OpIn       = "in"       // choice: the answer is one of the values
	OpContains = "contains" // multiple choice: the answer includes the value
)

// Condition says when a question is shown ("x-pentmax-show-if"): only while the earlier question it names is shown and its
// answer meets the operator. An unanswered question meets none.
type Condition struct {
	Question string
	Op       string
	// Bool is the value of OpEquals; Values those of OpIn, or the one
	// option of OpContains.
	Bool   bool
	Values []string
	depth  int
}

// Kind is the kind of a question, derived from the shape of its schema.
type Kind string

// Question kinds.
const (
	KindText        Kind = "text"         // {"type":"string","maxLength":n}
	KindLongText    Kind = "long_text"    // the same with "x-pentmax-widget":"textarea"
	KindChoice      Kind = "choice"       // {"type":"string","enum":[…]}
	KindMultiChoice Kind = "multi_choice" // {"type":"array","items":{"type":"string","enum":[…]},"uniqueItems":true}
	KindBoolean     Kind = "boolean"      // {"type":"boolean"}
	KindInteger     Kind = "integer"      // {"type":"integer"}, optional minimum/maximum
	KindDate        Kind = "date"         // {"type":"string","format":"date"}
	KindTargets     Kind = "targets"      // an array of strings with "x-pentmax-scope"
)

// Question is one question of a template.
type Question struct {
	Name        string
	Title       string
	Description string
	Kind        Kind
	Required    bool
	// Options of a choice or multi-choice question.
	Options []string
	// ScopeType and InScope say what a target list proposes (KindTargets).
	ScopeType scope.Type
	InScope   bool
	// ShowIf is the condition of a conditional question, nil when the
	// question is always shown. A required conditional question is
	// required only while it is shown.
	ShowIf *Condition
}

// Template is a parsed, valid questionnaire template.
type Template struct {
	Title       string
	Description string
	Questions   []Question
	full, draft *jsonschema.Schema
}

// Reasons of a TemplateError.
const (
	ReasonMalformed       = "malformed"
	ReasonTooLarge        = "too_large"
	ReasonUnknownKeyword  = "unknown_keyword"
	ReasonRequired        = "required"
	ReasonInvalid         = "invalid"
	ReasonTooMany         = "too_many"
	ReasonDuplicate       = "duplicate"
	ReasonUnsupported     = "unsupported"
	ReasonUnknownQuestion = "unknown_question"
	// ReasonForwardReference: a condition names the question itself or a
	// later one.
	ReasonForwardReference = "forward_reference"
	// ReasonTooDeep: a chain of conditions is longer than
	// MaxConditionDepth.
	ReasonTooDeep = "too_deep"
)

// TemplateError reports why a template is not accepted. Path is a JSON
// pointer into the template ("" for the document itself).
type TemplateError struct {
	Path   string
	Reason string
}

func (e *TemplateError) Error() string { return "template " + e.Path + ": " + e.Reason }

func tplErr(path, reason string) *TemplateError { return &TemplateError{Path: path, Reason: reason} }

var questionName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// ParseTemplate checks a template and compiles it. A template is a JSON
// Schema 2020-12 document in a deliberately small subset: a closed object
// whose properties are the questions, each of one of the shapes of Kind.
// Every keyword outside the subset is refused, in particular "$ref" and
// "$id" (no references, nothing loaded), "pattern" (no regular
// expressions from users) and the applicators ("allOf", "if", …). So the
// forms can be drawn from the schema by our own code, and validation is
// predictable.
func ParseTemplate(data []byte) (*Template, error) {
	if len(data) > MaxTemplateBytes {
		return nil, tplErr("", ReasonTooLarge)
	}
	if !utf8.Valid(data) {
		return nil, tplErr("", ReasonMalformed)
	}
	root, err := parseTree(data)
	if err != nil {
		return nil, tplErr("", ReasonMalformed)
	}
	if root.kind != kindObject {
		return nil, tplErr("", ReasonInvalid)
	}
	t := &Template{}
	if err := allowKeys(root, "", "$schema", "title", "description", "type", "additionalProperties", "required", "properties"); err != nil {
		return nil, err
	}
	if s, ok := root.obj["$schema"]; ok && (s.kind != kindString || s.str != SchemaDialect) {
		return nil, tplErr("/$schema", ReasonUnsupported)
	}
	if t.Title, err = line(root, "", "title", MaxTitle, true); err != nil {
		return nil, err
	}
	if t.Description, err = text(root, "", "description", MaxDescription); err != nil {
		return nil, err
	}
	if err := wantString(root, "", "type", "object"); err != nil {
		return nil, err
	}
	if ap, ok := root.obj["additionalProperties"]; !ok || ap.kind != kindBool || ap.b {
		return nil, tplErr("/additionalProperties", ReasonRequired)
	}
	props, ok := root.obj["properties"]
	if !ok {
		return nil, tplErr("/properties", ReasonRequired)
	}
	if props.kind != kindObject || len(props.keys) == 0 {
		return nil, tplErr("/properties", ReasonInvalid)
	}
	if len(props.keys) > MaxQuestions {
		return nil, tplErr("/properties", ReasonTooMany)
	}
	for _, name := range props.keys {
		path := "/properties/" + name
		if !questionName.MatchString(name) {
			return nil, tplErr(path, ReasonInvalid)
		}
		q, err := parseQuestion(props.obj[name], path)
		if err != nil {
			return nil, err
		}
		q.Name = name
		if c, ok := props.obj[name].obj[keywordShowIf]; ok {
			if q.ShowIf, err = parseCondition(c, path+"/"+keywordShowIf, t.Questions, props); err != nil {
				return nil, err
			}
		}
		t.Questions = append(t.Questions, q)
	}
	if req, ok := root.obj["required"]; ok {
		// Entries are question names (at most 64 characters).
		names, err := uniqueStrings(req, "/required", 0, MaxQuestions, 64)
		if err != nil {
			return nil, err
		}
		for i, name := range names {
			k := slices.IndexFunc(t.Questions, func(q Question) bool { return q.Name == name })
			if k < 0 {
				return nil, tplErr("/required/"+strconv.Itoa(i), ReasonUnknownQuestion)
			}
			t.Questions[k].Required = true
		}
	}
	if t.full, err = compile(fullOf(root, t.Questions).value()); err != nil {
		return nil, err
	}
	if t.draft, err = compile(draftOf(root).value()); err != nil {
		return nil, err
	}
	return t, nil
}

func parseQuestion(n *node, path string) (Question, error) {
	var q Question
	if n.kind != kindObject {
		return q, tplErr(path, ReasonInvalid)
	}
	var err error
	if q.Title, err = line(n, path, "title", MaxQuestionTitle, true); err != nil {
		return q, err
	}
	if q.Description, err = text(n, path, "description", MaxQuestionText); err != nil {
		return q, err
	}
	typ, ok := n.obj["type"]
	if !ok {
		return q, tplErr(path+"/type", ReasonRequired)
	}
	if typ.kind != kindString {
		return q, tplErr(path+"/type", ReasonInvalid)
	}
	common := []string{"title", "description", "type", keywordShowIf}
	switch typ.str {
	case "boolean":
		q.Kind = KindBoolean
		return q, allowKeys(n, path, common...)
	case "integer":
		q.Kind = KindInteger
		if err := allowKeys(n, path, append(common, "minimum", "maximum")...); err != nil {
			return q, err
		}
		lo, hasLo, err := integer(n, path, "minimum", -MaxIntegerMagnitude, MaxIntegerMagnitude)
		if err != nil {
			return q, err
		}
		hi, hasHi, err := integer(n, path, "maximum", -MaxIntegerMagnitude, MaxIntegerMagnitude)
		if err != nil {
			return q, err
		}
		if hasLo && hasHi && lo > hi {
			return q, tplErr(path+"/maximum", ReasonInvalid)
		}
		return q, nil
	case "string":
		return parseString(n, path, q, common)
	case "array":
		return parseArray(n, path, q, common)
	default:
		return q, tplErr(path+"/type", ReasonUnsupported)
	}
}

func parseString(n *node, path string, q Question, common []string) (Question, error) {
	_, hasEnum := n.obj["enum"]
	_, hasFormat := n.obj["format"]
	switch {
	case hasEnum:
		q.Kind = KindChoice
		if err := allowKeys(n, path, append(common, "enum")...); err != nil {
			return q, err
		}
		opts, err := uniqueStrings(n.obj["enum"], path+"/enum", 1, MaxOptions, MaxOption)
		if err != nil {
			return q, err
		}
		q.Options = opts
		return q, nil
	case hasFormat:
		q.Kind = KindDate
		if err := allowKeys(n, path, append(common, "format")...); err != nil {
			return q, err
		}
		return q, wantString(n, path, "format", "date")
	default:
		q.Kind = KindText
		if err := allowKeys(n, path, append(common, "maxLength", "minLength", keywordWidget)...); err != nil {
			return q, err
		}
		if w, ok := n.obj[keywordWidget]; ok {
			if w.kind != kindString || w.str != widgetText {
				return q, tplErr(path+"/"+keywordWidget, ReasonUnsupported)
			}
			q.Kind = KindLongText
		}
		hi, ok, err := integer(n, path, "maxLength", 1, MaxTextLength)
		if err != nil {
			return q, err
		}
		if !ok {
			return q, tplErr(path+"/maxLength", ReasonRequired)
		}
		if _, _, err := integer(n, path, "minLength", 0, hi); err != nil {
			return q, err
		}
		return q, nil
	}
}

func parseArray(n *node, path string, q Question, common []string) (Question, error) {
	items, ok := n.obj["items"]
	if !ok {
		return q, tplErr(path+"/items", ReasonRequired)
	}
	if items.kind != kindObject {
		return q, tplErr(path+"/items", ReasonInvalid)
	}
	if err := wantString(items, path+"/items", "type", "string"); err != nil {
		return q, err
	}
	if _, isChoice := items.obj["enum"]; isChoice {
		q.Kind = KindMultiChoice
		if err := allowKeys(n, path, append(common, "items", "uniqueItems", "minItems", "maxItems")...); err != nil {
			return q, err
		}
		if err := allowKeys(items, path+"/items", "type", "enum"); err != nil {
			return q, err
		}
		opts, err := uniqueStrings(items.obj["enum"], path+"/items/enum", 1, MaxOptions, MaxOption)
		if err != nil {
			return q, err
		}
		q.Options = opts
		if u, ok := n.obj["uniqueItems"]; !ok || u.kind != kindBool || !u.b {
			return q, tplErr(path+"/uniqueItems", ReasonRequired)
		}
		lo, _, err := integer(n, path, "minItems", 0, len(opts))
		if err != nil {
			return q, err
		}
		if _, _, err := integer(n, path, "maxItems", max(lo, 1), len(opts)); err != nil {
			return q, err
		}
		return q, nil
	}

	q.Kind = KindTargets
	if err := allowKeys(n, path, append(common, "items", "uniqueItems", "minItems", "maxItems", keywordScope)...); err != nil {
		return q, err
	}
	if err := allowKeys(items, path+"/items", "type", "maxLength", "minLength"); err != nil {
		return q, err
	}
	if _, ok, err := integer(items, path+"/items", "maxLength", 1, scope.MaxValue); err != nil {
		return q, err
	} else if !ok {
		return q, tplErr(path+"/items/maxLength", ReasonRequired)
	}
	if _, _, err := integer(items, path+"/items", "minLength", 0, 1); err != nil {
		return q, err
	}
	if u, ok := n.obj["uniqueItems"]; ok && u.kind != kindBool {
		return q, tplErr(path+"/uniqueItems", ReasonInvalid)
	}
	hi, ok, err := integer(n, path, "maxItems", 1, MaxTargets)
	if err != nil {
		return q, err
	}
	if !ok {
		return q, tplErr(path+"/maxItems", ReasonRequired)
	}
	if _, _, err := integer(n, path, "minItems", 0, hi); err != nil {
		return q, err
	}
	sc, ok := n.obj[keywordScope]
	spath := path + "/" + keywordScope
	if !ok {
		return q, tplErr(spath, ReasonRequired)
	}
	if sc.kind != kindObject {
		return q, tplErr(spath, ReasonInvalid)
	}
	if err := allowKeys(sc, spath, "type", "in_scope"); err != nil {
		return q, err
	}
	st, ok := sc.obj["type"]
	if !ok {
		return q, tplErr(spath+"/type", ReasonRequired)
	}
	typ, known := scope.ParseType(st.str)
	if st.kind != kindString || !known || string(typ) != st.str {
		return q, tplErr(spath+"/type", ReasonUnsupported)
	}
	in, ok := sc.obj["in_scope"]
	if !ok {
		return q, tplErr(spath+"/in_scope", ReasonRequired)
	}
	if in.kind != kindBool {
		return q, tplErr(spath+"/in_scope", ReasonInvalid)
	}
	q.ScopeType, q.InScope = typ, in.b
	return q, nil
}

// parseCondition reads the condition of a question. earlier are the
// questions before it (with their conditions), props all questions of the
// template, so that a reference to a later one is told from an unknown
// one. A condition may refer only to an earlier question, so conditions
// can never form a cycle.
func parseCondition(n *node, path string, earlier []Question, props *node) (*Condition, error) {
	if n.kind != kindObject {
		return nil, tplErr(path, ReasonInvalid)
	}
	qn, ok := n.obj["question"]
	if !ok {
		return nil, tplErr(path+"/question", ReasonRequired)
	}
	if qn.kind != kindString {
		return nil, tplErr(path+"/question", ReasonInvalid)
	}
	k := slices.IndexFunc(earlier, func(q Question) bool { return q.Name == qn.str })
	if k < 0 {
		if _, later := props.obj[qn.str]; later {
			return nil, tplErr(path+"/question", ReasonForwardReference)
		}
		return nil, tplErr(path+"/question", ReasonUnknownQuestion)
	}
	ref := earlier[k]
	c := &Condition{Question: ref.Name, depth: 1}
	if ref.ShowIf != nil {
		c.depth = ref.ShowIf.depth + 1
	}
	switch ref.Kind {
	case KindBoolean:
		c.Op = OpEquals
	case KindChoice:
		c.Op = OpIn
	case KindMultiChoice:
		c.Op = OpContains
	case KindText, KindLongText, KindInteger, KindDate, KindTargets:
		return nil, tplErr(path+"/question", ReasonUnsupported)
	}
	if err := allowKeys(n, path, "question", c.Op); err != nil {
		return nil, err
	}
	v, ok := n.obj[c.Op]
	if !ok {
		return nil, tplErr(path+"/"+c.Op, ReasonRequired)
	}
	vpath := path + "/" + c.Op
	switch c.Op {
	case OpEquals:
		if v.kind != kindBool {
			return nil, tplErr(vpath, ReasonInvalid)
		}
		c.Bool = v.b
	case OpIn:
		// Distinct options of the question: never more than it has.
		values, err := uniqueStrings(v, vpath, 1, len(ref.Options), MaxOption)
		if err != nil {
			return nil, err
		}
		for i, s := range values {
			if !slices.Contains(ref.Options, s) {
				return nil, tplErr(vpath+"/"+strconv.Itoa(i), ReasonInvalid)
			}
		}
		c.Values = values
	case OpContains:
		if v.kind != kindString || !slices.Contains(ref.Options, v.str) {
			return nil, tplErr(vpath, ReasonInvalid)
		}
		c.Values = []string{v.str}
	}
	if c.depth > MaxConditionDepth {
		return nil, tplErr(path, ReasonTooDeep)
	}
	return c, nil
}

// meets tells whether an answer (nil when unanswered) meets c.
func (c *Condition) meets(v *node) bool {
	if v == nil {
		return false
	}
	switch c.Op {
	case OpEquals:
		return v.kind == kindBool && v.b == c.Bool
	case OpIn:
		return v.kind == kindString && slices.Contains(c.Values, v.str)
	case OpContains:
		return v.kind == kindArray && slices.ContainsFunc(v.arr, func(e *node) bool {
			return e.kind == kindString && e.str == c.Values[0]
		})
	default:
		return false
	}
}

// Shown tells, by question name, which questions answers shows. A question
// is shown when it has no condition, or when the question its condition
// names is shown and that answer meets the condition.
func (t *Template) shown(answers *node) map[string]bool {
	out := make(map[string]bool, len(t.Questions))
	for _, q := range t.Questions {
		c := q.ShowIf
		out[q.Name] = c == nil || (out[c.Question] && c.meets(answers.obj[c.Question]))
	}
	return out
}

// allowKeys refuses every key of n that is not in allowed.
func allowKeys(n *node, path string, allowed ...string) error {
	for _, k := range n.keys {
		if !slices.Contains(allowed, k) {
			return tplErr(path+"/"+pointerToken(k), ReasonUnknownKeyword)
		}
	}
	return nil
}

// pointerToken escapes a key for a JSON pointer (RFC 6901).
func pointerToken(k string) string {
	return strings.NewReplacer("~", "~0", "/", "~1").Replace(k)
}

func line(n *node, path, key string, maxLen int, required bool) (string, error) {
	v, ok := n.obj[key]
	if !ok {
		if required {
			return "", tplErr(path+"/"+key, ReasonRequired)
		}
		return "", nil
	}
	if v.kind != kindString {
		return "", tplErr(path+"/"+key, ReasonInvalid)
	}
	s, ok := validate.Line(v.str, 1, maxLen)
	if !ok || s != v.str {
		return "", tplErr(path+"/"+key, ReasonInvalid)
	}
	return s, nil
}

func text(n *node, path, key string, maxLen int) (string, error) {
	v, ok := n.obj[key]
	if !ok {
		return "", nil
	}
	if v.kind != kindString {
		return "", tplErr(path+"/"+key, ReasonInvalid)
	}
	s, ok := validate.Text(v.str, maxLen)
	if !ok {
		return "", tplErr(path+"/"+key, ReasonInvalid)
	}
	return s, nil
}

func wantString(n *node, path, key, want string) error {
	v, ok := n.obj[key]
	if !ok {
		return tplErr(path+"/"+key, ReasonRequired)
	}
	if v.kind != kindString || v.str != want {
		return tplErr(path+"/"+key, ReasonUnsupported)
	}
	return nil
}

// integer reads an optional integer keyword within [lo, hi].
func integer(n *node, path, key string, lo, hi int) (int, bool, error) {
	v, ok := n.obj[key]
	if !ok {
		return 0, false, nil
	}
	if v.kind != kindNumber {
		return 0, false, tplErr(path+"/"+key, ReasonInvalid)
	}
	i, err := strconv.Atoi(v.num.String())
	if err != nil || i < lo || i > hi {
		return 0, false, tplErr(path+"/"+key, ReasonInvalid)
	}
	return i, true, nil
}

// uniqueStrings reads an array of minN to maxN distinct single-line strings
// of at most maxLen characters each.
func uniqueStrings(n *node, path string, minN, maxN, maxLen int) ([]string, error) {
	if n.kind != kindArray || len(n.arr) < minN {
		return nil, tplErr(path, ReasonInvalid)
	}
	if len(n.arr) > maxN {
		return nil, tplErr(path, ReasonTooMany)
	}
	out := make([]string, 0, len(n.arr))
	for i, v := range n.arr {
		p := path + "/" + strconv.Itoa(i)
		if v.kind != kindString {
			return nil, tplErr(p, ReasonInvalid)
		}
		if s, ok := validate.Line(v.str, 1, maxLen); !ok || s != v.str {
			return nil, tplErr(p, ReasonInvalid)
		}
		if slices.Contains(out, v.str) {
			return nil, tplErr(p, ReasonDuplicate)
		}
		out = append(out, v.str)
	}
	return out, nil
}

// fullOf returns the template whose "required" leaves out the conditional
// questions: whether one of them is required depends on the other answers,
// which Template.Validate checks after the schema.
func fullOf(root *node, questions []Question) *node {
	req, ok := root.obj["required"]
	if !ok {
		return root
	}
	conditional := func(e *node) bool {
		return slices.ContainsFunc(questions, func(q Question) bool { return q.Name == e.str && q.ShowIf != nil })
	}
	r := *req
	r.arr = slices.DeleteFunc(slices.Clone(req.arr), conditional)
	f := *root
	f.obj = maps.Clone(root.obj)
	f.obj["required"] = &r
	return &f
}

// draftOf returns the template without the constraints a draft may not
// meet yet: required questions and minimum lengths and counts. Upper bounds
// and types stay.
func draftOf(root *node) *node {
	d := *root
	d.obj = map[string]*node{}
	for k, v := range root.obj {
		if k != "required" {
			d.obj[k] = v
		}
	}
	d.keys = slices.DeleteFunc(slices.Clone(root.keys), func(k string) bool { return k == "required" })
	props := *root.obj["properties"]
	props.obj = map[string]*node{}
	for name, q := range root.obj["properties"].obj {
		props.obj[name] = withoutKeys(q, "minItems", "minLength")
	}
	d.obj["properties"] = &props
	return &d
}

func withoutKeys(n *node, drop ...string) *node {
	c := *n
	c.obj = map[string]*node{}
	for k, v := range n.obj {
		if slices.Contains(drop, k) {
			continue
		}
		if v.kind == kindObject {
			v = withoutKeys(v, drop...)
		}
		c.obj[k] = v
	}
	c.keys = slices.DeleteFunc(slices.Clone(n.keys), func(k string) bool { return slices.Contains(drop, k) })
	return &c
}

// schemaURL names the compiled document; nothing is ever loaded from it.
const schemaURL = "urn:pentmax:questionnaire"

func compile(doc any) (*jsonschema.Schema, error) {
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.AssertFormat()
	// Templates have no references; refuse every attempt to load one.
	c.UseLoader(noLoader{})
	if err := c.AddResource(schemaURL, doc); err != nil {
		return nil, fmt.Errorf("adding template schema: %w", err)
	}
	s, err := c.Compile(schemaURL)
	if err != nil {
		// The subset is valid JSON Schema; failing here is a bug, not bad
		// input.
		return nil, fmt.Errorf("compiling template schema: %w", err)
	}
	return s, nil
}

type noLoader struct{}

func (noLoader) Load(url string) (any, error) {
	return nil, fmt.Errorf("loading %q is not allowed", url)
}
