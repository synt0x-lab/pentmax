package questionnaire

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"

	"github.com/synt0x-lab/pentmax/internal/validate"
)

// MaxAnswerBytes bounds the answers of one questionnaire.
const MaxAnswerBytes = 256 << 10

// ReasonUnknown is the reason of an AnswerError for an answer to a question
// the template does not have (besides ReasonRequired, ReasonInvalid,
// ReasonMalformed and ReasonTooLarge).
const ReasonUnknown = "unknown"

// ReasonHidden is the reason of an AnswerError for an answer to a question
// that the other answers hide.
const ReasonHidden = "hidden"

// fieldAnswers names the answers as a whole in an AnswerError.
const fieldAnswers = "answers"

// AnswerError lists the questions whose answers are not valid. Field is a
// question name, or "answers" for the document as a whole.
type AnswerError struct{ Fields []FieldError }

// FieldError is one invalid answer.
type FieldError struct {
	Field  string
	Reason string
}

func (e *AnswerError) Error() string { return "invalid answers" }

func answerErr(field, reason string) *AnswerError {
	return &AnswerError{Fields: []FieldError{{Field: field, Reason: reason}}}
}

// Validate checks answers against the template and returns them in
// canonical form (compact, keys sorted): what was validated is what is
// stored. A draft may leave required questions open and lists short; a
// submission (draft false) must satisfy the whole schema.
func (t *Template) Validate(answers []byte, draft bool) (string, error) {
	if len(answers) > MaxAnswerBytes {
		return "", answerErr(fieldAnswers, ReasonTooLarge)
	}
	tree, err := parseTree(answers)
	if err != nil || tree.kind != kindObject {
		return "", answerErr(fieldAnswers, ReasonMalformed)
	}
	inst := tree.value()
	s := t.full
	if draft {
		s = t.draft
	}
	if err := s.Validate(inst); err != nil {
		var ve *jsonschema.ValidationError
		if !errors.As(err, &ve) {
			return "", err
		}
		return "", &AnswerError{Fields: fieldErrors(ve)}
	}
	if fe := t.checkText(tree); len(fe) > 0 {
		return "", &AnswerError{Fields: fe}
	}
	if fe := t.checkConditions(tree, draft); len(fe) > 0 {
		return "", &AnswerError{Fields: fe}
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(inst); err != nil {
		return "", err
	}
	return strings.TrimSuffix(b.String(), "\n"), nil
}

// checkConditions applies the conditions of the questions: an
// answer to a hidden question is refused, in a draft too, so no hidden
// answer is ever stored (nor proposed for the scope); a required
// conditional question that is shown must be answered on submission. The
// schema checked the types already, so the answers conditions read are
// well-formed.
func (t *Template) checkConditions(tree *node, draft bool) []FieldError {
	shown := t.shown(tree)
	var out []FieldError
	for _, q := range t.Questions {
		_, answered := tree.obj[q.Name]
		switch {
		case answered && !shown[q.Name]:
			out = append(out, FieldError{Field: q.Name, Reason: ReasonHidden})
		case !answered && !draft && q.Required && q.ShowIf != nil && shown[q.Name]:
			out = append(out, FieldError{Field: q.Name, Reason: ReasonRequired})
		}
	}
	return out
}

// checkText refuses characters that the rest of Pentmax refuses in text
// (control and bidirectional formatting characters), and line breaks in
// answers that are single lines. The schema checked the types already.
func (t *Template) checkText(tree *node) []FieldError {
	var out []FieldError
	for _, q := range t.Questions {
		v, ok := tree.obj[q.Name]
		if !ok {
			continue
		}
		var values []string
		switch v.kind {
		case kindString:
			values = []string{v.str}
		case kindArray:
			for _, e := range v.arr {
				values = append(values, e.str)
			}
		default:
			continue
		}
		for _, s := range values {
			if strings.ContainsFunc(s, validate.ForbiddenInText) ||
				(q.Kind != KindLongText && strings.ContainsAny(s, "\r\n")) {
				out = append(out, FieldError{Field: q.Name, Reason: ReasonInvalid})
				break
			}
		}
	}
	return out
}

// fieldErrors maps the leaves of a validation error to questions, without
// the values (they may be confidential).
func fieldErrors(ve *jsonschema.ValidationError) []FieldError {
	var out []FieldError
	add := func(field, reason string) {
		// An unknown key is the caller's text: echo only well-formed names.
		if !questionName.MatchString(field) {
			field = fieldAnswers
		}
		fe := FieldError{Field: field, Reason: reason}
		if !slices.Contains(out, fe) {
			out = append(out, fe)
		}
	}
	var walk func(e *jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		if len(e.Causes) > 0 {
			for _, c := range e.Causes {
				walk(c)
			}
			return
		}
		switch k := e.ErrorKind.(type) {
		case *kind.Required:
			if len(e.InstanceLocation) == 0 {
				for _, m := range k.Missing {
					add(m, ReasonRequired)
				}
				return
			}
		case *kind.AdditionalProperties:
			if len(e.InstanceLocation) == 0 {
				for _, p := range k.Properties {
					add(p, ReasonUnknown)
				}
				return
			}
		}
		if len(e.InstanceLocation) == 0 {
			add(fieldAnswers, ReasonInvalid)
			return
		}
		add(e.InstanceLocation[0], ReasonInvalid)
	}
	walk(ve)
	if len(out) == 0 {
		out = append(out, FieldError{Field: fieldAnswers, Reason: ReasonInvalid})
	}
	return out
}
