package questionnaire

import (
	"errors"

	"github.com/synt0x-lab/pentmax/internal/scope"
)

// Proposal is one line of a target list answer, parsed as the scope item
// the template proposes for it. The tester decides what becomes
// of it; nothing is added without that confirmation.
type Proposal struct {
	// Question is the name of the target list question, Line the 1-based
	// position of the answer in it.
	Question string
	Line     int
	// Input is the answer as the client wrote it.
	Input   string
	Type    scope.Type
	InScope bool
	// Value is the normalized target; empty when Reason says why the input
	// is not a target of the type.
	Value  string
	Reason string
	// Exists means the engagement's scope has this target already; Repeated
	// that an earlier proposal has the same target.
	Exists   bool
	Repeated bool
}

// Proposals parses the target list answers of answers (stored, canonical)
// in the order of the questions. existing is the engagement's current
// scope.
func (t *Template) Proposals(answers string, existing []scope.Item) ([]Proposal, error) {
	tree, err := parseTree([]byte(answers))
	if err != nil || tree.kind != kindObject {
		return nil, errors.New("stored answers are not a JSON object")
	}
	have := map[string]bool{}
	for _, it := range existing {
		if tg, err := scope.Parse(it.Type, it.Value, it.Ports); err == nil {
			have[string(tg.Key())] = true
		}
	}
	seen := map[string]bool{}
	var out []Proposal
	for _, q := range t.Questions {
		v, ok := tree.obj[q.Name]
		if q.Kind != KindTargets || !ok || v.kind != kindArray {
			continue
		}
		for i, e := range v.arr {
			p := Proposal{Question: q.Name, Line: i + 1, Input: e.str, Type: q.ScopeType, InScope: q.InScope}
			tg, err := scope.Parse(q.ScopeType, e.str, "")
			var fe *scope.FieldError
			switch {
			case errors.As(err, &fe):
				p.Reason = fe.Reason
			case err != nil:
				p.Reason = scope.ReasonInvalid
			default:
				p.Value = tg.Value
				k := string(tg.Key())
				p.Exists, p.Repeated = have[k], seen[k]
				seen[k] = true
			}
			out = append(out, p)
		}
	}
	return out, nil
}
