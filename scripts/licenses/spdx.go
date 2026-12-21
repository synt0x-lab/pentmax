package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// expr is a parsed SPDX license expression: a license (with an optional exception),
// or an AND / OR of expressions.
type expr struct {
	op   string // "", "AND", "OR"
	id   string // op "": the license, "X WITH Y" for an exception
	args []expr
}

// Limits keep a hostile or broken manifest from making the parser work hard.
const (
	maxSPDXLen   = 512
	maxSPDXDepth = 16
)

// parseSPDX parses an SPDX license expression as cargo and npm write it: AND, OR and
// WITH in any case, parentheses, and the legacy "/" of old Cargo.toml files as OR.
// WITH binds tighter than AND, AND tighter than OR.
func parseSPDX(s string) (expr, error) {
	if len(s) > maxSPDXLen {
		return expr{}, errors.New("expression too long")
	}
	p := &spdxParser{toks: tokenizeSPDX(s)}
	if len(p.toks) == 0 {
		return expr{}, errors.New("empty expression")
	}
	e, err := p.or(0)
	if err != nil {
		return expr{}, err
	}
	if p.pos != len(p.toks) {
		return expr{}, fmt.Errorf("unexpected %q", p.toks[p.pos])
	}
	return e, nil
}

func tokenizeSPDX(s string) []string {
	s = strings.NewReplacer("(", " ( ", ")", " ) ", "/", " OR ").Replace(s)
	return strings.Fields(s)
}

type spdxParser struct {
	toks []string
	pos  int
}

func (p *spdxParser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}

func (p *spdxParser) or(depth int) (expr, error) {
	return p.binary(depth, "OR", p.and)
}

func (p *spdxParser) and(depth int) (expr, error) {
	return p.binary(depth, "AND", p.term)
}

func (p *spdxParser) binary(depth int, op string, next func(int) (expr, error)) (expr, error) {
	first, err := next(depth)
	if err != nil {
		return expr{}, err
	}
	args := []expr{first}
	for strings.EqualFold(p.peek(), op) {
		p.pos++
		e, err := next(depth)
		if err != nil {
			return expr{}, err
		}
		args = append(args, e)
	}
	if len(args) == 1 {
		return first, nil
	}
	return expr{op: op, args: args}, nil
}

func (p *spdxParser) term(depth int) (expr, error) {
	if depth > maxSPDXDepth {
		return expr{}, errors.New("expression nested too deeply")
	}
	t := p.peek()
	switch {
	case t == "":
		return expr{}, errors.New("unexpected end")
	case t == "(":
		p.pos++
		e, err := p.or(depth + 1)
		if err != nil {
			return expr{}, err
		}
		if p.peek() != ")" {
			return expr{}, errors.New("missing )")
		}
		p.pos++
		return e, nil
	case t == ")" || isOperator(t):
		return expr{}, fmt.Errorf("unexpected %q", t)
	}
	p.pos++
	id := t
	if strings.EqualFold(p.peek(), "WITH") {
		p.pos++
		exc := p.peek()
		if exc == "" || exc == "(" || exc == ")" || isOperator(exc) {
			return expr{}, errors.New("WITH without an exception")
		}
		p.pos++
		id += " WITH " + exc
	}
	return expr{id: id}, nil
}

func isOperator(t string) bool {
	return strings.EqualFold(t, "AND") || strings.EqualFold(t, "OR") || strings.EqualFold(t, "WITH")
}

// choose returns licenses that satisfy the expression using only licenses for which
// ok is true: every part of an AND, the first satisfiable alternative of an OR.
func (e expr) choose(ok func(string) bool) ([]string, bool) {
	switch e.op {
	case "AND":
		var ids []string
		for _, a := range e.args {
			got, found := a.choose(ok)
			if !found {
				return nil, false
			}
			for _, id := range got {
				if !slices.Contains(ids, id) {
					ids = append(ids, id)
				}
			}
		}
		return ids, true
	case "OR":
		for _, a := range e.args {
			if got, found := a.choose(ok); found {
				return got, true
			}
		}
		return nil, false
	default:
		if ok(e.id) {
			return []string{e.id}, true
		}
		return nil, false
	}
}
