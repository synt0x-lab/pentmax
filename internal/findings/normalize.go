package findings

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/synt0x-lab/pentmax/internal/cvss"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/scope"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// normalized is a validated Input with its parsed assets and rendered
// document trees.
type normalized struct {
	title    string
	severity Severity
	// cvss is the scored vector, nil without one.
	cvss           *cvss.Score
	source         Source
	severityReason string
	// cwe is Input.CWE, not checked yet: SettleCWE needs the stored one.
	cwe *int

	description, impact, recommendation, references string
	docs                                            json.RawMessage
	assets                                          []scope.Target
	acknowledge                                     []string
	reason                                          string
	// refs are the evidence numbers each Markdown field references.
	refs []fieldRefs
	// translationNeeded is Input.TranslationNeeded.
	translationNeeded *bool
}

// fieldRefs are the evidence numbers referenced in one Markdown field.
type fieldRefs struct {
	field   string
	numbers []int
}

// ParseSeverity returns the severity named s.
func ParseSeverity(s string) (Severity, bool) {
	for _, v := range Severities {
		if string(v) == s {
			return v, true
		}
	}
	return "", false
}

// normalize validates in and parses its Markdown on behalf of user (one
// parse per user at a time, markdown.ParseFor).
func normalize(ctx context.Context, user id.ID, in Input) (normalized, error) {
	var v normalized
	var ok bool
	if v.title, ok = validate.Line(in.Title, 1, MaxTitle); !ok {
		return v, fieldErr("title", lineReason(in.Title, MaxTitle))
	}
	if err := v.setSeverity(in); err != nil {
		return v, err
	}
	if err := v.setMarkdown(in); err != nil {
		return v, err
	}
	if len(in.Assets) > MaxAssets {
		return v, fieldErr("assets", ReasonTooMany)
	}
	seen := make(map[string]bool, len(in.Assets))
	for i, a := range in.Assets {
		prefix := "assets[" + strconv.Itoa(i) + "]."
		typ, ok := scope.ParseType(a.Type)
		if !ok {
			return v, fieldErr(prefix+"type", scope.ReasonUnknownType)
		}
		t, err := scope.Parse(typ, a.Value, a.Ports)
		if err != nil {
			var fe *scope.FieldError
			if !errors.As(err, &fe) {
				return v, err
			}
			return v, fieldErr(prefix+fe.Field, fe.Reason)
		}
		k := string(t.Key())
		if seen[k] {
			return v, fieldErr(prefix+"value", ReasonDuplicate)
		}
		seen[k] = true
		v.assets = append(v.assets, t)
	}
	reason, ok := validate.Text(in.Reason, lifecycle.MaxReason)
	if !ok {
		return v, fieldErr("reason", ReasonInvalid)
	}
	v.reason, v.acknowledge, v.translationNeeded, v.cwe = reason, in.Acknowledge, in.TranslationNeeded, in.CWE
	if err := v.render(ctx, user); err != nil {
		return v, err
	}
	return v, nil
}

// TextInput is the text of a finding: what a library translation holds.
type TextInput struct {
	Title, Description, Impact, Recommendation, References string
}

// Text is validated, normalized text with the document trees of its
// Markdown fields.
type Text struct {
	Title, Description, Impact, Recommendation, References string
	Docs                                                   json.RawMessage
}

// NormalizeText validates text for a library translation with the rules of
// findings and parses its Markdown on behalf of user. A template
// has no evidence, so an evidence reference is refused.
func NormalizeText(ctx context.Context, user id.ID, in TextInput) (Text, error) {
	var v normalized
	var ok bool
	if v.title, ok = validate.Line(in.Title, 1, MaxTitle); !ok {
		return Text{}, fieldErr("title", lineReason(in.Title, MaxTitle))
	}
	if err := v.setMarkdown(Input{
		Description: in.Description, Impact: in.Impact, Recommendation: in.Recommendation, References: in.References,
	}); err != nil {
		return Text{}, err
	}
	if err := v.render(ctx, user); err != nil {
		return Text{}, err
	}
	if err := v.checkRefs(nil); err != nil {
		return Text{}, err
	}
	return Text{
		Title: v.title, Description: v.description, Impact: v.impact, Recommendation: v.recommendation,
		References: v.references, Docs: v.docs,
	}, nil
}

// setMarkdown validates and normalizes the four Markdown fields.
func (v *normalized) setMarkdown(in Input) error {
	for _, f := range []struct {
		name string
		src  string
		dst  *string
	}{
		{"description", in.Description, &v.description},
		{"impact", in.Impact, &v.impact},
		{"recommendation", in.Recommendation, &v.recommendation},
		{"references", in.References, &v.references},
	} {
		s, ok := validate.Markdown(f.src, MaxMarkdown)
		if !ok {
			reason := ReasonInvalid
			if utf8.ValidString(f.src) && validate.MarkdownLength(f.src) > MaxMarkdown {
				reason = ReasonTooLong
			}
			return fieldErr(f.name, reason)
		}
		*f.dst = s
	}
	return nil
}

// render parses the Markdown fields on behalf of user into v.docs and
// collects their evidence references.
func (v *normalized) render(ctx context.Context, user id.ID) error {
	d, err := render(ctx, user, v.description, v.impact, v.recommendation, v.references)
	if err != nil {
		return err
	}
	if v.docs, err = json.Marshal(d); err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		doc  markdown.Node
	}{
		{"description", d.Description}, {"impact", d.Impact}, {"recommendation", d.Recommendation}, {"references", d.References},
	} {
		if nums := markdown.EvidenceRefs(f.doc); len(nums) > 0 {
			v.refs = append(v.refs, fieldRefs{field: f.name, numbers: nums})
		}
	}
	return nil
}

// checkRefs fails with a field error for the first field that references
// evidence the finding does not have.
func (v normalized) checkRefs(have []uint32) error {
	for _, f := range v.refs {
		for _, n := range f.numbers {
			if !slices.Contains(have, uint32(n)) { //nolint:gosec // G115: 1..markdown.MaxEvidenceNumber.
				return fieldErr(f.field, ReasonUnknownEvidence)
			}
		}
	}
	return nil
}

// setSeverity scores the CVSS vector and settles the severity:
//
//   - no vector: the severity is required and set by hand;
//   - a vector and no severity, or the severity its score rates: the
//     severity is derived from the score;
//   - a vector and a different severity: a flagged override, which needs a
//     reason.
//
// A reason is refused where there is nothing to justify, so a stale one
// cannot stay attached to a finding that is no longer overridden.
func (v *normalized) setSeverity(in Input) error {
	if vector := strings.TrimSpace(in.CVSS); vector != "" {
		s, err := cvss.Parse(vector)
		if err != nil {
			var e *cvss.Error
			if !errors.As(err, &e) {
				return err
			}
			return fieldErr("cvss", e.Reason)
		}
		v.cvss = &s
	}
	reason, ok := validate.Text(in.SeverityReason, MaxSeverityReason)
	if !ok {
		reason := ReasonInvalid
		if utf8.ValidString(in.SeverityReason) && utf8.RuneCountInString(strings.TrimSpace(in.SeverityReason)) > MaxSeverityReason {
			reason = ReasonTooLong
		}
		return fieldErr("severity_reason", reason)
	}
	if v.cvss == nil {
		if in.Severity == "" {
			return fieldErr("severity", ReasonRequired)
		}
		if v.severity, ok = ParseSeverity(in.Severity); !ok {
			return fieldErr("severity", ReasonUnknownSeverity)
		}
		v.source = SourceManual
	} else {
		derived := SeverityOf(v.cvss.Rating)
		v.severity, v.source = derived, SourceCVSS
		if in.Severity != "" {
			sev, ok := ParseSeverity(in.Severity)
			if !ok {
				return fieldErr("severity", ReasonUnknownSeverity)
			}
			if sev != derived {
				v.severity, v.source = sev, SourceManual
			}
		}
	}
	overridden := v.source == SourceManual && v.cvss != nil
	switch {
	case overridden && reason == "":
		return fieldErr("severity_reason", ReasonRequired)
	case !overridden && reason != "":
		return fieldErr("severity_reason", ReasonNotApplicable)
	}
	v.severityReason = reason
	return nil
}

// render parses the four Markdown fields on behalf of user.
func render(ctx context.Context, user id.ID, description, impact, recommendation, references string) (Docs, error) {
	var d Docs
	for _, f := range []struct {
		src string
		dst *markdown.Node
	}{
		{description, &d.Description},
		{impact, &d.Impact},
		{recommendation, &d.Recommendation},
		{references, &d.References},
	} {
		n, err := markdown.ParseFor(ctx, user.String(), f.src)
		if err != nil {
			return Docs{}, err
		}
		*f.dst = n
	}
	return d, nil
}

func lineReason(s string, maxLen int) string {
	t := strings.TrimSpace(s)
	switch {
	case t == "":
		return ReasonRequired
	case len([]rune(t)) > maxLen:
		return ReasonTooLong
	default:
		return ReasonInvalid
	}
}
