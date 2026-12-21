// Package checklist manages methodology checklists:
// organization-wide templates of sections and items, and runs that copy a
// template's items into an engagement for the team to work through.
//
// Invariants enforced here, not in the callers:
//   - Templates are organization-wide like the finding library: they take
//     no query scope, every internal user may read and change them, the
//     route policies decide who may delete one (admins).
//   - A template is validated and stored as a whole (Content). A run copies
//     its items with their parsed guidance, so a later change or deletion
//     of the template never changes a run.
//   - Runs, items and links are read through the internal query scope and
//     changed only after the engagement was locked through it.
//     A purged engagement is not found.
//   - An item with status finding names at least one finding of its own
//     engagement; other statuses name none.
//   - Every change is audited in its transaction, with IDs,
//     statuses and counts, never names, notes or guidance.
//   - Built-in templates are built from pinned OWASP sources at
//     every start; they have no creator, cannot be changed or deleted
//     (ErrBuiltin, and the queries exclude them), and can be copied.
package checklist

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// Limits (the API spec states the same).
const (
	MaxTemplates      = 500
	MaxNameLength     = 200
	MaxDescription    = 2000
	MaxSections       = 50
	MaxItems          = 500
	MaxSectionTitle   = 200
	MaxItemTitle      = 300
	MaxRefLength      = 64
	MaxGuidance       = 4000
	MaxRuns           = 20
	MaxNote           = 2000
	MaxLinkedFindings = 20
)

// Field error reasons are those of findings.
const (
	ReasonRequired = findings.ReasonRequired
	ReasonInvalid  = findings.ReasonInvalid
	ReasonTooLong  = findings.ReasonTooLong
	ReasonTooMany  = findings.ReasonTooMany
	ReasonDupe     = findings.ReasonDuplicate
	// ReasonNotAllowed refuses findings for a status other than finding.
	ReasonNotAllowed = "not_allowed"
	// ReasonUnknownFinding names a finding that is not one of the
	// engagement's.
	ReasonUnknownFinding = "unknown_finding"
	// ReasonUnknownEvidence refuses guidance that references evidence: a
	// checklist has none.
	ReasonUnknownEvidence = findings.ReasonUnknownEvidence
)

// FieldError rejects an input field.
type FieldError = findings.FieldError

// Item is one check of a template.
type Item struct {
	Title string `json:"title"`
	// Ref is an optional reference code of the methodology.
	Ref string `json:"ref,omitempty"`
	// Guidance is optional Markdown.
	Guidance string `json:"guidance,omitempty"`
}

// Section groups items under a title.
type Section struct {
	Title string `json:"title"`
	Items []Item `json:"items"`
}

// Content is the sections of a template in order.
type Content struct {
	Sections []Section `json:"sections"`
}

// ItemCount returns the number of items.
func (c Content) ItemCount() int {
	n := 0
	for _, s := range c.Sections {
		n += len(s.Items)
	}
	return n
}

// TemplateInput is a template as it is created or replaced.
type TemplateInput struct {
	Name        string
	Description string
	Content     Content
}

// normalize checks and trims a template; field names follow the API
// (sections[i].items[j].title).
func normalize(in TemplateInput) (TemplateInput, error) {
	var out TemplateInput
	var ok bool
	if out.Name, ok = validate.Line(in.Name, 1, MaxNameLength); !ok {
		return out, &FieldError{Field: "name", Reason: lineReason(in.Name, MaxNameLength)}
	}
	if out.Description, ok = validate.Text(in.Description, MaxDescription); !ok {
		return out, &FieldError{Field: "description", Reason: textReason(in.Description, MaxDescription)}
	}
	switch n := len(in.Content.Sections); {
	case n == 0:
		return out, &FieldError{Field: "sections", Reason: ReasonRequired}
	case n > MaxSections:
		return out, &FieldError{Field: "sections", Reason: ReasonTooMany}
	}
	if in.Content.ItemCount() > MaxItems {
		return out, &FieldError{Field: "sections", Reason: ReasonTooMany}
	}
	out.Content.Sections = make([]Section, 0, len(in.Content.Sections))
	for i, s := range in.Content.Sections {
		f := "sections[" + strconv.Itoa(i) + "]"
		title, ok := validate.Line(s.Title, 1, MaxSectionTitle)
		if !ok {
			return out, &FieldError{Field: f + ".title", Reason: lineReason(s.Title, MaxSectionTitle)}
		}
		if len(s.Items) == 0 {
			return out, &FieldError{Field: f + ".items", Reason: ReasonRequired}
		}
		sec := Section{Title: title, Items: make([]Item, 0, len(s.Items))}
		for j, it := range s.Items {
			g := f + ".items[" + strconv.Itoa(j) + "]"
			var item Item
			if item.Title, ok = validate.Line(it.Title, 1, MaxItemTitle); !ok {
				return out, &FieldError{Field: g + ".title", Reason: lineReason(it.Title, MaxItemTitle)}
			}
			if item.Ref, ok = validate.Line(it.Ref, 0, MaxRefLength); !ok {
				return out, &FieldError{Field: g + ".ref", Reason: lineReason(it.Ref, MaxRefLength)}
			}
			if item.Guidance, ok = validate.Markdown(it.Guidance, MaxGuidance); !ok {
				reason := ReasonInvalid
				if validate.MarkdownLength(it.Guidance) > MaxGuidance {
					reason = ReasonTooLong
				}
				return out, &FieldError{Field: g + ".guidance", Reason: reason}
			}
			sec.Items = append(sec.Items, item)
		}
		out.Content.Sections = append(out.Content.Sections, sec)
	}
	return out, nil
}

// parsedGuidance is the document tree of every item's guidance, in order.
type parsedGuidance [][]byte

// parseGuidance parses the guidance of every item on behalf of user (one
// parse per user at a time, markdown.ParseFor) and refuses evidence
// references.
func parseGuidance(ctx context.Context, user string, c Content) (parsedGuidance, error) {
	out := make(parsedGuidance, 0, c.ItemCount())
	for i, s := range c.Sections {
		for j, it := range s.Items {
			doc, err := renderGuidance(ctx, user, it.Guidance)
			if err != nil {
				var fe *FieldError
				if errors.As(err, &fe) {
					fe.Field = "sections[" + strconv.Itoa(i) + "].items[" + strconv.Itoa(j) + "].guidance"
				}
				return nil, err
			}
			out = append(out, doc)
		}
	}
	return out, nil
}

// renderGuidance returns the JSON document tree of one guidance text.
func renderGuidance(ctx context.Context, user, src string) ([]byte, error) {
	n, err := markdown.ParseFor(ctx, user, src)
	if err != nil {
		return nil, err
	}
	if len(markdown.EvidenceRefs(n)) > 0 {
		return nil, &FieldError{Field: "guidance", Reason: ReasonUnknownEvidence}
	}
	return json.Marshal(n)
}

// decodeContent reads a stored template's content.
func decodeContent(s string) (Content, error) {
	var c Content
	d := json.NewDecoder(bytes.NewReader([]byte(s)))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return Content{}, err
	}
	return c, nil
}

func lineReason(s string, maxLen int) string {
	if strings.TrimSpace(s) == "" {
		return ReasonRequired
	}
	if utf8.RuneCountInString(s) > maxLen {
		return ReasonTooLong
	}
	return ReasonInvalid
}

func textReason(s string, maxLen int) string {
	if utf8.ValidString(s) && utf8.RuneCountInString(s) > maxLen {
		return ReasonTooLong
	}
	return ReasonInvalid
}
