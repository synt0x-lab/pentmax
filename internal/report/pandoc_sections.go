package report

import (
	"regexp"
	"slices"
	"strings"
)

// The declared DOCX sections in the layout.

// mark records where a position of the built-in layout is in its body.
func (l *layout) mark(position string, at int) {
	if l.marks == nil {
		l.marks = map[string]int{}
	}
	l.marks[position] = at
}

// blankLines separate the paragraphs of a section's text.
var blankLines = regexp.MustCompile(`\n[ \t]*\n`)

// withSections inserts the declared sections into body at their positions.
// Exactly one of d and rd is set (the kind of the data). Without
// declarations body is returned as it is.
func (l *layout) withSections(secs []DOCXSection, kind string, body []pd, d *Data, rd *RetestData) []pd {
	if len(secs) == 0 {
		return body
	}
	at := map[string]int{"start": 0, "end": len(body)}
	for k, v := range l.marks {
		at[k] = v
	}
	out := make([]pd, 0, len(body))
	prev := 0
	for _, pos := range sectionPositions[kind] {
		i := slices.IndexFunc(secs, func(s DOCXSection) bool { return s.Position == pos })
		if i < 0 {
			continue
		}
		n, ok := at[pos]
		if !ok || n < prev || n > len(body) {
			l.fail("no place for the section at " + pos)
			return body
		}
		out = append(out, body[prev:n]...)
		out = append(out, l.section(&secs[i], d, rd)...)
		prev = n
	}
	return append(out, body[prev:]...)
}

// section draws one declared section: its heading and its content, or the
// empty message; nothing when the content is empty and there is no empty
// message.
func (l *layout) section(s *DOCXSection, d *Data, rd *RetestData) []pd {
	content := l.sectionContent(s, d, rd)
	if len(content) == 0 {
		if s.Empty == "" {
			return nil
		}
		content = []pd{para(l.tx(s.Empty)...)}
	}
	return append([]pd{header(1, l.tx(s.Title))}, content...)
}

func (l *layout) sectionContent(s *DOCXSection, d *Data, rd *RetestData) []pd {
	var e Engagement
	if d != nil {
		e = d.Engagement
	} else if rd != nil {
		e = rd.Engagement
	}
	text := func(v string) []pd {
		if strings.TrimSpace(v) == "" {
			return nil
		}
		return []pd{para(str(v)...)}
	}
	switch {
	case s.Text != "":
		var out []pd
		for _, chunk := range blankLines.Split(l.t(s.Text), -1) {
			out = append(out, text(chunk)...)
		}
		return out
	case s.Data == "engagement.name":
		return text(e.Name)
	case s.Data == "engagement.client.name":
		return text(e.Client.Name)
	case s.Data == "engagement.owner.name":
		return text(e.Owner.Name)
	case s.Data == "management_summary" && d != nil:
		return l.blocks(d.ManagementSummary, nil)
	case s.Findings != nil && d != nil:
		var fs []Finding
		for _, f := range d.Findings {
			if (len(s.Findings.Severity) == 0 || slices.Contains(s.Findings.Severity, f.Severity)) &&
				(len(s.Findings.Status) == 0 || slices.Contains(s.Findings.Status, f.Status)) {
				fs = append(fs, f)
			}
		}
		if len(fs) == 0 {
			return nil
		}
		if s.Findings.Mode != ModeDetails {
			return []pd{l.findingsTable(fs)}
		}
		var out []pd
		for i := range fs {
			out = append(out, l.finding(&fs[i])...)
		}
		return out
	case s.Scope != nil && d != nil:
		var items []ScopeItem
		for _, it := range d.Scope {
			if s.Scope.InScope == nil || *s.Scope.InScope == it.InScope {
				items = append(items, it)
			}
		}
		if len(items) == 0 {
			return nil
		}
		return []pd{l.scopeTable(items)}
	case s.Results != nil && rd != nil:
		var rs []Result
		for _, r := range rd.Results {
			if len(s.Results.Result) == 0 || slices.Contains(s.Results.Result, r.Result) {
				rs = append(rs, r)
			}
		}
		if len(rs) == 0 {
			return nil
		}
		return []pd{l.resultsTable(rs)}
	default:
		l.fail("a section without a content source for this kind")
		return nil
	}
}
