package report

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/render"
)

// DOCX output. pentmax builds the Pandoc document itself, from
// the same snapshot as the PDF: Pandoc's JSON form of its AST, with every
// value of the data as Str nodes (text) and never as markup. Raw nodes are
// never written (the renderer refuses them too). Evidence images travel as
// data URIs, because Pandoc runs under --sandbox and reads no other file.
//
// The structure is fixed here, one layout per kind; a template contributes
// its catalog (the texts) and an optional reference document (the styles).
// Keys the template's catalog lacks come from the built-in template of the
// same kind and are reported as fallbacks.

// ReferenceDOCXPath is where a template keeps its reference document.
const ReferenceDOCXPath = "docx/" + render.ReferenceDOCX

// pandocAPIVersion is the version of Pandoc's document model the JSON is
// written for (Pandoc 3.14).
var pandocAPIVersion = []int{1, 23, 1, 2}

// Styles a reference document may define to style what pentmax marks:
// severity and result badges are spans with a character style
// ("Pentmax Severity Critical" …, "Pentmax Result Resolved" …), table
// labels "Pentmax Label", the cover's facts and notes, and the table of
// contents (the built-in reference document, internal/templates/
// refdocx, defines them all). Pandoc creates a paragraph or character style
// the reference document does not have, so a template without them still
// renders.
const (
	styleSeverity      = "Pentmax Severity "
	styleResult        = "Pentmax Result "
	styleLabel         = "Pentmax Label"
	styleCaption       = "Image Caption"
	styleCoverTable    = "Pentmax Cover Table"
	styleCoverFacts    = "Pentmax Cover Facts"
	styleNotice        = "Pentmax Notice"
	styleContentsTitle = "Pentmax Contents Title"
	styleTOC           = "Pentmax TOC " // + level
)

// contentsDepth is the deepest heading level the table of contents lists,
// as in the PDF templates' outline.
const contentsDepth = 2

// pd is a Pandoc AST element: {"t": type, "c": content}.
type pd struct {
	T string `json:"t"`
	C any    `json:"c,omitempty"`
}

// attr is an empty Pandoc attribute (identifier, classes, key-value pairs).
func attr() []any { return []any{"", []string{}, [][2]string{}} }

func styled(style string) []any { return []any{"", []string{}, [][2]string{{"custom-style", style}}} }

// str turns text into Str and Space inlines; a line break in the text
// becomes a space, as in the PDF.
func str(s string) []pd {
	words := strings.Fields(strings.ReplaceAll(s, "\n", " "))
	out := make([]pd, 0, 2*len(words))
	for i, w := range words {
		if i > 0 {
			out = append(out, pd{T: "Space"})
		}
		out = append(out, pd{T: "Str", C: w})
	}
	return out
}

func para(in ...pd) pd             { return pd{T: "Para", C: in} }
func header(level int, in []pd) pd { return pd{T: "Header", C: []any{level, attr(), in}} }
func strong(in ...pd) pd           { return pd{T: "Strong", C: in} }
func emph(in ...pd) pd             { return pd{T: "Emph", C: in} }
func span(style string, in ...pd) pd {
	return pd{T: "Span", C: []any{styled(style), in}}
}
func bullets(items [][]pd) pd { return pd{T: "BulletList", C: items} }

// div gives its paragraphs a paragraph style.
func div(style string, blocks ...pd) pd { return pd{T: "Div", C: []any{styled(style), blocks}} }

func join(parts ...[]pd) []pd {
	var out []pd
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// cell is a table cell with blocks.
func cell(blocks ...pd) []any { return []any{attr(), pd{T: "AlignDefault"}, 1, 1, blocks} }

// table returns a Pandoc table: the head row (none when head is nil) and
// the body rows, each a list of cells.
func table(cols int, head [][]pd, rows [][][]pd) pd { return styledTable(attr(), cols, head, rows) }

// styledTable is a table with the attribute a (a table style).
func styledTable(a []any, cols int, head [][]pd, rows [][][]pd) pd {
	specs := make([]any, cols)
	for i := range specs {
		specs[i] = []any{pd{T: "AlignDefault"}, pd{T: "ColWidthDefault"}}
	}
	row := func(cells [][]pd) []any {
		cs := make([]any, 0, cols)
		for _, c := range cells {
			cs = append(cs, cell(c...))
		}
		for len(cs) < cols {
			cs = append(cs, cell())
		}
		return []any{attr(), cs}
	}
	var headRows []any
	if head != nil {
		headRows = append(headRows, row(head))
	}
	bodyRows := make([]any, 0, len(rows))
	for _, r := range rows {
		bodyRows = append(bodyRows, row(r))
	}
	if headRows == nil {
		headRows = []any{}
	}
	return pd{T: "Table", C: []any{
		a,
		[]any{nil, []any{}},
		specs,
		[]any{attr(), headRows},
		[]any{[]any{attr(), 0, []any{}, bodyRows}},
		[]any{attr(), []any{}},
	}}
}

// layout builds the document: it resolves texts and turns trees and
// evidence into Pandoc elements.
type layout struct {
	msgs     map[string]string
	fallback map[string]string
	// used are the keys taken from the fallback catalog.
	used   map[string]bool
	images map[string][]byte
	// marks are the positions of declared sections in the body.
	marks map[string]int
	err   error
}

// t returns the message key with its {name} placeholders replaced in one
// pass, like the Typst library's t: an argument that contains "{x}" stays
// text. A key neither catalog has fails the layout.
func (l *layout) t(key string, args ...any) string {
	msg, ok := l.msgs[key]
	if !ok {
		if msg, ok = l.fallback[key]; ok {
			l.used[key] = true
		}
	}
	if !ok {
		if l.err == nil {
			l.err = &TemplateError{Detail: fmt.Sprintf("no message %q for the DOCX output", key)}
		}
		return key
	}
	named := map[string]string{}
	for i := 0; i+1 < len(args); i += 2 {
		named[fmt.Sprint(args[i])] = fmt.Sprint(args[i+1])
	}
	return placeholderPattern.ReplaceAllStringFunc(msg, func(m string) string {
		name := m[1 : len(m)-1]
		v, ok := named[name]
		if !ok && l.err == nil {
			l.err = &TemplateError{Detail: fmt.Sprintf("the message %q needs the argument %q", key, name)}
		}
		return v
	})
}

func (l *layout) tx(key string, args ...any) []pd { return str(l.t(key, args...)) }

func (l *layout) plural(base string, n int) string {
	if n == 1 {
		return l.t(base+".one", "count", n)
	}
	return l.t(base+".other", "count", n)
}

func pad(n int) string {
	if n < 10 {
		return "0" + strconv.Itoa(n)
	}
	return strconv.Itoa(n)
}

func (l *layout) dateArgs(d Time) []any {
	u := d.UTC()
	return []any{
		"day", u.Day(), "month", int(u.Month()), "month_name", l.t("pentmax.month." + strconv.Itoa(int(u.Month()))),
		"year", u.Year(), "hour", pad(u.Hour()), "minute", pad(u.Minute()),
	}
}

func (l *layout) date(d Time) string     { return l.t("pentmax.date", l.dateArgs(d)...) }
func (l *layout) datetime(d Time) string { return l.t("pentmax.datetime", l.dateArgs(d)...) }
func (l *layout) decimal(s string) string {
	return strings.ReplaceAll(s, ".", l.t("pentmax.decimal_separator"))
}

func (l *layout) label(key string) []pd { return []pd{span(styleLabel, strong(l.tx(key)...))} }

func (l *layout) severity(sev string) []pd {
	return []pd{span(styleSeverity+titleCase(sev), strong(l.tx("severity."+sev)...))}
}

func titleCase(s string) string {
	parts := strings.Split(s, "_")
	for i, p := range parts {
		if p != "" {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, " ")
}

// langPattern admits the fence languages Pandoc may highlight; anything
// else is shown without highlighting.
var langPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9+#_-]{0,19}$`)

// blocks turns a document tree into blocks. ev resolves evidence references
// (nil: the reference's placeholder text).
func (l *layout) blocks(n markdown.Node, ev func(markdown.Node) []pd) []pd {
	var out []pd
	for _, c := range n.Children {
		out = append(out, l.block(c, ev)...)
	}
	return out
}

func (l *layout) block(n markdown.Node, ev func(markdown.Node) []pd) []pd {
	switch n.Type {
	case markdown.TypeParagraph:
		return []pd{para(l.inlines(n.Children, ev)...)}
	case markdown.TypeHeading:
		// Not a document heading: finding text must not reach the
		// navigation, as in the PDF.
		return []pd{para(strong(l.inlines(n.Children, ev)...))}
	case markdown.TypeBlockquote:
		return []pd{{T: "BlockQuote", C: l.blocks(n, ev)}}
	case markdown.TypeList:
		items := make([][]pd, 0, len(n.Children))
		for _, it := range n.Children {
			items = append(items, l.item(it, ev))
		}
		if n.Ordered {
			start := 1
			if n.Start != nil {
				start = *n.Start
			}
			return []pd{{T: "OrderedList", C: []any{[]any{start, pd{T: "Decimal"}, pd{T: "Period"}}, items}}}
		}
		return []pd{bullets(items)}
	case markdown.TypeCodeBlock:
		a := attr()
		if langPattern.MatchString(n.Lang) {
			a = []any{"", []string{n.Lang}, [][2]string{}}
		}
		return []pd{{T: "CodeBlock", C: []any{a, strings.TrimRight(n.Text, "\n")}}}
	case markdown.TypeThematicBreak:
		return []pd{{T: "HorizontalRule"}}
	case markdown.TypeTable:
		return []pd{l.mdTable(n, ev)}
	case markdown.TypeListItem, markdown.TypeTableRow, markdown.TypeTableCell:
		l.fail(n.Type + " outside its parent")
		return nil
	default:
		// Inline content at block level (not produced by the parser).
		return []pd{para(l.inlines([]markdown.Node{n}, ev)...)}
	}
}

func (l *layout) item(n markdown.Node, ev func(markdown.Node) []pd) []pd {
	var out []pd
	var inline []markdown.Node
	flush := func() {
		if len(inline) > 0 {
			out = append(out, pd{T: "Plain", C: l.inlines(inline, ev)})
			inline = nil
		}
	}
	for _, c := range n.Children {
		switch c.Type {
		case markdown.TypeParagraph, markdown.TypeHeading, markdown.TypeBlockquote, markdown.TypeList,
			markdown.TypeCodeBlock, markdown.TypeThematicBreak, markdown.TypeTable:
			flush()
			out = append(out, l.block(c, ev)...)
		default:
			inline = append(inline, c)
		}
	}
	flush()
	if len(out) == 0 {
		out = []pd{{T: "Plain", C: []pd{}}}
	}
	return out
}

func (l *layout) mdTable(n markdown.Node, ev func(markdown.Node) []pd) pd {
	cols := 1
	for _, r := range n.Children {
		cols = max(cols, len(r.Children))
	}
	cells := func(r markdown.Node) [][]pd {
		out := make([][]pd, 0, len(r.Children))
		for _, c := range r.Children {
			out = append(out, []pd{{T: "Plain", C: l.inlines(c.Children, ev)}})
		}
		return out
	}
	var head [][]pd
	var rows [][][]pd
	for _, r := range n.Children {
		if r.Header && head == nil {
			head = cells(r)
			continue
		}
		rows = append(rows, cells(r))
	}
	return table(cols, head, rows)
}

func (l *layout) inlines(ns []markdown.Node, ev func(markdown.Node) []pd) []pd {
	var out []pd
	for _, n := range ns {
		out = append(out, l.inline(n, ev)...)
	}
	return out
}

func (l *layout) inline(n markdown.Node, ev func(markdown.Node) []pd) []pd {
	switch n.Type {
	case markdown.TypeText:
		// Keep the spaces at the edges: text nodes are split around marks.
		s := strings.ReplaceAll(n.Text, "\n", " ")
		out := str(s)
		if s != "" && s[0] == ' ' {
			out = append([]pd{{T: "Space"}}, out...)
		}
		if len(s) > 1 && s[len(s)-1] == ' ' {
			out = append(out, pd{T: "Space"})
		}
		return out
	case markdown.TypeEmphasis:
		return []pd{emph(l.inlines(n.Children, ev)...)}
	case markdown.TypeStrong:
		return []pd{strong(l.inlines(n.Children, ev)...)}
	case markdown.TypeStrikethrough:
		return []pd{{T: "Strikeout", C: l.inlines(n.Children, ev)}}
	case markdown.TypeCode:
		return []pd{{T: "Code", C: []any{attr(), n.Text}}}
	case markdown.TypeLink:
		in := l.inlines(n.Children, ev)
		href, ok := markdown.SafeHref(n.Href)
		if !ok { // never stored, but never a link either
			return in
		}
		out := []pd{{T: "Link", C: []any{attr(), in, []string{href, ""}}}}
		// On paper the destination is invisible: show it unless the text
		// is it, as in the PDF.
		shown := plainText(n)
		if shown != href && shown != strings.TrimPrefix(href, "mailto:") {
			out = append(out, pd{T: "Space"}, pd{T: "Str", C: "(" + href + ")"})
		}
		return out
	case markdown.TypeBreak:
		return []pd{{T: "LineBreak"}}
	case markdown.TypeTask:
		if n.Checked {
			return []pd{{T: "Str", C: "[x]"}, {T: "Space"}}
		}
		return []pd{{T: "Str", C: "[ ]"}, {T: "Space"}}
	case markdown.TypeEvidence:
		if ev == nil {
			return l.tx("pentmax.evidence.reference", "number", n.Number, "text", n.Text)
		}
		return ev(n)
	default:
		l.fail("unknown node type " + strconv.Quote(n.Type))
		return nil
	}
}

func (l *layout) fail(detail string) {
	if l.err == nil {
		l.err = fmt.Errorf("report: DOCX layout: %s", detail)
	}
}

// plainText is the text of a node and its children.
func plainText(n markdown.Node) string {
	var b strings.Builder
	var walk func(markdown.Node)
	walk = func(n markdown.Node) {
		b.WriteString(n.Text)
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(n)
	return b.String()
}

// image is the inline image of a piece of evidence, as a data URI.
func (l *layout) image(e Evidence) []pd {
	if e.Image == nil {
		return l.tx("pentmax.evidence.missing", "number", e.Number, "file", e.FileName,
			"reason", l.t("pentmax.evidence.reason."+e.Missing))
	}
	content, ok := l.images[e.Image.Path]
	if !ok {
		l.fail("no image " + strconv.Quote(e.Image.Path))
		return nil
	}
	mime := "image/png"
	if e.Image.Format == "jpg" {
		mime = "image/jpeg"
	}
	alt := str(e.Caption)
	if len(alt) == 0 {
		alt = str(e.FileName)
	}
	uri := "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(content)
	return []pd{{T: "Image", C: []any{attr(), alt, []string{uri, ""}}}}
}

// figure is a piece of evidence as blocks: its image (or why there is
// none) and its caption.
func (l *layout) figure(e Evidence) []pd {
	out := []pd{para(l.image(e)...)}
	if e.Caption != "" {
		out = append(out, pd{T: "Div", C: []any{styled(styleCaption), []pd{para(str(e.Caption)...)}}})
	}
	return out
}

// evidenceOf resolves references to the evidence of a finding or result:
// the image inline, the caption after it.
func (l *layout) evidenceOf(evidence []Evidence) func(markdown.Node) []pd {
	return func(n markdown.Node) []pd {
		for _, e := range evidence {
			if e.Number == n.Number {
				out := l.image(e)
				if e.Caption != "" {
					out = append(out, pd{T: "LineBreak"}, emph(str(e.Caption)...))
				}
				return out
			}
		}
		return l.tx("pentmax.evidence.reference", "number", n.Number, "text", n.Text)
	}
}

// rest returns the evidence the trees do not show already.
func rest(evidence []Evidence, trees ...markdown.Node) []Evidence {
	var shown []int
	for _, t := range trees {
		shown = append(shown, markdown.EvidenceRefs(t)...)
	}
	var out []Evidence
	for _, e := range evidence {
		if !slices.Contains(shown, e.Number) {
			out = append(out, e)
		}
	}
	return out
}

func nonEmpty(n markdown.Node) bool { return len(n.Children) > 0 }

// contents returns the table of contents of body: a title in
// its own style, which starts a new page and so ends the cover, then one
// entry per heading down to contentsDepth, each a link to its heading.
// Pandoc turns a heading's identifier into a bookmark and the link into
// one to that bookmark. The identifiers are numbered here ("toc-1" …), so
// no report text ever becomes one; and the entries carry no page numbers,
// since only a TOC field would know them and Word asks to update fields
// when it opens a document that has one.
func (l *layout) contents(titleKey string, body []pd) []pd {
	out := []pd{div(styleContentsTitle, para(l.tx(titleKey)...))}
	n := 0
	for i := range body {
		if body[i].T != "Header" {
			continue
		}
		c, ok := body[i].C.([]any)
		if !ok || len(c) != 3 {
			l.fail("malformed heading")
			return nil
		}
		level, _ := c[0].(int)
		in, _ := c[2].([]pd)
		if level < 1 || level > contentsDepth {
			continue
		}
		n++
		anchor := "toc-" + strconv.Itoa(n)
		c[1] = []any{anchor, []string{}, [][2]string{}}
		link := pd{T: "Link", C: []any{attr(), in, []string{"#" + anchor, ""}}}
		out = append(out, div(styleTOC+strconv.Itoa(level), para(link)))
	}
	return out
}

// coverFacts is the cover's table of labels and values: no borders, and
// the cover's paragraph style in every cell (a Div around a table does
// not reach its cells, one inside each does).
func (l *layout) coverFacts(rows ...[2][]pd) pd {
	out := make([][][]pd, 0, len(rows))
	for _, r := range rows {
		out = append(out, [][]pd{{div(styleCoverFacts, para(r[0]...))}, {div(styleCoverFacts, para(r[1]...))}})
	}
	return styledTable(styled(styleCoverTable), 2, nil, out)
}

// notice is a note on the cover (confidentiality).
func notice(in ...pd) pd { return div(styleNotice, para(in...)) }

// meta returns the document's metadata: title and subtitle shown at the
// top of the document and in its properties.
func meta(title, subtitle, author, date string) map[string]any {
	m := map[string]any{}
	for k, v := range map[string]string{"title": title, "subtitle": subtitle, "author": author, "date": date} {
		if v != "" {
			m[k] = pd{T: "MetaInlines", C: str(v)}
		}
	}
	return m
}

// document is the JSON of a Pandoc document.
func document(m map[string]any, blocks []pd) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(map[string]any{"pandoc-api-version": pandocAPIVersion, "meta": m, "blocks": blocks}); err != nil {
		return nil, fmt.Errorf("encoding the DOCX document: %w", err)
	}
	return buf.Bytes(), nil
}

// DOCXBundle assembles the DOCX bundle of a snapshot:
// document.json built from the same data as the PDF, with the template's
// catalog for the data's locale and, for keys it lacks, the catalog of
// fallback (the built-in template of the snapshot's kind); the sections the
// template's manifest declares; and the template's reference
// document, if it has one. It returns the keys taken from fallback.
// Evidence renditions are read like for the PDF bundle.
func (b *Bundler) DOCXBundle(ctx context.Context, sc policy.InternalScope, a audit.Actor, s *Snapshot,
	template, fallback map[string][]byte,
) (render.Bundle, []string, error) {
	if err := checkTemplate(template); err != nil {
		return render.Bundle{}, nil, err
	}
	msgs, _, err := resolveMessages(template, s.Locale())
	if err != nil {
		return render.Bundle{}, nil, err
	}
	fb, _, err := resolveMessages(fallback, s.Locale())
	if err != nil {
		return render.Bundle{}, nil, fmt.Errorf("the fallback catalog: %w", err)
	}
	l := &layout{msgs: msgs, fallback: fb, used: map[string]bool{}, images: map[string][]byte{}}
	var size int64
	for _, img := range s.images {
		content, err := b.image(ctx, sc, a, s.EngagementID, img, b.maxBytes-size)
		if err != nil {
			return render.Bundle{}, nil, err
		}
		l.images[img.path] = content
		// Base64 in the JSON: four bytes for every three.
		size += int64(len(content)+2) / 3 * 4
	}
	var m map[string]any
	var cover, body []pd
	contents, kind := "report.contents", KindReport
	if s.Retest != nil {
		kind = KindRetest
	}
	// The template's own sections.
	secs, err := docxSectionsOf(template, kind)
	if err != nil {
		return render.Bundle{}, nil, err
	}
	if s.Retest != nil {
		m, cover, body = l.retest(s.Retest)
		body = l.withSections(secs, kind, body, nil, s.Retest)
		contents = "retest.contents"
	} else {
		m, cover, body = l.report(&s.Data)
		body = l.withSections(secs, kind, body, &s.Data, nil)
	}
	blocks := join(cover, l.contents(contents, body), body)
	if l.err != nil {
		return render.Bundle{}, nil, l.err
	}
	doc, err := document(m, blocks)
	if err != nil {
		return render.Bundle{}, nil, err
	}
	out := render.Bundle{Format: render.FormatDOCX, Files: map[string][]byte{render.EntryDOCX: doc}}
	// The template's reference document, else the built-in one of its kind.
	if ref, ok := template[ReferenceDOCXPath]; ok {
		out.Files[render.ReferenceDOCX] = ref
	} else if ref, ok := fallback[ReferenceDOCXPath]; ok {
		out.Files[render.ReferenceDOCX] = ref
	}
	if err := out.Validate(b.maxBytes); err != nil {
		if render.CodeOf(err) == render.CodeBundleTooLarge {
			return render.Bundle{}, nil, ErrTooLarge
		}
		return render.Bundle{}, nil, err
	}
	used := make([]string, 0, len(l.used))
	for k := range l.used {
		used = append(used, k)
	}
	slices.Sort(used)
	return out, used, nil
}
