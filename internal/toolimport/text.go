package toolimport

import (
	"fmt"
	"html"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/synt0x-lab/pentmax/internal/validate"
)

// clean makes tool text storable: invalid UTF-8 becomes U+FFFD, line
// breaks become LF, and the characters findings refuse (control and
// bidirectional formatting characters, validate.ForbiddenInText) are
// written as their code points, so they stay visible instead of being
// dropped silently (as reports show them).
func clean(s string) string {
	s = strings.ToValidUTF8(s, "�")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	if strings.IndexFunc(s, validate.ForbiddenInText) < 0 {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if validate.ForbiddenInText(r) {
			fmt.Fprintf(&b, "[U+%04X]", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// oneLine returns s cleaned, on one line with runs of white space
// collapsed, and cut to at most maxLen characters (with an ellipsis).
func oneLine(s string, maxLen int) string {
	s = strings.Join(strings.Fields(clean(s)), " ")
	return truncate(s, maxLen)
}

// truncate cuts s to at most maxLen characters, the last one an ellipsis.
func truncate(s string, maxLen int) string {
	if utf8.RuneCountInString(s) <= maxLen {
		return s
	}
	r := []rune(s)
	return strings.TrimRightFunc(string(r[:maxLen-1]), unicode.IsSpace) + "…"
}

// escapeInline escapes the characters with a meaning in Markdown text, so
// tool text is shown as it is: no emphasis, links, HTML, tables or
// entities it did not mean. An ampersand that would start an entity is
// written as one ("&amp;"): the Markdown parser resolves entities even
// after a backslash.
func escapeInline(s string) string {
	var b strings.Builder
	for i, r := range s {
		switch {
		case r == '&' && entityAt(s[i+1:]):
			b.WriteString("&amp;")
			continue
		case strings.ContainsRune("\\`*_[]<>!|~{}", r):
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// entityAt reports whether s (after an ampersand) reads as an entity or a
// character reference: a name or number followed by a semicolon.
func entityAt(s string) bool {
	for i, r := range s {
		switch {
		case r == ';':
			return i > 0
		case r == '#' && i == 0,
			r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			if i > 32 {
				return false
			}
		default:
			return false
		}
	}
	return false
}

// escapeLineStart escapes what makes a line a block of its own: headings,
// lists, quotes, setext underlines, thematic breaks and indented code.
func escapeLineStart(line string) string {
	line = strings.TrimLeft(line, " \t")
	if line == "" {
		return line
	}
	switch line[0] {
	case '#', '+', '-', '=', '>':
		return "\\" + line
	}
	// "12." or "12)" starts an ordered list.
	i := 0
	for i < len(line) && i < 9 && line[i] >= '0' && line[i] <= '9' {
		i++
	}
	if i > 0 && i < len(line) && (line[i] == '.' || line[i] == ')') {
		return line[:i] + "\\" + line[i:]
	}
	return line
}

// plainText turns plain tool text (Nessus) into Markdown that shows it as
// written: paragraphs stay paragraphs, line breaks stay line breaks, and
// lines that start with "- " or "* " become list items.
func plainText(s string) string {
	s = strings.TrimSpace(clean(s))
	if s == "" {
		return ""
	}
	var paras []string
	for _, para := range splitParagraphs(s) {
		var out []string
		inList := false
		for _, raw := range strings.Split(para, "\n") {
			line := strings.TrimSpace(raw)
			if line == "" {
				continue
			}
			if rest, ok := bullet(line); ok {
				if !inList && len(out) > 0 {
					paras = append(paras, joinBreaks(out))
					out = nil
				}
				inList = true
				out = append(out, "- "+escapeLineStart(escapeInline(rest)))
				continue
			}
			if inList {
				paras = append(paras, strings.Join(out, "\n"))
				out, inList = nil, false
			}
			out = append(out, escapeLineStart(escapeInline(line)))
		}
		if len(out) == 0 {
			continue
		}
		if inList {
			paras = append(paras, strings.Join(out, "\n"))
		} else {
			paras = append(paras, joinBreaks(out))
		}
	}
	return strings.Join(paras, "\n\n")
}

// bullet reports a line that is a list item of plain text.
func bullet(line string) (string, bool) {
	for _, m := range []string{"- ", "* ", "• "} {
		if rest, ok := strings.CutPrefix(line, m); ok && strings.TrimSpace(rest) != "" {
			return strings.TrimSpace(rest), true
		}
	}
	return "", false
}

// joinBreaks joins lines of one paragraph with hard line breaks.
func joinBreaks(lines []string) string { return strings.Join(lines, "\\\n") }

func splitParagraphs(s string) []string {
	var out []string
	var cur []string
	for _, l := range strings.Split(s, "\n") {
		if strings.TrimSpace(l) == "" {
			if len(cur) > 0 {
				out = append(out, strings.Join(cur, "\n"))
				cur = nil
			}
			continue
		}
		cur = append(cur, l)
	}
	if len(cur) > 0 {
		out = append(out, strings.Join(cur, "\n"))
	}
	return out
}

// codeBlock returns s as a fenced code block: its fence is longer than any
// run of backticks in s, so nothing in s ends it.
func codeBlock(s string) string {
	s = strings.Trim(clean(s), "\n")
	fence := strings.Repeat("`", max(3, longestRun(s, '`')+1))
	return fence + "\n" + s + "\n" + fence
}

// codeSpan returns s as inline code, on one line.
func codeSpan(s string) string {
	s = strings.Join(strings.Fields(clean(s)), " ")
	if s == "" {
		return ""
	}
	ticks := strings.Repeat("`", longestRun(s, '`')+1)
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		s = " " + s + " "
	}
	return ticks + s + ticks
}

func longestRun(s string, c rune) int {
	best, n := 0, 0
	for _, r := range s {
		if r == c {
			n++
			best = max(best, n)
		} else {
			n = 0
		}
	}
	return best
}

// webLink returns a Markdown link to target with the escaped text label,
// or only the label when target is not an http(s) URL that can be written
// between angle brackets.
func webLink(label, target string) string {
	target = strings.TrimSpace(target)
	if !utf8.ValidString(target) {
		return label
	}
	lower := strings.ToLower(target)
	if (!strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://")) ||
		strings.ContainsAny(target, "<>\n\r\t \\") || strings.IndexFunc(target, validate.ForbiddenInText) >= 0 {
		return label
	}
	if strings.TrimSpace(label) == "" {
		label = escapeInline(target)
	}
	return "[" + label + "](<" + target + ">)"
}

// section is a Markdown field built from parts within the length limit of
// findings (in characters). Parts that do not fit are counted and named in
// a closing note instead.
type section struct {
	parts   []string
	length  int
	limit   int
	omitted int
	what    string
}

// sectionReserve keeps room for the closing note.
const sectionReserve = 200

func newSection(limit int, what string) *section {
	return &section{limit: limit - sectionReserve, what: what}
}

// add appends a part if it fits, and counts it as omitted otherwise.
func (s *section) add(part string) {
	part = strings.TrimSpace(part)
	if part == "" {
		return
	}
	n := utf8.RuneCountInString(part) + 2
	if s.length+n > s.limit {
		s.omitted++
		return
	}
	s.parts = append(s.parts, part)
	s.length += n
}

// String returns the field's Markdown.
func (s *section) String() string {
	out := strings.Join(s.parts, "\n\n")
	if s.omitted > 0 {
		note := "_" + strconv.Itoa(s.omitted) + " further " + s.what + " omitted: the field is full._"
		if out != "" {
			out += "\n\n"
		}
		out += note
	}
	return out
}

// htmlText turns the HTML fragments of a Burp export into Markdown. Only a
// small set of elements keeps its meaning (paragraphs, line breaks, lists,
// code, preformatted text, web links); every other tag is dropped and its
// text kept. The result is Markdown source that findings validate and
// parse like typed text: no HTML reaches anything.
func htmlText(s string) string {
	w := &mdWriter{}
	w.push(sinkText)
	i := 0
	for i < len(s) {
		lt := strings.IndexByte(s[i:], '<')
		if lt < 0 {
			w.text(s[i:])
			break
		}
		w.text(s[i : i+lt])
		i += lt
		end, tag, ok := scanTag(s, i)
		if !ok {
			w.text("<")
			i++
			continue
		}
		i = end
		w.tag(tag)
	}
	return w.finish()
}

// htmlTag is a scanned tag.
type htmlTag struct {
	name    string
	closing bool
	href    string
	comment bool
}

// scanTag reads the tag at s[i] ('<'). It returns the index after it.
func scanTag(s string, i int) (int, htmlTag, bool) {
	rest := s[i+1:]
	if strings.HasPrefix(rest, "!--") {
		end := strings.Index(rest[3:], "-->")
		if end < 0 {
			return len(s), htmlTag{comment: true}, true
		}
		return i + 1 + 3 + end + 3, htmlTag{comment: true}, true
	}
	var t htmlTag
	j := 0
	if strings.HasPrefix(rest, "/") {
		t.closing = true
		j = 1
	}
	k := j
	for k < len(rest) && (rest[k] >= 'a' && rest[k] <= 'z' || rest[k] >= 'A' && rest[k] <= 'Z' || rest[k] >= '0' && rest[k] <= '9') {
		k++
	}
	if k == j || (rest[j] < 'a' || rest[j] > 'z') && (rest[j] < 'A' || rest[j] > 'Z') {
		return 0, t, false
	}
	t.name = strings.ToLower(rest[j:k])
	// The attributes, up to the closing '>' outside quotes.
	var quote byte
	m := k
	for ; m < len(rest); m++ {
		c := rest[m]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '>':
			if t.name == "a" && !t.closing {
				t.href = attrValue(rest[k:m], "href")
			}
			return i + 1 + m + 1, t, true
		}
	}
	return 0, t, false
}

// attrValue returns the value of attribute name in an attribute list.
func attrValue(attrs, name string) string {
	// ASCII only: strings.ToLower would change the length of invalid UTF-8
	// and so the offsets into attrs.
	lower := asciiLower(attrs)
	for off := 0; ; {
		p := strings.Index(lower[off:], name)
		if p < 0 {
			return ""
		}
		p += off
		off = p + len(name)
		if p > 0 && !unicode.IsSpace(rune(lower[p-1])) {
			continue
		}
		rest := strings.TrimLeft(attrs[off:], " \t\n")
		if !strings.HasPrefix(rest, "=") {
			continue
		}
		rest = strings.TrimLeft(rest[1:], " \t\n")
		if rest == "" {
			return ""
		}
		if q := rest[0]; q == '"' || q == '\'' {
			if e := strings.IndexByte(rest[1:], q); e >= 0 {
				return html.UnescapeString(rest[1 : 1+e])
			}
			return ""
		}
		e := strings.IndexFunc(rest, unicode.IsSpace)
		if e < 0 {
			e = len(rest)
		}
		return html.UnescapeString(rest[:e])
	}
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

type sinkKind int

const (
	sinkText sinkKind = iota
	sinkLink
	sinkCode
	sinkPre
	sinkDrop
)

// sink collects the output of one element whose content is written
// differently: the document, a link's label, inline code, preformatted
// text, or dropped content (script, style).
type sink struct {
	kind sinkKind
	b    strings.Builder
	href string
	// space: white space was seen and not yet written.
	space bool
	// brk: 1 a line break, 2 a paragraph break is due before more text.
	brk int
}

type mdWriter struct {
	sinks []*sink
	// lists holds, per open list, whether it is ordered and its counter.
	lists []listState
}

type listState struct {
	ordered bool
	n       int
}

func (w *mdWriter) push(k sinkKind) *sink {
	s := &sink{kind: k}
	w.sinks = append(w.sinks, s)
	return s
}

func (w *mdWriter) top() *sink { return w.sinks[len(w.sinks)-1] }

func (w *mdWriter) pop() *sink {
	s := w.top()
	w.sinks = w.sinks[:len(w.sinks)-1]
	return s
}

// text writes text of the HTML source.
func (w *mdWriter) text(raw string) {
	if raw == "" {
		return
	}
	s := w.top()
	t := clean(html.UnescapeString(raw))
	switch s.kind {
	case sinkDrop:
		return
	case sinkPre, sinkCode:
		s.b.WriteString(t)
		return
	case sinkText, sinkLink:
	}
	for _, f := range splitSpace(t) {
		if f == " " {
			s.space = true
			continue
		}
		w.flushBreak(s)
		if s.space && s.b.Len() > 0 && !endsWithLineStart(s.b.String()) {
			s.b.WriteByte(' ')
		}
		s.space = false
		word := escapeInline(f)
		if s.b.Len() == 0 || endsWithLineStart(s.b.String()) {
			word = escapeLineStart(word)
		}
		s.b.WriteString(word)
	}
}

// splitSpace splits t into words and single " " markers for white space.
func splitSpace(t string) []string {
	var out []string
	start := -1
	for i, r := range t {
		if unicode.IsSpace(r) {
			if start >= 0 {
				out = append(out, t[start:i])
				start = -1
			}
			if len(out) == 0 || out[len(out)-1] != " " {
				out = append(out, " ")
			}
			continue
		}
		if start < 0 {
			start = i
		}
	}
	if start >= 0 {
		out = append(out, t[start:])
	}
	return out
}

// endsWithLineStart reports whether the next word starts a line: the last
// line is empty, indentation only, or a list marker.
func endsWithLineStart(s string) bool {
	l := s[strings.LastIndexByte(s, '\n')+1:]
	return strings.TrimSpace(l) == "" || lastLineIsMarker(s)
}

// lastLineIsMarker reports whether the last line holds only a list marker.
func lastLineIsMarker(s string) bool {
	l := s[strings.LastIndexByte(s, '\n')+1:]
	l = strings.TrimSpace(l)
	if l == "-" {
		return true
	}
	if n := strings.TrimSuffix(l, "."); n != l {
		_, err := strconv.Atoi(n)
		return err == nil
	}
	return false
}

// flushBreak writes a pending line or paragraph break. Inside a list, a
// break continues the item on an indented line.
func (w *mdWriter) flushBreak(s *sink) {
	if s.brk == 0 {
		return
	}
	brk := s.brk
	s.brk = 0
	if s.b.Len() == 0 || s.kind != sinkText {
		return
	}
	cur := s.b.String()
	if strings.HasSuffix(cur, "\n") {
		return
	}
	if len(w.lists) > 0 || brk == 1 {
		s.b.WriteString("\\\n" + strings.Repeat("  ", len(w.lists)))
		return
	}
	s.b.WriteString("\n\n")
}

// block asks for a break before the next text.
func (w *mdWriter) block(level int) {
	s := w.top()
	s.brk = max(s.brk, level)
	s.space = false
}

func (w *mdWriter) tag(t htmlTag) {
	if t.comment {
		return
	}
	s := w.top()
	if s.kind == sinkDrop {
		if t.closing && (t.name == "script" || t.name == "style") {
			w.pop()
		}
		return
	}
	if s.kind == sinkPre && (!t.closing || t.name != "pre") {
		if t.name == "br" {
			s.b.WriteByte('\n')
		}
		return
	}
	if s.kind == sinkCode && (!t.closing || t.name != "code") {
		return
	}
	switch t.name {
	case "script", "style":
		if !t.closing {
			w.push(sinkDrop)
		}
	case "p", "div", "h1", "h2", "h3", "h4", "h5", "h6", "table", "blockquote":
		w.block(2)
	case "br", "tr":
		w.block(1)
	case "td", "th":
		if !t.closing {
			s.space = true
		}
	case "ul", "ol":
		if t.closing {
			if len(w.lists) > 0 {
				w.lists = w.lists[:len(w.lists)-1]
			}
			w.newLine(s)
			if len(w.lists) == 0 {
				s.brk = 2
			}
			return
		}
		w.newLine(s)
		w.lists = append(w.lists, listState{ordered: t.name == "ol"})
	case "li":
		if t.closing || len(w.lists) == 0 {
			return
		}
		w.newLine(s)
		l := &w.lists[len(w.lists)-1]
		l.n++
		marker := "- "
		if l.ordered {
			marker = strconv.Itoa(l.n) + ". "
		}
		s.b.WriteString(strings.Repeat("  ", len(w.lists)-1) + marker)
		s.space, s.brk = false, 0
	case "a":
		if t.closing {
			if len(w.sinks) > 1 && s.kind == sinkLink {
				l := w.pop()
				w.inline(webLink(strings.TrimSpace(l.b.String()), l.href))
			}
			return
		}
		if s.kind == sinkText {
			l := w.push(sinkLink)
			l.href = t.href
		}
	case "code", "tt", "kbd", "samp":
		if t.closing {
			if s.kind == sinkCode {
				w.inline(codeSpan(w.pop().b.String()))
			}
			return
		}
		w.push(sinkCode)
	case "pre":
		if t.closing {
			if s.kind == sinkPre {
				body := w.pop().b.String()
				if strings.TrimSpace(body) != "" {
					w.block(2)
					w.raw(codeBlock(body))
					w.block(2)
				}
			}
			return
		}
		w.block(2)
		w.push(sinkPre)
	}
}

// newLine ends the current line, as lists and their items need.
func (w *mdWriter) newLine(s *sink) {
	if s.kind != sinkText {
		return
	}
	s.brk, s.space = 0, false
	if s.b.Len() > 0 && !strings.HasSuffix(s.b.String(), "\n") {
		s.b.WriteString("\n")
	}
	if len(w.lists) == 0 && s.b.Len() > 0 && !strings.HasSuffix(s.b.String(), "\n\n") {
		s.b.WriteString("\n")
	}
}

// inline writes ready Markdown into the current sink, as one word.
func (w *mdWriter) inline(md string) {
	if md == "" {
		return
	}
	s := w.top()
	w.flushBreak(s)
	if s.space && s.b.Len() > 0 && !endsWithLineStart(s.b.String()) {
		s.b.WriteByte(' ')
	}
	s.space = false
	s.b.WriteString(md)
}

// raw writes a ready block (a code block) into the document.
func (w *mdWriter) raw(md string) {
	s := w.top()
	if s.kind != sinkText {
		s.b.WriteString(md)
		return
	}
	if s.b.Len() > 0 {
		cur := s.b.String()
		switch {
		case strings.HasSuffix(cur, "\n\n"):
		case strings.HasSuffix(cur, "\n"):
			s.b.WriteString("\n")
		default:
			s.b.WriteString("\n\n")
		}
	}
	s.brk, s.space = 0, false
	s.b.WriteString(md + "\n\n")
}

// finish closes open elements and returns the Markdown.
func (w *mdWriter) finish() string {
	for len(w.sinks) > 1 {
		s := w.pop()
		switch s.kind {
		case sinkLink:
			w.inline(webLink(strings.TrimSpace(s.b.String()), s.href))
		case sinkCode:
			w.inline(codeSpan(s.b.String()))
		case sinkPre:
			w.raw(codeBlock(s.b.String()))
		case sinkDrop, sinkText:
		}
	}
	out := w.sinks[0].b.String()
	// Trailing hard breaks would show as backslashes.
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " ")
	}
	out = strings.Join(lines, "\n")
	for strings.HasSuffix(out, "\\") && !strings.HasSuffix(out, "\\\\") {
		out = strings.TrimSpace(strings.TrimSuffix(out, "\\"))
	}
	return strings.TrimSpace(out)
}
