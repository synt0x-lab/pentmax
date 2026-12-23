package markdown

import "strings"

// EscapeInline escapes the characters with a meaning in Markdown text, so
// foreign text is shown as it is: no emphasis, links, HTML, tables or
// entities it did not mean. An ampersand that would start an entity is
// written as one ("&amp;"): the Markdown parser resolves entities even
// after a backslash.
func EscapeInline(s string) string {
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

// EscapeLineStart escapes what makes a line a block of its own: headings,
// lists, quotes, setext underlines, thematic breaks and indented code.
func EscapeLineStart(line string) string {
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
