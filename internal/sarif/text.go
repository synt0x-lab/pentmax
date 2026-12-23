package sarif

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/synt0x-lab/pentmax/internal/markdown"
)

// plainText writes a document tree as text that reads well unrendered: SARIF
// forbids HTML in formatted messages, and findings are full of payloads, so
// the export has no formatted ones. Code keeps its backticks, which say where
// a payload starts and ends and keep it visible in a tool that renders the
// text as Markdown anyway.
func plainText(doc markdown.Node) (string, error) {
	if doc.Type != markdown.TypeDocument {
		return "", fmt.Errorf("a document tree starts with %q", doc.Type)
	}
	return blocks(doc.Children)
}

// blocks joins block nodes by blank lines. Inline nodes between them (tight
// list items hold their text directly) are one paragraph.
func blocks(nodes []markdown.Node) (string, error) {
	var parts []string
	var line strings.Builder
	flush := func() {
		if s := strings.Trim(line.String(), "\n"); strings.TrimSpace(s) != "" {
			parts = append(parts, s)
		}
		line.Reset()
	}
	for _, n := range nodes {
		s, inline, err := node(n)
		if err != nil {
			return "", err
		}
		if inline {
			line.WriteString(s)
			continue
		}
		flush()
		if s != "" {
			parts = append(parts, s)
		}
	}
	flush()
	return strings.Join(parts, "\n\n"), nil
}

// inline joins inline nodes.
func inline(nodes []markdown.Node) (string, error) {
	var b strings.Builder
	for _, n := range nodes {
		s, _, err := node(n)
		if err != nil {
			return "", err
		}
		b.WriteString(s)
	}
	return b.String(), nil
}

// node returns the text of one node and whether it is part of a line.
func node(n markdown.Node) (s string, isInline bool, err error) {
	switch n.Type {
	case markdown.TypeText:
		return n.Text, true, nil
	case markdown.TypeEmphasis, markdown.TypeStrong, markdown.TypeStrikethrough:
		s, err = inline(n.Children)
		return s, true, err
	case markdown.TypeCode:
		return codeSpan(n.Text), true, nil
	case markdown.TypeLink:
		s, err = inline(n.Children)
		return link(s, n.Href), true, err
	case markdown.TypeBreak:
		return "\n", true, nil
	case markdown.TypeTask:
		if n.Checked {
			return "[x] ", true, nil
		}
		return "[ ] ", true, nil
	case markdown.TypeEvidence:
		// Neither the alternative text nor the title: they are usually the
		// caption and may name the file.
		return "(evidence " + strconv.Itoa(n.Number) + ", not included in this file)", true, nil
	case markdown.TypeParagraph, markdown.TypeHeading:
		s, err = inline(n.Children)
		return strings.TrimSpace(s), false, err
	case markdown.TypeBlockquote:
		s, err = blocks(n.Children)
		return prefix(s, "> ", "> "), false, err
	case markdown.TypeList:
		s, err = list(n)
		return s, false, err
	case markdown.TypeCodeBlock:
		fence := strings.Repeat("`", max(3, longestRun(n.Text)+1))
		return fence + "\n" + strings.TrimSuffix(n.Text, "\n") + "\n" + fence, false, nil
	case markdown.TypeThematicBreak:
		return "---", false, nil
	case markdown.TypeTable:
		s, err = table(n)
		return s, false, err
	default:
		return "", false, fmt.Errorf("unknown document node %q", n.Type)
	}
}

func list(n markdown.Node) (string, error) {
	var out []string
	for i, item := range n.Children {
		if item.Type != markdown.TypeListItem {
			return "", fmt.Errorf("a list holds %q", item.Type)
		}
		s, err := blocks(item.Children)
		if err != nil {
			return "", err
		}
		marker := "- "
		if n.Ordered && n.Start != nil {
			marker = strconv.Itoa(*n.Start+i) + ". "
		}
		out = append(out, prefix(s, marker, strings.Repeat(" ", len(marker))))
	}
	return strings.Join(out, "\n"), nil
}

func table(n markdown.Node) (string, error) {
	var out []string
	for _, row := range n.Children {
		cells := make([]string, len(row.Children))
		for i, c := range row.Children {
			s, err := inline(c.Children)
			if err != nil {
				return "", err
			}
			cells[i] = strings.ReplaceAll(s, "\n", " ")
		}
		out = append(out, "| "+strings.Join(cells, " | ")+" |")
		if row.Header {
			out = append(out, "|"+strings.Repeat(" --- |", len(cells)))
		}
	}
	return strings.Join(out, "\n"), nil
}

// prefix puts first before the first line and rest before every other one
// that is not empty.
func prefix(s, first, rest string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		switch {
		case i == 0:
			lines[i] = strings.TrimRight(first+l, " ")
		case l != "" || strings.TrimSpace(rest) != "":
			lines[i] = strings.TrimRight(rest+l, " ")
		}
	}
	return strings.Join(lines, "\n")
}

func link(text, href string) string {
	if text == "" || text == href || "mailto:"+text == href {
		return strings.TrimPrefix(href, "mailto:")
	}
	return text + " (" + href + ")"
}

func codeSpan(s string) string {
	fence := strings.Repeat("`", longestRun(s)+1)
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		s = " " + s + " "
	}
	return fence + s + fence
}

// longestRun is the length of the longest run of backticks.
func longestRun(s string) int {
	longest, run := 0, 0
	for _, r := range s {
		if r != '`' {
			run = 0
			continue
		}
		run++
		longest = max(longest, run)
	}
	return longest
}
