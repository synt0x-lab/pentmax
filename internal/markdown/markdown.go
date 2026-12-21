// Package markdown turns the Markdown of findings into a restricted
// document tree. The tree is data: the SPA renders it as React
// elements and the report pipeline will pass it to templates, so no
// HTML string is ever produced or trusted.
//
// Finding content is hostile by design: payloads copied from target systems
// must stay visible, never run. Therefore:
//   - raw HTML is kept as literal text (inline) or as an "html" code block;
//   - links survive only with an absolute http, https or mailto URL; any
//     other link is shown as its text followed by its destination;
//   - an image whose destination is an evidence reference
//     ("![alt](evidence:3)") becomes an evidence node naming the finding's
//     evidence number; every other image becomes its alternative text and
//     destination, so no external image is ever loaded;
//   - nesting deeper than MaxDepth is flattened into text.
package markdown

import (
	"bytes"
	"context"
	"net/url"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	east "github.com/yuin/goldmark/extension/ast"
	"github.com/yuin/goldmark/text"
	"github.com/yuin/goldmark/util"
)

// Node types of the document tree. The set is closed: renderers must treat
// an unknown type as an error, not guess.
const (
	TypeDocument      = "document"
	TypeParagraph     = "paragraph"
	TypeHeading       = "heading"
	TypeBlockquote    = "blockquote"
	TypeList          = "list"
	TypeListItem      = "list_item"
	TypeCodeBlock     = "code_block"
	TypeThematicBreak = "thematic_break"
	TypeTable         = "table"
	TypeTableRow      = "table_row"
	TypeTableCell     = "table_cell"
	TypeText          = "text"
	TypeEmphasis      = "emphasis"
	TypeStrong        = "strong"
	TypeStrikethrough = "strikethrough"
	TypeCode          = "code"
	TypeLink          = "link"
	TypeBreak         = "break"
	TypeTask          = "task"
	// TypeEvidence is an inline reference to evidence of the finding, by
	// number; Text is the alternative text. Whether the evidence exists is
	// checked by the findings service, not by the parser.
	TypeEvidence = "evidence"
)

// MaxEvidenceNumber is the largest evidence number a reference may name.
const MaxEvidenceNumber = 1_000_000

// MaxDepth limits the nesting of the tree; deeper content is flattened into
// a text node, so renderers can recurse without a stack risk.
const MaxDepth = 24

// Node is one element of the document tree. Only the fields that belong to
// its type are set.
type Node struct {
	Type     string `json:"type"`
	Children []Node `json:"children,omitempty"`
	// Text of text, code and code_block nodes.
	Text string `json:"text,omitempty"`
	// Level of a heading, 1 to 6.
	Level int `json:"level,omitempty"`
	// Ordered and Start of a list; Start is set for every ordered list (it
	// may be 0) and only for those.
	Ordered bool `json:"ordered,omitempty"`
	Start   *int `json:"start,omitempty"`
	// Href of a link: an absolute http, https or mailto URL.
	Href string `json:"href,omitempty"`
	// Title of a link, plain text (a tooltip).
	Title string `json:"title,omitempty"`
	// Lang of a code block: the first word of the info string.
	Lang string `json:"lang,omitempty"`
	// Header marks a table's header row.
	Header bool `json:"header,omitempty"`
	// Align of a table cell: left, center or right.
	Align string `json:"align,omitempty"`
	// Checked of a task list marker.
	Checked bool `json:"checked,omitempty"`
	// Number of an evidence reference, 1 to MaxEvidenceNumber.
	Number int `json:"number,omitempty"`
}

// Version is the format of the tree. Stored trees of another version are
// parsed again from their source; bump it with every change to the output.
const Version = 1

// MaxConcurrent bounds the parses running at once. Adversarial input of the
// allowed size (30,000 characters per field) takes up to several hundred
// milliseconds (deeply nested lists), so many concurrent requests must queue
// instead of exhausting the CPU.
const MaxConcurrent = 4

var (
	md    = goldmark.New(goldmark.WithExtensions(extension.GFM))
	slots = make(chan struct{}, MaxConcurrent)

	// perKey holds one single-slot lock per key with waiting or running
	// parses (ParseFor); entries are removed when unused.
	perKeyMu sync.Mutex
	perKey   = map[string]*keyLock{}
)

type keyLock struct {
	slot  chan struct{}
	users int
}

// ParseFor parses src on behalf of key, usually the requesting user's ID.
// At most one parse per key runs at a time and only that one holds one of
// the MaxConcurrent slots, so a single user cannot occupy every slot with
// pathological content; their further requests wait behind their own. It
// returns ctx's error if ctx ends while waiting.
func ParseFor(ctx context.Context, key, src string) (Node, error) {
	perKeyMu.Lock()
	k := perKey[key]
	if k == nil {
		k = &keyLock{slot: make(chan struct{}, 1)}
		perKey[key] = k
	}
	k.users++
	perKeyMu.Unlock()
	defer func() {
		perKeyMu.Lock()
		if k.users--; k.users == 0 {
			delete(perKey, key)
		}
		perKeyMu.Unlock()
	}()

	select {
	case k.slot <- struct{}{}:
	case <-ctx.Done():
		return Node{}, ctx.Err()
	}
	defer func() { <-k.slot }()
	select {
	case slots <- struct{}{}:
	case <-ctx.Done():
		return Node{}, ctx.Err()
	}
	defer func() { <-slots }()
	return parse(src), nil
}

// Parse returns the document tree of src, waiting for one of the
// MaxConcurrent slots. It never fails: any input is a valid Markdown
// document. Callers limit the size of src. Request handlers use ParseFor.
func Parse(src string) Node {
	slots <- struct{}{}
	defer func() { <-slots }()
	return parse(src)
}

func parse(src string) Node {
	source := []byte(src)
	root := md.Parser().Parse(text.NewReader(source))
	c := converter{source: source}
	return Node{Type: TypeDocument, Children: c.children(root, 1)}
}

type converter struct {
	source []byte
}

func (c converter) children(n ast.Node, depth int) []Node {
	var out []Node
	for ch := n.FirstChild(); ch != nil; ch = ch.NextSibling() {
		out = appendNodes(out, c.node(ch, depth)...)
	}
	return out
}

// appendNodes appends nodes and merges adjacent text nodes.
func appendNodes(out []Node, nodes ...Node) []Node {
	for _, n := range nodes {
		if n.Type == TypeText && n.Text == "" {
			continue
		}
		if l := len(out); l > 0 && n.Type == TypeText && out[l-1].Type == TypeText {
			out[l-1].Text += n.Text
			continue
		}
		out = append(out, n)
	}
	return out
}

func textNode(s string) Node { return Node{Type: TypeText, Text: clean(s)} }

// node converts one goldmark node; it may expand to several tree nodes
// (e.g. a refused link) or none.
func (c converter) node(n ast.Node, depth int) []Node {
	if depth > MaxDepth {
		return []Node{textNode(c.plain(n))}
	}
	d := depth + 1
	switch n := n.(type) {
	case *ast.Paragraph, *ast.TextBlock:
		if _, ok := n.(*ast.TextBlock); ok {
			// Tight list items: the text is inline in the item.
			return c.children(n, depth)
		}
		return []Node{{Type: TypeParagraph, Children: c.children(n, d)}}
	case *ast.Heading:
		return []Node{{Type: TypeHeading, Level: n.Level, Children: c.children(n, d)}}
	case *ast.Blockquote:
		return []Node{{Type: TypeBlockquote, Children: c.children(n, d)}}
	case *ast.List:
		l := Node{Type: TypeList, Ordered: n.IsOrdered(), Children: c.children(n, d)}
		if n.IsOrdered() {
			l.Start = new(n.Start)
		}
		return []Node{l}
	case *ast.ListItem:
		return []Node{{Type: TypeListItem, Children: c.children(n, d)}}
	case *ast.FencedCodeBlock:
		lang := ""
		if l := n.Language(c.source); l != nil {
			lang = clean(string(l))
		}
		return []Node{{Type: TypeCodeBlock, Lang: lang, Text: c.lines(n)}}
	case *ast.CodeBlock:
		return []Node{{Type: TypeCodeBlock, Text: c.lines(n)}}
	case *ast.HTMLBlock:
		// Raw HTML is shown, never interpreted.
		s := c.lines(n)
		if n.HasClosure() {
			s += string(n.ClosureLine.Value(c.source))
		}
		return []Node{{Type: TypeCodeBlock, Lang: "html", Text: clean(s)}}
	case *ast.ThematicBreak:
		return []Node{{Type: TypeThematicBreak}}
	case *east.Table:
		return []Node{{Type: TypeTable, Children: c.children(n, d)}}
	case *east.TableHeader:
		return []Node{{Type: TypeTableRow, Header: true, Children: c.children(n, d)}}
	case *east.TableRow:
		return []Node{{Type: TypeTableRow, Children: c.children(n, d)}}
	case *east.TableCell:
		return []Node{{Type: TypeTableCell, Align: align(n.Alignment), Children: c.children(n, d)}}
	case *east.TaskCheckBox:
		return []Node{{Type: TypeTask, Checked: n.IsChecked}}
	case *ast.Text:
		return c.text(n)
	case *ast.String:
		if n.IsCode() || n.IsRaw() {
			return []Node{textNode(string(n.Value))}
		}
		return []Node{textNode(unescape(n.Value))}
	case *ast.Emphasis:
		t := TypeEmphasis
		if n.Level >= 2 {
			t = TypeStrong
		}
		return []Node{{Type: t, Children: c.children(n, d)}}
	case *east.Strikethrough:
		return []Node{{Type: TypeStrikethrough, Children: c.children(n, d)}}
	case *ast.CodeSpan:
		return []Node{{Type: TypeCode, Text: c.codeSpan(n)}}
	case *ast.Link:
		out := c.link(string(n.Destination), c.children(n, d))
		if len(n.Title) > 0 {
			title := unescape(n.Title)
			if l := len(out); l == 1 && out[0].Type == TypeLink {
				out[0].Title = clean(title)
			} else {
				out = appendNodes(out, textNode(" \""+title+"\""))
			}
		}
		return out
	case *ast.AutoLink:
		dest := string(n.URL(c.source))
		if n.AutoLinkType == ast.AutoLinkEmail && !strings.HasPrefix(strings.ToLower(dest), "mailto:") {
			dest = "mailto:" + dest
		} else if n.Protocol == nil && strings.HasPrefix(strings.ToLower(dest), "www.") {
			dest = "http://" + dest
		}
		return c.link(dest, []Node{textNode(string(n.Label(c.source)))})
	case *ast.Image:
		if num, ok := EvidenceRef(string(n.Destination)); ok {
			e := Node{Type: TypeEvidence, Number: num, Text: c.plain(n)}
			if len(n.Title) > 0 {
				e.Title = clean(unescape(n.Title))
			}
			return []Node{e}
		}
		// No other images: the alternative text and the destination, so
		// nothing in the source goes unseen and nothing is loaded.
		s := "[image: " + c.plain(n) + "]"
		if dest := string(n.Destination); dest != "" {
			s += " (" + dest + ")"
		}
		return []Node{textNode(s)}
	case *ast.RawHTML:
		return []Node{textNode(string(n.Segments.Value(c.source)))}
	default:
		// Anything else (future extensions) degrades to its text.
		return []Node{textNode(c.plain(n))}
	}
}

func (c converter) text(n *ast.Text) []Node {
	v := n.Value(c.source)
	s := string(v)
	if !n.IsRaw() {
		s = unescape(v)
	}
	out := []Node{textNode(s)}
	switch {
	case n.HardLineBreak():
		out = append(out, Node{Type: TypeBreak})
	case n.SoftLineBreak():
		out = append(out, textNode("\n"))
	}
	return out
}

// link returns a link node for an allowed destination, or the content
// followed by the destination as text.
func (c converter) link(dest string, content []Node) []Node {
	if href, ok := SafeHref(dest); ok {
		return []Node{{Type: TypeLink, Href: href, Children: content}}
	}
	out := appendNodes(nil, content...)
	if strings.TrimSpace(dest) != "" {
		out = appendNodes(out, textNode(" ("+dest+")"))
	}
	return out
}

// evidenceScheme prefixes an evidence reference.
const evidenceScheme = "evidence:"

// EvidenceRef parses an image destination of the form "evidence:<n>" (the
// scheme in any case, n a decimal number from 1 to MaxEvidenceNumber
// without sign or leading zeros).
func EvidenceRef(dest string) (int, bool) {
	if len(dest) <= len(evidenceScheme) || !strings.EqualFold(dest[:len(evidenceScheme)], evidenceScheme) {
		return 0, false
	}
	digits := dest[len(evidenceScheme):]
	if len(digits) > 7 || digits[0] == '0' {
		return 0, false
	}
	n := 0
	for _, c := range digits {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, n <= MaxEvidenceNumber
}

// EvidenceRefs returns the evidence numbers referenced in a tree, in order
// of appearance, with repetitions.
func EvidenceRefs(n Node) []int {
	var out []int
	var walk func(Node)
	walk = func(n Node) {
		if n.Type == TypeEvidence {
			out = append(out, n.Number)
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(n)
	return out
}

// SafeHref returns the normalized URL if dest is an absolute http, https
// or mailto URL; everything else (javascript:, data:, relative paths,
// protocol-relative URLs) is refused.
func SafeHref(dest string) (string, bool) {
	if dest == "" || dest != strings.TrimSpace(dest) || strings.ContainsFunc(dest, isControl) {
		return "", false
	}
	u, err := url.Parse(dest)
	if err != nil {
		return "", false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		if u.Host == "" || u.User != nil {
			return "", false
		}
	case "mailto":
		if u.Opaque == "" {
			return "", false
		}
	default:
		return "", false
	}
	return u.String(), true
}

func (c converter) lines(n ast.Node) string {
	var b bytes.Buffer
	l := n.Lines()
	for i := range l.Len() {
		seg := l.At(i)
		b.Write(seg.Value(c.source))
	}
	return clean(b.String())
}

func (c converter) codeSpan(n *ast.CodeSpan) string {
	var b bytes.Buffer
	for ch := n.FirstChild(); ch != nil; ch = ch.NextSibling() {
		switch t := ch.(type) {
		case *ast.Text:
			v := t.Value(c.source)
			if bytes.HasSuffix(v, []byte("\n")) {
				v = append(v[:len(v)-1:len(v)-1], ' ')
			}
			b.Write(v)
		case *ast.String:
			b.Write(t.Value)
		}
	}
	return clean(b.String())
}

// plain returns the text content of n and its descendants.
func (c converter) plain(n ast.Node) string {
	var b strings.Builder
	_ = ast.Walk(n, func(m ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch t := m.(type) {
		case *ast.Text:
			b.Write(t.Value(c.source))
			if t.SoftLineBreak() || t.HardLineBreak() {
				b.WriteByte('\n')
			}
		case *ast.String:
			b.Write(t.Value)
		case *ast.RawHTML:
			b.Write(t.Segments.Value(c.source))
		case *ast.AutoLink:
			b.Write(t.Label(c.source))
		default:
			if m.Type() == ast.TypeBlock && m.Lines() != nil && !m.HasChildren() {
				l := m.Lines()
				for i := range l.Len() {
					seg := l.At(i)
					b.Write(seg.Value(c.source))
				}
			}
		}
		return ast.WalkContinue, nil
	})
	return clean(b.String())
}

// unescape resolves backslash escapes and character references, as an
// HTML renderer would before escaping; the result is plain text.
func unescape(v []byte) string {
	v = util.UnescapePunctuations(v)
	v = util.ResolveNumericReferences(v)
	v = util.ResolveEntityNames(v)
	return string(v)
}

// clean makes text safe to transport: invalid UTF-8 and NUL become U+FFFD.
// Other characters are kept; renderers show text, never interpret it.
func clean(s string) string {
	s = strings.ToValidUTF8(s, string(utf8.RuneError))
	return strings.ReplaceAll(s, "\x00", string(utf8.RuneError))
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

func align(a east.Alignment) string {
	switch a {
	case east.AlignLeft:
		return "left"
	case east.AlignCenter:
		return "center"
	case east.AlignRight:
		return "right"
	case east.AlignNone:
		return ""
	default:
		return ""
	}
}
