package toolimport

import (
	"strings"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/markdown"
)

// plain flattens a document tree to its text, with the node types that
// structure it.
func plain(n markdown.Node) string {
	var b strings.Builder
	var walk func(n markdown.Node)
	walk = func(n markdown.Node) {
		switch n.Type {
		case markdown.TypeText, markdown.TypeCode, markdown.TypeCodeBlock:
			b.WriteString(n.Text)
		case markdown.TypeBreak:
			b.WriteString("\n")
		case markdown.TypeLink:
			b.WriteString("<" + n.Href + ">")
		}
		for _, c := range n.Children {
			walk(c)
		}
		if n.Type == markdown.TypeParagraph || n.Type == markdown.TypeListItem {
			b.WriteString("|")
		}
	}
	walk(n)
	return b.String()
}

func types(n markdown.Node) map[string]int {
	out := map[string]int{}
	var walk func(n markdown.Node)
	walk = func(n markdown.Node) {
		out[n.Type]++
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(n)
	return out
}

func TestHTMLText(t *testing.T) {
	cases := []struct {
		name, html, text string
		types            map[string]int
	}{
		{"paragraphs", "<p>One <b>bold</b> word.</p><p>Two</p>", "One bold word.|Two|", map[string]int{markdown.TypeParagraph: 2}},
		{"break", "Line one<br>Line two<br/>", "Line one\nLine two|", map[string]int{markdown.TypeBreak: 1}},
		{"list", "<ul><li>a</li><li>b <code>c*d</code></li></ul>", "a|b c*d|", map[string]int{markdown.TypeList: 1, markdown.TypeListItem: 2, markdown.TypeCode: 1}},
		{"ordered", "<ol><li>first</li><li>second</li></ol>", "first|second|", map[string]int{markdown.TypeList: 1}},
		{"nested", "<ul><li>a<ul><li>b</li></ul></li><li>c</li></ul>", "ab||c|", map[string]int{markdown.TypeList: 2, markdown.TypeListItem: 3}},
		{"list then text", "<ul><li>a</li></ul>after", "a|after|", map[string]int{markdown.TypeList: 1, markdown.TypeParagraph: 1}},
		{
			"entities and markup", "&lt;img src=x onerror=alert(1)&gt; *x* _y_ [z](http://e) # h &amp;amp;",
			"<img src=x onerror=alert(1)> *x* _y_ [z](http://e) # h &amp;|",
			map[string]int{markdown.TypeParagraph: 1, markdown.TypeLink: 0},
		},
		{"link", `See <a href="https://example.test/a?b=c&amp;d=e">the docs</a>.`, "See <https://example.test/a?b=c&d=e>the docs.|", map[string]int{markdown.TypeLink: 1}},
		{"script link", `<a href="javascript:alert(1)">click</a>`, "click|", map[string]int{markdown.TypeLink: 0}},
		{"pre", "<pre>a  b\n```\n&lt;x&gt;<span>y</span></pre>", "a  b\n```\n<x>y\n", map[string]int{markdown.TypeCodeBlock: 1}},
		{"dropped", "<script>alert(1)</script><style>p{}</style>text", "text|", nil},
		{"raw html stays text", "<div onclick=\"x\">a</div><iframe src=x></iframe>b", "a|b|", map[string]int{markdown.TypeParagraph: 2}},
		{
			"line starts", "<p># heading</p><p>1. one</p><p>- dash</p><p>&gt; quote</p>", "# heading|1. one|- dash|> quote|",
			map[string]int{markdown.TypeHeading: 0, markdown.TypeList: 0, markdown.TypeBlockquote: 0},
		},
		{"stray lt", "a < b and 1<2", "a < b and 1<2|", nil},
		{"unclosed", "<a href=\"https://e.test\">x<code>y", "<https://e.test>xy|", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			md := htmlText(c.html)
			doc := markdown.Parse(md)
			if got := plain(doc); got != c.text {
				t.Errorf("text = %q, want %q\nMarkdown:\n%s", got, c.text, md)
			}
			ty := types(doc)
			for k, v := range c.types {
				if ty[k] != v {
					t.Errorf("%d nodes of type %s, want %d\nMarkdown:\n%s", ty[k], k, v, md)
				}
			}
		})
	}
}

func TestPlainText(t *testing.T) {
	md := plainText("Intro *x* <b>\n  - first\n  - second\nAfter list\n\n1. not a list\n# not a heading\nend")
	doc := markdown.Parse(md)
	if got, want := plain(doc), "Intro *x* <b>|first|second|After list|1. not a list\n# not a heading\nend|"; got != want {
		t.Errorf("text = %q, want %q\nMarkdown:\n%s", got, want, md)
	}
	if ty := types(doc); ty[markdown.TypeList] != 1 || ty[markdown.TypeHeading] != 0 {
		t.Errorf("types = %v", ty)
	}
}

func TestCodeBlockFence(t *testing.T) {
	doc := markdown.Parse(codeBlock("a\n````\nb"))
	if len(doc.Children) != 1 || doc.Children[0].Type != markdown.TypeCodeBlock || doc.Children[0].Text != "a\n````\nb\n" {
		t.Errorf("doc = %+v", doc)
	}
}

func TestSectionLimit(t *testing.T) {
	s := newSection(1000, "outputs")
	for range 20 {
		s.add(strings.Repeat("x", 100))
	}
	out := s.String()
	if n := len([]rune(out)); n > 1000 || !strings.Contains(out, "further outputs omitted") {
		t.Errorf("%d characters:\n%s", n, out)
	}
}
