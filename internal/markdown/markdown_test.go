package markdown

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func walk(n Node, f func(Node)) {
	f(n)
	for _, c := range n.Children {
		walk(c, f)
	}
}

// mustJSON encodes without HTML escaping, so expectations read naturally;
// the API's encoder escapes <, > and & on top.
func mustJSON(t *testing.T, v any) string {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

func TestStructure(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, src, want string
	}{
		{
			"paragraph with emphasis", "a *b* **c** ~~d~~ `e`",
			`{"type":"document","children":[{"type":"paragraph","children":[{"type":"text","text":"a "},{"type":"emphasis","children":[{"type":"text","text":"b"}]},{"type":"text","text":" "},{"type":"strong","children":[{"type":"text","text":"c"}]},{"type":"text","text":" "},{"type":"strikethrough","children":[{"type":"text","text":"d"}]},{"type":"text","text":" "},{"type":"code","text":"e"}]}]}`,
		},
		{"heading", "## Impact", `{"type":"document","children":[{"type":"heading","children":[{"type":"text","text":"Impact"}],"level":2}]}`},
		{
			"fenced code keeps payload", "```http\nGET /?q=<script> HTTP/1.1\n```",
			`{"type":"document","children":[{"type":"code_block","text":"GET /?q=<script> HTTP/1.1\n","lang":"http"}]}`,
		},
		{
			"ordered list with start", "3. a\n4. b",
			`{"type":"document","children":[{"type":"list","children":[{"type":"list_item","children":[{"type":"text","text":"a"}]},{"type":"list_item","children":[{"type":"text","text":"b"}]}],"ordered":true,"start":3}]}`,
		},
		{
			"ordered list from zero", "0. a",
			`{"type":"document","children":[{"type":"list","children":[{"type":"list_item","children":[{"type":"text","text":"a"}]}],"ordered":true,"start":0}]}`,
		},
		{
			"ordered list from one", "1. a",
			`{"type":"document","children":[{"type":"list","children":[{"type":"list_item","children":[{"type":"text","text":"a"}]}],"ordered":true,"start":1}]}`,
		},
		{
			"bullet list has no start", "- a",
			`{"type":"document","children":[{"type":"list","children":[{"type":"list_item","children":[{"type":"text","text":"a"}]}]}]}`,
		},
		{
			"link", "[OWASP](https://owasp.org/Top10/)",
			`{"type":"document","children":[{"type":"paragraph","children":[{"type":"link","children":[{"type":"text","text":"OWASP"}],"href":"https://owasp.org/Top10/"}]}]}`,
		},
		{
			"autolink and www", "see https://a.example/x and www.b.example",
			`{"type":"document","children":[{"type":"paragraph","children":[{"type":"text","text":"see "},{"type":"link","children":[{"type":"text","text":"https://a.example/x"}],"href":"https://a.example/x"},{"type":"text","text":" and "},{"type":"link","children":[{"type":"text","text":"www.b.example"}],"href":"http://www.b.example"}]}]}`,
		},
		{
			"hard and soft breaks", "a  \nb\nc",
			`{"type":"document","children":[{"type":"paragraph","children":[{"type":"text","text":"a"},{"type":"break"},{"type":"text","text":"b\nc"}]}]}`,
		},
		{
			"escapes and entities", `\*not\* &amp; &#60;`,
			`{"type":"document","children":[{"type":"paragraph","children":[{"type":"text","text":"*not* & <"}]}]}`,
		},
		{
			"table", "| a | b |\n|:--|--:|\n| 1 | 2 |",
			`{"type":"document","children":[{"type":"table","children":[{"type":"table_row","children":[{"type":"table_cell","children":[{"type":"text","text":"a"}],"align":"left"},{"type":"table_cell","children":[{"type":"text","text":"b"}],"align":"right"}],"header":true},{"type":"table_row","children":[{"type":"table_cell","children":[{"type":"text","text":"1"}],"align":"left"},{"type":"table_cell","children":[{"type":"text","text":"2"}],"align":"right"}]}]}]}`,
		},
		{
			"task list", "- [x] done",
			`{"type":"document","children":[{"type":"list","children":[{"type":"list_item","children":[{"type":"task","checked":true},{"type":"text","text":"done"}]}]}]}`,
		},
		{
			"image becomes alt text", "![screenshot of the admin panel](https://x.example/a.png)",
			`{"type":"document","children":[{"type":"paragraph","children":[{"type":"text","text":"[image: screenshot of the admin panel] (https://x.example/a.png)"}]}]}`,
		},
		{
			"evidence reference", `See ![the *admin* panel](evidence:12 "login") here`,
			`{"type":"document","children":[{"type":"paragraph","children":[{"type":"text","text":"See "},{"type":"evidence","text":"the admin panel","title":"login","number":12},{"type":"text","text":" here"}]}]}`,
		},
		{
			"evidence scheme in any case", "![](EVIDENCE:1)",
			`{"type":"document","children":[{"type":"paragraph","children":[{"type":"evidence","number":1}]}]}`,
		},
		{
			"malformed evidence references stay text", "![a](evidence:0) ![b](evidence:01) ![c](evidence:-1) ![d](evidence:1x) ![e](evidence:99999999) ![f](evidence:)",
			`{"type":"document","children":[{"type":"paragraph","children":[{"type":"text","text":"[image: a] (evidence:0) [image: b] (evidence:01) [image: c] (evidence:-1) [image: d] (evidence:1x) [image: e] (evidence:99999999) [image: f] (evidence:)"}]}]}`,
		},
		{
			"evidence link is not an image", "[x](evidence:1)",
			`{"type":"document","children":[{"type":"paragraph","children":[{"type":"text","text":"x (evidence:1)"}]}]}`,
		},
		{
			"link title", `[a](https://x.example/ "the title")`,
			`{"type":"document","children":[{"type":"paragraph","children":[{"type":"link","children":[{"type":"text","text":"a"}],"href":"https://x.example/","title":"the title"}]}]}`,
		},
		{"empty", "", `{"type":"document"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := mustJSON(t, Parse(tt.src)); got != tt.want {
				t.Errorf("Parse(%q)\n got %s\nwant %s", tt.src, got, tt.want)
			}
		})
	}
}

// xssCorpus are payloads that finding content legitimately contains. Each
// must come out as visible text or code, never as an element, attribute or
// URL a browser would act on.
var xssCorpus = []string{
	`<script>alert(1)</script>`,
	"<img src=x onerror=alert(1)>",
	"<svg/onload=alert(1)>",
	`<a href="javascript:alert(1)">x</a>`,
	`<iframe srcdoc="<script>alert(1)</script>">`,
	"<div>\n<script>alert(document.cookie)</script>\n</div>",
	`[click](javascript:alert(1))`,
	`[click](JaVaScRiPt:alert(1))`,
	"[click](java\tscript:alert(1))",
	`[click](  javascript:alert(1))`,
	`[click](&#106;avascript:alert(1))`,
	`[click](javascript&#58;alert(1))`,
	`[click](data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==)`,
	`[click](vbscript:msgbox)`,
	`[click](//evil.example/)`,
	`[click](/relative)`,
	`[click](https://user:pw@evil.example/)`,
	`<javascript:alert(1)>`,
	`![x](javascript:alert(1))`,
	`![x" onerror="alert(1)](https://x.example/a.png)`,
	"[ref]\n\n[ref]: javascript:alert(1)",
	"`<script>alert(1)</script>`",
	"```html\n<script>alert(1)</script>\n```",
	`{{7*7}} ${7*7} <%= 7*7 %> #{7*7}`,
	`' OR '1'='1' -- ` + "\x00",
	string(rune(0x202e)) + "txt.exe", // right-to-left override
	`<style>*{background:url(javascript:alert(1))}</style>`,
	`<math><mtext><table><mglyph><style><img src=x onerror=alert(1)>`,
	"<<script>script>alert(1)<</script>/script>",
	`[x](https://ok.example/ "title\" onmouseover=\"alert(1)")`,
}

func TestPayloadsStayText(t *testing.T) {
	t.Parallel()

	for _, src := range xssCorpus {
		doc := Parse(src)
		var text strings.Builder
		walk(doc, func(n Node) {
			switch n.Type {
			case TypeLink:
				if !strings.HasPrefix(n.Href, "https://") && !strings.HasPrefix(n.Href, "http://") && !strings.HasPrefix(n.Href, "mailto:") {
					t.Errorf("%q: link with href %q", src, n.Href)
				}
				if strings.Contains(strings.ToLower(n.Href), "script") {
					t.Errorf("%q: href %q", src, n.Href)
				}
			case TypeText, TypeCode, TypeCodeBlock:
				text.WriteString(n.Text)
			}
			text.WriteString(n.Title)
			if n.Text != "" && strings.ContainsRune(n.Text, 0) {
				t.Errorf("%q: NUL in text", src)
			}
		})
		// The payload is not lost: its characteristic part is visible.
		// (Template payloads like {{7*7}} lose their asterisks to emphasis,
		// as Markdown does; authors put payloads in code spans.)
		for _, marker := range []string{"alert", "{{7", "OR", "txt.exe", "msgbox", "evil.example", "relative"} {
			if strings.Contains(src, marker) && !strings.Contains(text.String(), marker) {
				t.Errorf("%q: %q vanished from the text: %q", src, marker, text.String())
			}
		}
	}
}

func TestRawHTMLBlockIsCode(t *testing.T) {
	t.Parallel()
	doc := Parse("<div>\n<script>alert(1)</script>\n</div>")
	if len(doc.Children) != 1 || doc.Children[0].Type != TypeCodeBlock || doc.Children[0].Lang != "html" ||
		!strings.Contains(doc.Children[0].Text, "<script>alert(1)</script>") {
		t.Errorf("html block = %s", mustJSON(t, doc))
	}
}

func TestSafeHref(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		dest string
		want bool
	}{
		{"https://example.com/a?b=c#d", true},
		{"http://example.com", true},
		{"mailto:soc@example.com", true},
		{"HTTPS://EXAMPLE.COM", true},
		{"javascript:alert(1)", false},
		{"data:text/html,x", false},
		{"//example.com", false},
		{"/path", false},
		{"https:///nohost", false},
		{"mailto:", false},
		{" https://example.com", false},
		{"https://exa\nmple.com", false},
		{"https://u:p@example.com", false},
		{"file:///etc/passwd", false},
	} {
		if _, got := SafeHref(c.dest); got != c.want {
			t.Errorf("SafeHref(%q) = %v, want %v", c.dest, got, c.want)
		}
	}
}

func TestDepthIsLimited(t *testing.T) {
	t.Parallel()
	doc := Parse(strings.Repeat("> ", 200) + "deep")
	depth := 0
	var measure func(Node, int)
	measure = func(n Node, d int) {
		depth = max(depth, d)
		for _, c := range n.Children {
			measure(c, d+1)
		}
	}
	measure(doc, 1)
	if depth > MaxDepth+2 {
		t.Errorf("depth %d > %d", depth, MaxDepth+2)
	}
	if !strings.Contains(mustJSON(t, doc), "deep") {
		t.Error("deep content lost")
	}
}

// Pathological inputs of the maximum field size (findings.MaxMarkdown) parse
// within a bound. The race detector slows parsing by an order of magnitude,
// so under it the inputs only have to finish.
func TestPathologicalInputs(t *testing.T) {
	t.Parallel()
	const n = 30000
	for name, src := range map[string]string{
		"brackets":   strings.Repeat("[", n),
		"emphasis":   strings.Repeat("*a", n/2),
		"backticks":  strings.Repeat("`", n),
		"links":      strings.Repeat("[a](", n/4),
		"lists":      strings.Repeat("- ", n/2) + "x",
		"html":       strings.Repeat("<a ", n/3),
		"table":      "|a|\n|-|\n" + strings.Repeat("|x|\n", n/4),
		"entities":   strings.Repeat("&#x", n/3),
		"underscore": strings.Repeat("_a", n/2),
	} {
		start := time.Now()
		_ = Parse(src)
		if d := time.Since(start); d > 2*time.Second && !raceEnabled {
			t.Errorf("%s: %v", name, d)
		}
	}
}

func TestEvidenceRefs(t *testing.T) {
	t.Parallel()

	doc := Parse("![a](evidence:2)\n\n- ![b](evidence:5) and ![c](evidence:2)\n\n> | t |\n> |---|\n> | ![d](evidence:7) |\n\n![e](https://x.example/e.png)")
	got := EvidenceRefs(doc)
	want := []int{2, 5, 2, 7}
	if len(got) != len(want) {
		t.Fatalf("refs = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("refs = %v, want %v", got, want)
		}
	}
	if refs := EvidenceRefs(Parse("no images")); len(refs) != 0 {
		t.Errorf("refs = %v, want none", refs)
	}
	for _, s := range []string{"evidence:1", "Evidence:1000000"} {
		if _, ok := EvidenceRef(s); !ok {
			t.Errorf("EvidenceRef(%q) refused", s)
		}
	}
	for _, s := range []string{"evidence:1000001", "evidence: 1", "evidence:+1", "xevidence:1", "evidence:١"} {
		if _, ok := EvidenceRef(s); ok {
			t.Errorf("EvidenceRef(%q) accepted", s)
		}
	}
}
