package toolimport

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// FuzzParse feeds mutated tool files to the parser: it must never panic,
// a refused file must carry a known reason, and an accepted one must yield
// findings whose texts pass the validation of findings and whose links are
// web links only.
func FuzzParse(f *testing.F) {
	for _, name := range []string{"burp.xml", "scan.nessus", "nmap.xml"} {
		b, err := os.ReadFile("testdata/" + name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	for _, s := range []string{
		"", "<issues/>", nmapHost,
		`<!DOCTYPE x [<!ENTITY a "b">]><issues><issue><name>&a;</name></issue></issues>`,
		"<issues><issue><type>1</type><name>n</name><severity>High</severity><host>https://h.test</host><path>/p</path>" +
			"<issueDetail><![CDATA[<ul><li><a href='https://x.test'>x</a><pre>```</pre></li></ul>]]></issueDetail></issue></issues>",
		`<NessusClientData_v2><Report><ReportHost name="h.test"><ReportItem port="1" severity="4" pluginID="1" pluginName="p">` +
			`<plugin_output>` + "`````" + `</plugin_output><cvss4_vector>CVSS:4.0/AV:N</cvss4_vector></ReportItem></ReportHost></Report></NessusClientData_v2>`,
	} {
		f.Add([]byte(s))
	}
	known := map[string]bool{
		ReasonMalformed: true, ReasonUnknownFormat: true, ReasonUnsupportedEncoding: true, ReasonTooLarge: true,
		ReasonTooDeep: true, ReasonTooManyElements: true, ReasonTooManyAttributes: true, ReasonTokenTooLarge: true,
		ReasonRecordTooLarge: true, ReasonTooMuchText: true, ReasonTooManyFindings: true, ReasonTooManyHosts: true,
		ReasonEmpty: true,
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		res, err := Parse(bytes.NewReader(data), 1<<20)
		if err != nil {
			var fe *FileError
			if !errors.As(err, &fe) || !known[fe.Reason] || fe.Line < 0 {
				t.Fatalf("err = %v", err)
			}
			return
		}
		if len(res.Findings) > MaxFindings || len(res.Hosts) > MaxHosts {
			t.Fatalf("%d findings, %d hosts", len(res.Findings), len(res.Hosts))
		}
		for _, fd := range res.Findings {
			checkFinding(t, fd)
		}
		for _, h := range res.Hosts {
			if h.Value == "" || !utf8.ValidString(h.Value) {
				t.Fatalf("host = %+v", h)
			}
		}
	})
}

func checkFinding(t *testing.T, fd Finding) {
	t.Helper()
	if _, ok := validate.Line(fd.Title, 1, findings.MaxTitle); !ok {
		t.Fatalf("title %q", fd.Title)
	}
	if len(fd.Assets) > findings.MaxAssets {
		t.Fatalf("%d assets", len(fd.Assets))
	}
	for _, md := range []string{fd.Description, fd.Impact, fd.Recommendation, fd.References} {
		if _, ok := validate.Markdown(md, findings.MaxMarkdown); !ok {
			t.Fatalf("field does not validate (%d characters):\n%s", utf8.RuneCountInString(md), md)
		}
		checkLinks(t, markdown.Parse(md))
	}
}

func checkLinks(t *testing.T, n markdown.Node) {
	t.Helper()
	// Web links, and mail links the parser makes of addresses in text.
	if n.Type == markdown.TypeLink && !strings.HasPrefix(n.Href, "https://") && !strings.HasPrefix(n.Href, "http://") &&
		!strings.HasPrefix(n.Href, "mailto:") {
		t.Fatalf("link to %q", n.Href)
	}
	if n.Type == markdown.TypeEvidence {
		t.Fatalf("evidence reference")
	}
	for _, c := range n.Children {
		checkLinks(t, c)
	}
}

// FuzzHTMLText checks the HTML conversion alone: any input gives valid
// Markdown with web links only.
func FuzzHTMLText(f *testing.F) {
	for _, s := range []string{
		"<p>a</p>", "<ul><li>x<ol><li>y</li></ol></li></ul>", `<a href="https://e.test">l</a>`, "<pre>```</pre>",
		"<code>`</code>", `<a href="mailto:x@y">m</a>`, "<!-- c", "<a href='", "&#0;&#x202E;", "1. x<br>- y<br># z",
		"![i](evidence:1)", "<b>![i](evidence:1)</b>",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		md := htmlText(s)
		if !utf8.ValidString(md) || strings.IndexFunc(md, validate.ForbiddenInText) >= 0 {
			t.Fatalf("output %q", md)
		}
		checkLinks(t, markdown.Parse(md))
		checkLinks(t, markdown.Parse(plainText(s)))
	})
}
