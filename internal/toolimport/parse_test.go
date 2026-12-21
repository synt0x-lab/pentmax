package toolimport

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
)

func parseFile(t *testing.T, name string) Result {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Parse(bytes.NewReader(b), 1<<20)
	if err != nil {
		t.Fatalf("Parse(%s): %v", name, err)
	}
	return res
}

func TestBurp(t *testing.T) {
	res := parseFile(t, "burp.xml")
	if res.Tool != ToolBurp || len(res.Findings) != 3 {
		t.Fatalf("tool %s, %d findings", res.Tool, len(res.Findings))
	}
	xss := res.Findings[0]
	if xss.Title != "Cross-site scripting (reflected)" || xss.Severity != "high" || xss.Confidence != "certain" ||
		!strings.HasPrefix(xss.Key, "burp:2097920:") {
		t.Errorf("xss = %+v", xss)
	}
	if len(xss.Assets) != 2 || xss.Assets[0] != (Asset{Type: "url", Value: "https://app.example.test/search"}) ||
		xss.Assets[1].Value != "https://app.example.test/profile" {
		t.Errorf("assets = %+v", xss.Assets)
	}
	for _, want := range []string{
		"Reflected cross-site scripting arises",
		"- Steal session tokens\n- Perform actions as the user",
		"\\<script\\>alert(1)\\</script\\>",
		"name parameter is reflected",
	} {
		if !strings.Contains(xss.Description, want) {
			t.Errorf("description lacks %q:\n%s", want, xss.Description)
		}
	}
	if !strings.Contains(xss.Recommendation, "`encode`") {
		t.Errorf("recommendation = %q", xss.Recommendation)
	}
	if !strings.Contains(xss.References, "[Cross-site scripting](<https://portswigger.net/web-security/cross-site-scripting>)") ||
		strings.Contains(xss.References, "javascript:") || !strings.Contains(xss.References, "Bad link") ||
		!strings.Contains(xss.References, "CWE-79") {
		t.Errorf("references = %q", xss.References)
	}
	ext := res.Findings[1]
	if ext.Confidence != "tentative" || ext.Severity != "low" || ext.Assets[0].Value != "http://legacy.example.test:8080/" {
		t.Errorf("extension issue = %+v", ext)
	}
	if res.Findings[2].Severity != "info" {
		t.Errorf("information issue = %+v", res.Findings[2])
	}
	if got := hostValues(res); got != "domain app.example.test|domain legacy.example.test" {
		t.Errorf("hosts = %s", got)
	}
	// Requests and responses (with the client's cookies) are never kept.
	b, _ := json.Marshal(res)
	if bytes.Contains(b, []byte("R0VUIC9zZWFyY2g")) || bytes.Contains(b, []byte("secret")) {
		t.Error("an HTTP request was kept")
	}
}

func TestNessus(t *testing.T) {
	res := parseFile(t, "scan.nessus")
	if res.Tool != ToolNessus || len(res.Findings) != 3 {
		t.Fatalf("tool %s, %d findings", res.Tool, len(res.Findings))
	}
	info, cert, ssh := res.Findings[0], res.Findings[1], res.Findings[2]
	if info.Key != "nessus:19506" || info.Severity != "info" || len(info.Assets) != 1 || info.Assets[0] != (Asset{Type: "ip", Value: "192.0.2.20"}) {
		t.Errorf("info = %+v", info)
	}
	// CVSS 3.0 is not scored: the tool's severity stays.
	if cert.Severity != "medium" || cert.CVSS != "" || len(cert.Assets) != 2 || cert.Assets[1] != (Asset{Type: "ip", Value: "192.0.2.21", Ports: "443"}) {
		t.Errorf("cert = %+v", cert)
	}
	for _, want := range []string{
		"The SSL certificate for this service cannot be trusted.",
		"- First, the top of the certificate chain",
		"Second host output.",
		"|-Subject : CN=db.example.test",
	} {
		if !strings.Contains(cert.Description, want) {
			t.Errorf("description lacks %q:\n%s", want, cert.Description)
		}
	}
	if !strings.Contains(cert.References, "<https://en.wikipedia.org/wiki/X.509>") ||
		!strings.Contains(cert.References, "<https://www.tenable.com/plugins/nessus/51192>") {
		t.Errorf("references = %q", cert.References)
	}
	// CVSS 3.1 decides the severity.
	if ssh.CVSS != "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N" || ssh.Severity != "medium" ||
		!strings.Contains(ssh.References, "CVE-2023-48795") || !strings.Contains(ssh.Description, "\\*Terrapin\\*") {
		t.Errorf("ssh = %+v", ssh)
	}
	if got := hostValues(res); got != "ip 192.0.2.20|domain db.example.test|ip 192.0.2.21" {
		t.Errorf("hosts = %s", got)
	}
	b, _ := json.Marshal(res)
	if bytes.Contains(b, []byte("never-read")) {
		t.Error("the scan policy was kept")
	}
}

func TestNmap(t *testing.T) {
	res := parseFile(t, "nmap.xml")
	if res.Tool != ToolNmap || len(res.Findings) != 0 {
		t.Fatalf("tool %s, %d findings", res.Tool, len(res.Findings))
	}
	if got := hostValues(res); got != "ip 192.0.2.30 22,443|domain web.example.test 22,443|ip 2001:db8::1" {
		t.Errorf("hosts = %s", got)
	}
}

func hostValues(res Result) string {
	var out []string
	for _, h := range res.Hosts {
		s := h.Type + " " + h.Value
		if h.Ports != "" {
			s += " " + h.Ports
		}
		out = append(out, s)
	}
	return strings.Join(out, "|")
}

const nmapHost = `<nmaprun><host><address addr="192.0.2.1" addrtype="ipv4"/></host></nmaprun>`

func TestRefusedFiles(t *testing.T) {
	deep := "<nmaprun>" + strings.Repeat("<a>", MaxDepth) + strings.Repeat("</a>", MaxDepth) + "</nmaprun>"
	attrs := "<nmaprun"
	for i := range MaxAttributes + 1 {
		attrs += " a" + string(rune('a'+i%26)) + strings.Repeat("x", i/26) + `="1"`
	}
	attrs += "/>"
	cases := []struct {
		name, xml, reason string
		line              int
	}{
		{"empty", "", ReasonEmpty, 1},
		{"blank", "  \n ", ReasonEmpty, 2},
		{"unknown root", "<report/>", ReasonUnknownFormat, 1},
		{"not xml", "Host,Port\n10.0.0.1,22", ReasonMalformed, 2},
		{"truncated", "<issues><issue><name>x</name>", ReasonMalformed, 1},
		{"mismatched", "<nmaprun><host></nmaprun>", ReasonMalformed, 1},
		{"no hosts", "<nmaprun><host><status state=\"down\"/></host></nmaprun>", ReasonEmpty, 1},
		{"second root", nmapHost + "<nmaprun/>", ReasonMalformed, 1},
		{"text after root", nmapHost + "x", ReasonMalformed, 1},
		{"external entity", `<?xml version="1.0"?>
<!DOCTYPE issues [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<issues><issue><name>&xxe;</name></issue></issues>`, ReasonMalformed, 3},
		{"billion laughs", `<?xml version="1.0"?>
<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;">]>
<issues><issue><name>&lol2;</name></issue></issues>`, ReasonMalformed, 3},
		{"too deep", deep, ReasonTooDeep, 1},
		{"too many attributes", attrs, ReasonTooManyAttributes, 1},
		{"encoding", `<?xml version="1.0" encoding="UTF-16"?><nmaprun/>`, ReasonUnsupportedEncoding, 1},
		{"invalid utf-8", "<issues><issue><name>\xff</name></issue></issues>", ReasonMalformed, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(c.xml), 1<<20)
			var fe *FileError
			if !errors.As(err, &fe) || fe.Reason != c.reason || fe.Line != c.line {
				t.Errorf("err = %v, want %s at line %d", err, c.reason, c.line)
			}
		})
	}
}

// TestDTDIsNeverInterpreted: an external DTD and a parameter entity are
// passed over as a directive. Nothing is fetched (the host is a
// documentation address that would hang or fail) and the document reads
// as if they were absent.
func TestDTDIsNeverInterpreted(t *testing.T) {
	for _, doctype := range []string{
		`<!DOCTYPE nmaprun SYSTEM "http://192.0.2.1/nmap.dtd">`,
		`<!DOCTYPE nmaprun [<!ENTITY % ext SYSTEM "http://192.0.2.1/x.dtd"> %ext;]>`,
		`<!DOCTYPE nmaprun PUBLIC "-//x//EN" "file:///etc/passwd">`,
	} {
		res, err := Parse(strings.NewReader(`<?xml version="1.0"?>`+doctype+nmapHost), 1<<20)
		if err != nil || len(res.Hosts) == 0 {
			t.Errorf("%s: %v %+v", doctype, err, res)
		}
	}
}

func TestSizeLimits(t *testing.T) {
	small := "<nmaprun><host><address addr=\"192.0.2.1\" addrtype=\"ipv4\"/></host></nmaprun>"
	if _, err := Parse(strings.NewReader(small), int64(len(small))); err != nil {
		t.Errorf("a file of exactly the limit: %v", err)
	}
	var fe *FileError
	if _, err := Parse(strings.NewReader(small), int64(len(small)-1)); !errors.As(err, &fe) || fe.Reason != ReasonTooLarge {
		t.Errorf("a file over the limit: %v", err)
	}
	// The decoder reads ahead, so the limit holds to within its buffer.
	huge := "<nmaprun><x>" + strings.Repeat("a", MaxTokenBytes+64<<10) + "</x></nmaprun>"
	if _, err := Parse(strings.NewReader(huge), 64<<20); !errors.As(err, &fe) || fe.Reason != ReasonTokenTooLarge {
		t.Errorf("a huge text: %v", err)
	}
	var many strings.Builder
	many.WriteString("<nmaprun>")
	for range MaxElements {
		many.WriteString("<a/>")
	}
	many.WriteString("</nmaprun>")
	if _, err := Parse(strings.NewReader(many.String()), 64<<20); !errors.As(err, &fe) || fe.Reason != ReasonTooManyElements {
		t.Errorf("too many elements: %v", err)
	}
	// One record with more text than a record may keep (each text below the
	// token limit).
	var rec strings.Builder
	rec.WriteString("<issues><issue>")
	chunk := strings.Repeat("b", 1<<20)
	for range MaxRecordBytes>>20 + 1 {
		rec.WriteString("<issueDetail>" + chunk + "</issueDetail>")
	}
	rec.WriteString("</issue></issues>")
	if _, err := Parse(strings.NewReader(rec.String()), 64<<20); !errors.As(err, &fe) || fe.Reason != ReasonRecordTooLarge {
		t.Errorf("a huge record: %v", err)
	}
}

func TestTooMuchKeptText(t *testing.T) {
	var b strings.Builder
	b.WriteString("<issues>")
	text := strings.Repeat("c", 1<<20)
	for i := range MaxKeptBytes>>20 + 2 {
		b.WriteString("<issue><type>1</type><name>Issue " + strings.Repeat("x", i+1) + "</name><severity>Low</severity>" +
			"<host>https://a.example.test</host><path>/</path><issueBackground>" + text + "</issueBackground></issue>")
	}
	b.WriteString("</issues>")
	var fe *FileError
	if _, err := Parse(strings.NewReader(b.String()), 64<<20); !errors.As(err, &fe) || fe.Reason != ReasonTooMuchText {
		t.Errorf("err = %v", err)
	}
}

func TestTooManyFindingsAndHosts(t *testing.T) {
	var b strings.Builder
	b.WriteString("<NessusClientData_v2><Report><ReportHost name=\"192.0.2.1\">")
	for i := range MaxFindings + 1 {
		b.WriteString(`<ReportItem port="0" severity="1" pluginID="` + itoa(i+1) + `" pluginName="P"/>`)
	}
	b.WriteString("</ReportHost></Report></NessusClientData_v2>")
	var fe *FileError
	if _, err := Parse(strings.NewReader(b.String()), 64<<20); !errors.As(err, &fe) || fe.Reason != ReasonTooManyFindings {
		t.Errorf("findings: %v", err)
	}
	b.Reset()
	b.WriteString("<nmaprun>")
	for i := range MaxHosts + 1 {
		b.WriteString(`<host><address addr="10.0.` + itoa(i/256) + "." + itoa(i%256) + `" addrtype="ipv4"/></host>`)
	}
	b.WriteString("</nmaprun>")
	if _, err := Parse(strings.NewReader(b.String()), 64<<20); !errors.As(err, &fe) || fe.Reason != ReasonTooManyHosts {
		t.Errorf("hosts: %v", err)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

func TestAssetOverflowAndInvalidHosts(t *testing.T) {
	var b strings.Builder
	b.WriteString("<NessusClientData_v2><Report>")
	for i := range 103 {
		b.WriteString(`<ReportHost name="10.1.0.` + itoa(i) + `"><ReportItem port="80" severity="2" pluginID="7" pluginName="P"/></ReportHost>`)
	}
	b.WriteString(`<ReportHost name="bad_host!"><ReportItem port="80" severity="2" pluginID="7" pluginName="P"/></ReportHost>`)
	b.WriteString("</Report></NessusClientData_v2>")
	res, err := Parse(strings.NewReader(b.String()), 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	f := res.Findings[0]
	if len(f.Assets) != 100 || f.ExtraAssets != 3 || res.SkippedAssets != 1 {
		t.Fatalf("%d assets, %d extra, %d skipped", len(f.Assets), f.ExtraAssets, res.SkippedAssets)
	}
	for _, want := range []string{"10.1.0.102 (ports 80)", "bad\\_host\\! (80)"} {
		if !strings.Contains(f.Description, want) {
			t.Errorf("description lacks %q:\n%s", want, f.Description)
		}
	}
}

func TestUnknownSeverity(t *testing.T) {
	res, err := Parse(strings.NewReader(`<issues><issue><type>1</type><name>X</name><severity>False positive</severity>`+
		`<host>https://a.example.test</host><path>/</path></issue></issues>`), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if p := res.Findings[0].Problem; p == nil || p.Field != "severity" || p.Reason != "unknown_severity" {
		t.Errorf("problem = %+v", p)
	}
}

func TestLatin1(t *testing.T) {
	res, err := Parse(strings.NewReader("<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><issues><issue><type>1</type><name>Caf\xe9</name>"+
		"<severity>Low</severity><host>https://a.example.test</host><path>/</path></issue></issues>"), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Title != "Café" {
		t.Errorf("title = %q", res.Findings[0].Title)
	}
}

func TestControlCharactersStayVisible(t *testing.T) {
	bidi := string(rune(0x202E))
	res, err := Parse(strings.NewReader("<issues><issue><type>1</type><name>A"+bidi+"B</name><severity>Low</severity>"+
		"<host>https://a.example.test</host><path>/</path><issueBackground>x&#x9b;31my</issueBackground></issue></issues>"), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	f := res.Findings[0]
	if f.Title != "A[U+202E]B" || !strings.Contains(f.Description, `x\[U+009B\]31my`) {
		t.Errorf("title %q, description %q", f.Title, f.Description)
	}
}
