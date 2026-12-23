package report

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"time"

	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// hostileMarkdown uses every node type of the tree and puts Typst, HTML and
// Markdown-looking text where only text belongs. The sample data and the
// tests of the report data share it.
const hostileMarkdown = "Typst #eval(\"1+1\") and #read(\"/etc/passwd\") and $x^2$ and @ref <label> \\#escaped\n" +
	"HTML <script>alert(1)</script> <img src=x onerror=alert(1)> *em #e* **strong #s** ~~strike #k~~  \n" +
	"after a hard break\n\n" +
	"<div onclick=\"x()\">block html</div>\n\n" +
	"`#raw(\"code\") ] [` inline code\n\n" +
	"```typ\n#panic(\"boom\")\n= Not a heading\n\tindented #{1}\n```\n\n" +
	"```json\n{\"a\":\"#eval(1)\",\"long\":\"" + longCodeRun + "\",\"n\":[1,2,3]}\n```\n\n" +
	"[click](javascript:alert(1)) and [text](https://example.com/a?b=c) and https://auto.example.org/p\n\n" +
	"| a | #b |\n|:---|---:|\n| *x* | `y` |\n\n" +
	"- [x] task #done\n- plain item\n\n" +
	"0. zero #z\n1. one\n\n" +
	"> quote #quote\n\n" +
	"---\n\n" +
	"# Heading #h\n\n" +
	"![alt #e](evidence:1) ![other](https://evil.example/x.png) ![gone](evidence:9)\n\n" +
	"Z" + "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"

// longCodeRun is a token of a highlighted code block too long for a line.
const longCodeRun = "YYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYY"

// sampleImage is a small gradient, the evidence image of the sample data.
func sampleImage() []byte {
	img := image.NewNRGBA(image.Rect(0, 0, 320, 180))
	for y := range 180 {
		for x := range 320 {
			img.Set(x, y, color.NRGBA{R: uint8(x * 255 / 320), G: uint8(y * 255 / 180), B: 160, A: 255})
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		panic(err) // encoding to memory does not fail
	}
	return b.Bytes()
}

// Sample returns made-up report data in locale for previewing a template:
// every severity, status and coverage, a scored and an unscored
// finding, a finding with the hostile document of the report data tests, one
// evidence image and one piece of evidence without an image. It holds no
// client data.
func Sample(locale string, generatedAt time.Time) *Snapshot {
	at := func(day, hour int) Time { return At(time.Date(2026, 3, day, hour, 0, 0, 0, time.UTC)) }
	md := markdown.Parse
	empty := md("")
	critical := &CVSS{
		Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Score: "9.8", ScoreTenths: 98,
		Rating: "critical", Kind: "base",
	}
	medium := &CVSS{
		Version: "4.0", Vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:A/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N", Score: "5.1", ScoreTenths: 51,
		Rating: "medium", Kind: "base",
	}
	findings := []Finding{
		{
			Title: "SQL injection in the login form", Severity: "critical", SeveritySource: "cvss", CVSS: critical,
			CWE:    &CWE{ID: 89, Name: "Improper Neutralization of Special Elements used in an SQL Command"},
			Status: "final", Approved: true,
			Description: md("The `username` parameter of `POST /login` is concatenated into a SQL query.\n\n" +
				"![Error page with the database message](evidence:1)"),
			Impact:         md("An attacker can read and change **every record** of the application's database."),
			Recommendation: md("Use parameterized queries for every database access.\n\n1. Fix the login query.\n2. Review the other queries."),
			References:     md("- [OWASP: SQL Injection](https://owasp.org/www-community/attacks/SQL_Injection)\n- CWE-89"),
			Assets:         []Asset{{Type: "url", Target: "https://app.example.com/login", Coverage: "in_scope"}},
			Evidence: []Evidence{
				{
					Number: 1, Caption: "Database error after a single quote", FileName: "sqli-error.png",
					Image: &Image{Path: "evidence/f1-e1.png", Format: "png", Width: 320, Height: 180},
				},
				{Number: 2, Caption: "Request and response", FileName: "sqli-request.txt", Missing: "not_image"},
			},
		},
		{
			Title:    "Hostile content: #eval(\"1+1\") <script>alert(1)</script> \u202e{{7*7}}",
			Severity: "high", SeveritySource: "manual", SeverityReason: "Rated by hand: // #panic(\"no\") $x$",
			Status:      "in_review",
			Description: md(hostileMarkdown), Impact: md("Shown as text: `#read(\"/etc/passwd\")`"),
			Recommendation: empty, References: empty,
			Assets: []Asset{{Type: "other", Target: "#{1+1} <b>x</b>", Coverage: "not_in_scope"}},
			Evidence: []Evidence{
				{Number: 1, Caption: "#figure() ] caption", FileName: "evil[1].png #x", Missing: "too_large"},
			},
		},
		{
			Title: "Session cookie without the Secure attribute", Severity: "medium", SeveritySource: "cvss", CVSS: medium,
			CWE:    &CWE{ID: 614, Name: "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute"},
			Status: "final", Approved: false,
			Description: md("The `session` cookie is sent without `Secure`."), Impact: md("The cookie can leak over plain HTTP."),
			Recommendation: md("Set `Secure`, `HttpOnly` and `SameSite=Lax`."), References: empty,
			Assets: []Asset{{Type: "domain", Target: "app.example.com", Ports: "443", Coverage: "in_scope"}},
		},
		{
			Title: "Outdated TLS configuration on a legacy host", Severity: "low", SeveritySource: "manual",
			Status: "draft", Description: md("TLS 1.0 is enabled."), Impact: md("Weak protocol versions."),
			Recommendation: md("Disable TLS 1.0 and 1.1."), References: empty,
			Assets: []Asset{{Type: "domain", Target: "legacy.example.com", Coverage: "out_of_scope"}},
		},
		{
			Title: "Server version in HTTP headers", Severity: "info", SeveritySource: "manual",
			Status: "final", Approved: true, Description: md("`Server: nginx/1.18.0`"), Impact: empty,
			Recommendation: md("Remove the version from the `Server` header."), References: empty,
			Assets: []Asset{},
		},
	}
	var counts SeverityCounts
	for i := range findings {
		f := &findings[i]
		f.Ref = i + 1
		f.ID = sampleID(i + 1)
		if f.Evidence == nil {
			f.Evidence = []Evidence{}
		}
		switch f.Severity {
		case "critical":
			counts.Critical++
		case "high":
			counts.High++
		case "medium":
			counts.Medium++
		case "low":
			counts.Low++
		default:
			counts.Info++
		}
	}
	d := Data{
		Schema: SchemaVersion, Kind: KindReport, GeneratedAt: At(generatedAt), Locale: locale,
		Options: Options{IncludeAuthorizations: true, IncludeCWE: true},
		Engagement: Engagement{
			ID: sampleID(0), Name: "Sample web application test", State: "reporting",
			Client: Client{Name: "Example Corp"}, Owner: Person{Name: "Alex Tester"},
			Team: []Person{{Name: "Alex Tester"}, {Name: "Sam Reviewer"}},
		},
		ManagementSummary: md(sampleSummary),
		Scope: []ScopeItem{
			{Type: "url", Target: "https://app.example.com", InScope: true},
			{Type: "domain", Target: "app.example.com", Ports: "443", InScope: true},
			{Type: "domain", Target: "legacy.example.com", InScope: false},
		},
		TestingWindows: []Window{{StartsAt: at(2, 8), EndsAt: at(13, 18)}},
		Authorizations: []Authorization{{
			Type: "signed_document", GrantedBy: "Jordan Lee, CISO of Example Corp", GrantedAt: at(1, 9),
			ValidFrom: new(at(2, 0)), ValidUntil: new(at(31, 0)), Documents: 1,
		}},
		Findings: findings,
		Summary:  Summary{Findings: len(findings), BySeverity: counts},
	}
	validate.MakeVisible(&d)
	return &Snapshot{
		Data:   d,
		images: []imageRef{{path: "evidence/f1-e1.png", contentType: "image/png", content: sampleImage()}},
	}
}

// SampleFor returns the sample data of a kind (Sample, RetestSample).
func SampleFor(kind, locale string, generatedAt time.Time) *Snapshot {
	if kind == KindRetest {
		return RetestSample(locale, generatedAt)
	}
	return Sample(locale, generatedAt)
}

// SampleOriginalSHA256 is the PDF SHA-256 of the original report in
// RetestSample.
const SampleOriginalSHA256 = "3f1c2a9b8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928170f6e5d4c"

// RetestSample returns made-up retest report data in locale for previewing a
// retest template: every result, a note with an evidence image,
// one piece of evidence without an image and a result with the hostile
// document of the report data tests. It holds no client data.
func RetestSample(locale string, generatedAt time.Time) *Snapshot {
	at := func(month time.Month, day, hour int) Time {
		return At(time.Date(2026, month, day, hour, 0, 0, 0, time.UTC))
	}
	md := markdown.Parse
	results := []Result{
		{
			Ref: 1, Title: "SQL injection in the login form", Severity: "critical", Result: resultResolved,
			TestedBy: Person{Name: "Alex Tester"}, TestedAt: at(5, 6, 10),
			Note: md("The login query is parameterized now; the payloads of the original test return the normal error page.\n\n" +
				"![Login with a single quote](evidence:1)"),
			Evidence: []Evidence{
				{
					Number: 1, Caption: "Normal error page after a single quote", FileName: "retest-sqli.png",
					Image: &Image{Path: "evidence/r1-f1-e1.png", Format: "png", Width: 320, Height: 180},
				},
				{Number: 2, Caption: "Request and response", FileName: "retest-request.txt", Missing: "not_image"},
			},
		},
		{
			Ref: 2, Title: "Hostile content: #eval(\"1+1\") <script>alert(1)</script> \u202e{{7*7}}", Severity: "high",
			Result: resultNotResolved, TestedBy: Person{Name: "Sam Reviewer #{x}"}, TestedAt: at(5, 6, 11),
			Note:     md(hostileMarkdown),
			Evidence: []Evidence{{Number: 1, Caption: "#figure() ] caption", FileName: "evil[1].png #x", Missing: "too_large"}},
		},
		{
			Ref: 3, Title: "Session cookie without the Secure attribute", Severity: "medium", Result: resultNotTested,
			TestedBy: Person{Name: "Alex Tester"}, TestedAt: at(5, 6, 12),
			Note:     md("The host was not reachable during the retest window."),
			Evidence: []Evidence{},
		},
	}
	d := RetestData{
		Schema: SchemaVersion, Kind: KindRetest, GeneratedAt: At(generatedAt), Locale: locale,
		Engagement: Engagement{
			ID: sampleID(0), Name: "Sample web application test", State: "remediation",
			Client: Client{Name: "Example Corp"}, Owner: Person{Name: "Alex Tester"},
			Team: []Person{{Name: "Alex Tester"}, {Name: "Sam Reviewer"}},
		},
		Original: Original{
			Number: 3, GeneratedAt: at(3, 20, 9), FinalizedAt: at(3, 21, 15),
			PDFSHA256: SampleOriginalSHA256, DataSHA256: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
			Template: "default", TemplateVersion: 1,
		},
		Round: Round{
			Number: 1, RequestedVia: "portal", RequestedAt: at(5, 2, 9), StartedAt: at(5, 6, 8), CompletedAt: at(5, 6, 17),
		},
		Results: results,
		Summary: RetestSummary{Findings: 3, Resolved: 1, NotResolved: 1, NotTested: 1},
	}
	validate.MakeVisible(&d)
	return &Snapshot{
		Retest: &d,
		images: []imageRef{{path: "evidence/r1-f1-e1.png", contentType: "image/png", content: sampleImage()}},
	}
}

// sampleSummary is the written management summary of the sample data, with
// text that would be Typst markup if it were ever evaluated.
const sampleSummary = "The web application of Example Corp was tested in March 2026. " +
	"The login form allows **SQL injection**, which exposes every record of the database. " +
	"Summary markup stays text: #eval(\"2+2\") $y$ <i>z</i>\n\n" +
	"We recommend fixing the critical finding before the next release."

// sampleID is a fixed UUID for the sample data.
func sampleID(n int) string {
	const base = "00000000-0000-4000-8000-000000000000"
	s := []byte(base)
	digits := "0123456789abcdef"
	s[len(s)-1] = digits[n%16]
	s[len(s)-2] = digits[n/16%16]
	return string(s)
}
