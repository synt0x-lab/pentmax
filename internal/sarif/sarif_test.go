package sarif

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/synt0x-lab/pentmax/internal/cvss"
	"github.com/synt0x-lab/pentmax/internal/cwe"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/markdown"
)

var update = flag.Bool("update", false, "rewrite testdata/sample.sarif")

const schemaSHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"

func officialSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "sarif-schema-2.1.0.json"))
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != schemaSHA256 {
		t.Fatal("the schema is not the pinned official one")
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.UseLoader(jsonschema.SchemeURLLoader{}) // nothing is loaded
	c.AssertFormat()
	if err := c.AddResource(SchemaURI, doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile(SchemaURI)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func validateFile(t *testing.T, s *jsonschema.Schema, content []byte) error {
	t.Helper()
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	return s.Validate(v)
}

func text(t *testing.T, md string) string {
	t.Helper()
	s, err := plainText(markdown.Parse(md))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func score(t *testing.T, vector string) *cvss.Score {
	t.Helper()
	s, err := cvss.Parse(vector)
	if err != nil {
		t.Fatal(err)
	}
	return &s
}

func weakness(n int) *cwe.Entry {
	e := cwe.Describe(n)
	return &e
}

// sample is an invented engagement with one finding of every kind that
// matters to a reader of the file.
func sample(t *testing.T) *data {
	t.Helper()
	eid, err := id.Parse("0190a5e4-7b1c-7d2e-8f3a-1234567890a0")
	if err != nil {
		t.Fatal(err)
	}
	return &data{engagement: eid, locale: "en", findings: []finding{
		{
			id: "0190a5e4-7b1c-7d2e-8f3a-1234567890b1", title: "SQL injection in the product search", severity: findings.SeverityCritical,
			cvss: score(t, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), cwe: weakness(89), status: "final", remediation: "open",
			description: text(t, "The parameter `q` goes **unchanged** into a query:\n\n```http\nGET /search?q=' OR 1=1-- HTTP/1.1\nHost: shop.example.test\n```\n\n![q parameter, screenshot-acme.png](evidence:3)"),
			impact:      text(t, "An attacker reads every order."), recommendation: text(t, "1. Use parameterized queries.\n2. Limit the database user."),
			references: text(t, "- [OWASP: SQL injection](https://owasp.org/www-community/attacks/SQL_Injection)"),
			assets:     []asset{{"url", "https://shop.example.test/search", ""}, {"domain", "api.example.test", "443,8443"}},
		},
		{
			id: "0190a5e4-7b1c-7d2e-8f3a-1234567890b2", title: "Reflected script in the {{name}} field: <script>alert(1)</script>",
			severity: findings.SeverityMedium, cvss: score(t, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N"),
			cwe: weakness(79), status: "final", remediation: "resolved",
			description:    text(t, "The page shows `<script>alert(document.domain)</script>` as it is, and evaluates {{7*7}}."),
			recommendation: text(t, "Encode output."),
			assets:         []asset{{"url", "https://shop.example.test/profile", ""}},
		},
		{
			id: "0190a5e4-7b1c-7d2e-8f3a-1234567890b3", title: "Outdated TLS versions", severity: findings.SeverityLow, status: "final",
			remediation: "risk_accepted", description: text(t, "The server accepts TLS 1.0."), assets: []asset{{"ip", "192.0.2.15", "443"}},
		},
		{
			id: "0190a5e4-7b1c-7d2e-8f3a-1234567890b4", title: "Version in a response header", severity: findings.SeverityInfo,
			cwe: weakness(999999), status: "final", remediation: "not_resolved",
		},
		{
			id: "0190a5e4-7b1c-7d2e-8f3a-1234567890b5", title: "Stored script in comments", severity: findings.SeverityHigh,
			cwe: weakness(79), status: "final", remediation: "retest_pending", description: text(t, "Comments keep `<img onerror>`."),
		},
		{ // overridden: the score alone says critical
			id: "0190a5e4-7b1c-7d2e-8f3a-1234567890b6", title: "Default password on an isolated test system", severity: findings.SeverityMedium,
			cvss: score(t, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), cwe: weakness(1392), status: "final", remediation: "open",
			description: text(t, "The account `admin` has the password of the manual."),
		},
	}}
}

func encoded(t *testing.T, d *data) ([]byte, sarifLog) {
	t.Helper()
	b, err := d.encode("v0.0.0-sample")
	if err != nil {
		t.Fatal(err)
	}
	var l sarifLog
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&l); err != nil {
		t.Fatal(err)
	}
	return b, l
}

func TestSample(t *testing.T) {
	t.Parallel()
	b, l := encoded(t, sample(t))
	if err := validateFile(t, officialSchema(t), b); err != nil {
		t.Errorf("not valid SARIF: %v", err)
	}
	path := filepath.Join("testdata", "sample.sarif")
	if *update {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, want) {
		t.Error("the export changed; look at it, then run with -update")
	}
	for range 5 {
		if again, _ := encoded(t, sample(t)); !bytes.Equal(again, b) {
			t.Fatal("the same findings gave another file")
		}
	}

	r := l.Runs[0]
	var levels, states, scores []string
	for i, res := range r.Results {
		rl := r.Tool.Driver.Rules[res.RuleIndex]
		if rl.ID != res.RuleID || res.RuleIndex != i || res.Fingerprints.FindingID != res.RuleID || rl.DefaultConfiguration.Level != res.Level {
			t.Errorf("result %d does not fit its rule", i)
		}
		levels, states = append(levels, res.Level), append(states, res.Properties.RemediationStatus)
		if res.Properties.Tags[0] != "remediation/"+res.Properties.RemediationStatus {
			t.Errorf("tags = %v", res.Properties.Tags)
		}
		if rl.Properties != nil {
			scores = append(scores, rl.Properties.SecuritySeverity)
		}
	}
	if want := []string{"error", "warning", "note", "note", "error", "warning"}; !slices.Equal(levels, want) {
		t.Errorf("levels = %v", levels)
	}
	if want := []string{"open", "resolved", "risk_accepted", "not_resolved", "retest_pending", "open"}; !slices.Equal(states, want) {
		t.Errorf("states = %v", states)
	}
	// Only findings with a stored score that agrees with the severity have one;
	// the overridden one keeps its score as a property.
	if last := r.Results[5]; r.Tool.Driver.Rules[5].Properties != nil || last.Properties.CVSS == nil || last.Properties.CVSS.Score != "9.8" {
		t.Errorf("overridden severity: rule %+v, result %+v", r.Tool.Driver.Rules[5].Properties, last.Properties.CVSS)
	}
	if len(scores) != 2 || scores[0] != "9.8" {
		t.Errorf("scores = %v", scores)
	}
	for _, never := range []string{"suppressions", "baselineState", "markdown", "screenshot-acme", "q parameter"} {
		if bytes.Contains(b, []byte(never)) {
			t.Errorf("the file holds %q", never)
		}
	}
	if !strings.Contains(r.Tool.Driver.Rules[0].FullDescription.Text, "(evidence 3, not included in this file)") {
		t.Error("the evidence reference is not explained")
	}
	if got := r.Results[1].Message.Text; got != "Reflected script in the {{{{name}}}} field: <script>alert(1)</script>" {
		t.Errorf("message = %q", got)
	}
}

func TestTaxonomy(t *testing.T) {
	t.Parallel()
	s := officialSchema(t)
	d := sample(t)
	_, l := encoded(t, d)
	r := l.Runs[0]
	if len(r.Taxonomies) != 1 || r.Taxonomies[0].Version != cwe.Version() || r.Taxonomies[0].IsComprehensive {
		t.Fatalf("taxonomies = %+v", r.Taxonomies)
	}
	taxa := r.Taxonomies[0].Taxa
	if len(taxa) != 3 || taxa[0].ID != "79" || taxa[1].ID != "89" || taxa[2].ID != "1392" {
		t.Errorf("taxa = %+v, want the three in use by number", taxa)
	}
	for i, want := range []string{"89", "79", "", "", "79", "1392"} {
		got := ""
		if ref := r.Results[i].Taxa; len(ref) > 0 {
			got = taxa[ref[0].Index].ID
			if ref[0].ID != got {
				t.Errorf("result %d refers to %s by the index of %s", i, ref[0].ID, got)
			}
		}
		if got != want {
			t.Errorf("result %d: CWE %q, want %q", i, got, want)
		}
	}
	// A number that the list lacks is a property and nothing more.
	if r.Results[3].Properties.CWE != "CWE-999999" || r.Results[2].Properties.CWE != "" {
		t.Error("CWE properties are wrong")
	}
	for name, list := range map[string][]finding{"without a known CWE": d.findings[2:4], "without findings": nil} {
		b, l := encoded(t, &data{engagement: d.engagement, locale: "en", findings: list})
		if err := validateFile(t, s, b); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if l.Runs[0].Taxonomies != nil || l.Runs[0].Tool.Driver.SupportedTaxonomies != nil {
			t.Errorf("%s: there is a taxonomy", name)
		}
	}
}

func TestLanguage(t *testing.T) {
	t.Parallel()
	s := officialSchema(t)
	for locale, want := range map[string]string{"hu": "hu", "pt-BR": "pt-BR", "zh-Hant": "", "": ""} {
		d := sample(t)
		d.locale = locale
		b, l := encoded(t, d)
		if err := validateFile(t, s, b); err != nil {
			t.Errorf("%q: %v", locale, err)
		}
		if l.Runs[0].Language != want {
			t.Errorf("%q: language %q, want %q", locale, l.Runs[0].Language, want)
		}
	}
}

func TestHiddenCharactersAreShown(t *testing.T) {
	t.Parallel()
	d := sample(t)
	d.findings[0].title = "a\u202eb\x1b"
	d.findings[0].assets[0].target = "x\u2066y"
	b, l := encoded(t, d)
	if got := l.Runs[0].Results[0].Message.Text; got != "a[U+202E]b[U+001B]" {
		t.Errorf("title = %q", got)
	}
	if bytes.ContainsAny(b, "\u202e\u2066\x1b") || bytes.Contains(b, []byte(`\u001b`)) {
		t.Error("hidden characters are in the file")
	}
}

func TestPlainText(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"":                                "",
		"# Head\n\ntext *a* **b** ~~c~~":  "Head\n\ntext a b c",
		"`a` and ``b`c``":                 "`a` and ``b`c``",
		"```\nx\n```":                     "```\nx\n```",
		"````\n```\n````":                 "````\n```\n````",
		"[a](https://x.test/)":            "a (https://x.test/)",
		"<https://x.test/>":               "https://x.test/",
		"![secret.png](evidence:3 \"t\")": "(evidence 3, not included in this file)",
		"- a\n- b\n  - c":                 "- a\n- b\n\n  - c",
		"3. a\n4. b":                      "3. a\n4. b",
		"- [x] done\n- [ ] open":          "- [x] done\n- [ ] open",
		"> q\n>\n> r":                     "> q\n>\n> r",
		"a\n\n---\n\nb":                   "a\n\n---\n\nb",
		"|h|i|\n|-|-|\n|1|2|":             "| h | i |\n| --- | --- |\n| 1 | 2 |",
		"<b>x</b>":                        "<b>x</b>",
	} {
		if got := text(t, in); got != want {
			t.Errorf("plainText(%q) = %q, want %q", in, got, want)
		}
	}
	for _, n := range []markdown.Node{{Type: "paragraph"}, {Type: "document", Children: []markdown.Node{{Type: "new"}}}} {
		if _, err := plainText(n); err == nil {
			t.Errorf("%+v: no error", n)
		}
	}
}

func FuzzPlainText(f *testing.F) {
	f.Add("- a\n\n  > `x`\n\n|a|\n|-|\n|![n.png](evidence:1)|")
	f.Fuzz(func(t *testing.T, md string) {
		if _, err := plainText(markdown.Parse(md)); err != nil {
			t.Errorf("%q: %v", md, err)
		}
	})
}
