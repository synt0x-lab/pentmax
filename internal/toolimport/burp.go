package toolimport

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"net/url"
	"strings"

	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/scope"
)

// burpFields are the children of an issue that are kept. The HTTP
// requests and responses (requestresponse) are not: they may hold the
// client's cookies and credentials.
var burpFields = map[string]bool{
	"type": true, "name": true, "host": true, "path": true, "location": true, "severity": true,
	"confidence": true, "issueBackground": true, "remediationBackground": true, "references": true,
	"vulnerabilityClassifications": true, "issueDetail": true, "issueDetailItems": true, "issueDetailItem": true,
	"remediationDetail": true,
}

var burpSeverities = map[string]string{
	"high": "high", "medium": "medium", "low": "low", "information": "info", "info": "info",
}

var burpConfidence = map[string]int{"tentative": 1, "firm": 2, "certain": 3}

// parseBurp reads a Burp Suite issue export ("Report issues" as XML): one
// finding per issue type and name, with the URLs it was found at, and the
// hosts as suggestions.
func parseBurp(d *decoder) (Result, error) {
	c := newCollector(d, ToolBurp)
	err := walk(d, func(t xml.StartElement) (bool, error) {
		if t.Name.Local != "issue" {
			return false, d.skip()
		}
		issue, err := d.record(t, func(n string) bool { return burpFields[n] })
		if err != nil {
			return false, err
		}
		return false, c.burpIssue(issue)
	})
	if err != nil {
		return Result{}, err
	}
	return c.result()
}

func (c *collector) burpIssue(issue *node) error {
	name := oneLine(issue.childText("name"), 300)
	typ := oneLine(issue.childText("type"), 20)
	if name == "" && typ == "" {
		return nil
	}
	// Extension issues share one type: the name tells them apart.
	h := sha256.Sum256([]byte(name))
	key := "burp:" + typ + ":" + hex.EncodeToString(h[:4])
	f, fresh, err := c.draft(key, func() *draft { return &draft{title: name, detailsTitle: "Details"} })
	if err != nil {
		return err
	}
	sev, known := burpSeverities[strings.ToLower(strings.TrimSpace(issue.childText("severity")))]
	if !known {
		sev = ""
	}
	if fresh || rank(sev) > rank(f.severity) {
		f.severity = sev
	}
	conf := strings.ToLower(strings.TrimSpace(issue.childText("confidence")))
	if burpConfidence[conf] > burpConfidence[f.confidence] {
		f.confidence = conf
	}
	if fresh {
		if err := c.burpText(f, typ, issue); err != nil {
			return err
		}
	}

	origin := strings.TrimSpace(issue.childText("host"))
	path := strings.TrimSpace(issue.childText("path"))
	target := origin + path
	if u, err := url.Parse(origin); err == nil && u.Hostname() != "" {
		if err := c.host(hostType(u.Hostname()), u.Hostname(), ""); err != nil {
			return err
		}
	}
	added, err := c.asset(f, scope.TypeURL, target, "")
	if err != nil || !added {
		return err
	}
	var parts []string
	if loc := oneLine(issue.childText("location"), 500); loc != "" {
		parts = append(parts, "_"+markdown.EscapeInline(oneLine(origin, 300))+" "+markdown.EscapeInline(loc)+"_")
	}
	if detail := htmlText(issue.childText("issueDetail")); detail != "" {
		parts = append(parts, detail)
	}
	if items := issue.child("issueDetailItems"); items != nil {
		var list []string
		for _, it := range items.children("issueDetailItem") {
			if s := oneLine(string(it.text), 1000); s != "" {
				list = append(list, "- "+markdown.EscapeInline(s))
			}
		}
		if len(list) > 0 {
			parts = append(parts, strings.Join(list, "\n"))
		}
	}
	if len(parts) == 0 {
		return nil
	}
	return c.text(&f.details, strings.Join(parts, "\n\n"))
}

// burpText fills the texts of an issue type's finding from its first
// instance.
func (c *collector) burpText(f *draft, typ string, issue *node) error {
	for _, p := range []struct {
		dst  *[]string
		html string
	}{
		{&f.description, issue.childText("issueBackground")},
		{&f.recommendation, issue.childText("remediationBackground")},
		{&f.recommendation, issue.childText("remediationDetail")},
		{&f.references, issue.childText("references")},
		{&f.references, issue.childText("vulnerabilityClassifications")},
	} {
		if err := c.text(p.dst, htmlText(p.html)); err != nil {
			return err
		}
	}
	if typ != "" {
		return c.text(&f.references, "Burp Suite issue type "+markdown.EscapeInline(typ))
	}
	return nil
}
