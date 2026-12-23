package toolimport

import (
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/synt0x-lab/pentmax/internal/cvss"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/scope"
)

// collector gathers what a file yields within the limits of an import.
type collector struct {
	d        *decoder
	tool     Tool
	drafts   []*draft
	byKey    map[string]*draft
	hosts    []Host
	hostKeys map[string]bool
	kept     int
	skipped  int
}

func newCollector(d *decoder, tool Tool) *collector {
	return &collector{d: d, tool: tool, byKey: map[string]*draft{}, hostKeys: map[string]bool{}}
}

// keep counts n bytes of text kept for the import.
func (c *collector) keep(n int) error {
	c.kept += n
	if c.kept > MaxKeptBytes {
		return &FileError{Line: c.d.line(), Reason: ReasonTooMuchText}
	}
	return nil
}

// draft returns the finding of key, created by fresh when it is new.
func (c *collector) draft(key string, fresh func() *draft) (*draft, bool, error) {
	if f, ok := c.byKey[key]; ok {
		return f, false, nil
	}
	if len(c.drafts) >= MaxFindings {
		return nil, false, &FileError{Line: c.d.line(), Reason: ReasonTooManyFindings}
	}
	f := fresh()
	f.key = key
	f.assetKeys = map[string]bool{}
	c.drafts = append(c.drafts, f)
	c.byKey[key] = f
	return f, true, nil
}

// host suggests a scope target. Values that are not valid targets are left
// out: a suggestion is only useful when it can be added.
func (c *collector) host(typ scope.Type, value, ports string) error {
	t, err := scope.Parse(typ, value, ports)
	if err != nil {
		return nil //nolint:nilerr // not a valid target: no suggestion
	}
	k := string(t.Key())
	if c.hostKeys[k] {
		return nil
	}
	if len(c.hosts) >= MaxHosts {
		return &FileError{Line: c.d.line(), Reason: ReasonTooManyHosts}
	}
	c.hostKeys[k] = true
	c.hosts = append(c.hosts, Host{Type: string(t.Type), Value: t.Value, Ports: t.Ports.String()})
	return c.keep(len(t.Value) + len(ports))
}

// hostType is the scope type of a host name or address.
func hostType(h string) scope.Type {
	if _, err := netip.ParseAddr(h); err == nil {
		return scope.TypeIP
	}
	return scope.TypeDomain
}

// draft is a finding being collected.
type draft struct {
	key, title, severity, confidence, cvss string
	// Markdown of the finding's fields, in parts.
	description, impact, recommendation, references []string
	// details are per affected asset (plugin output, issue detail).
	details []string
	// detailsTitle heads the details in the description.
	detailsTitle string
	assets       []Asset
	assetKeys    map[string]bool
	// others are affected assets beyond the limit or not valid targets, as
	// text.
	others []string
	// overflow counts the valid assets beyond findings.MaxAssets.
	overflow int
	problem  *Problem
}

// asset adds an affected asset; it reports whether it is new.
func (c *collector) asset(f *draft, typ scope.Type, value, ports string) (bool, error) {
	t, err := scope.Parse(typ, value, ports)
	if err != nil {
		label := oneLine(value, 300)
		if ports != "" {
			label += " (" + ports + ")"
		}
		if f.assetKeys["x:"+label] {
			return false, nil
		}
		f.assetKeys["x:"+label] = true
		f.others = append(f.others, label)
		c.skipped++
		return true, c.keep(len(label))
	}
	k := string(t.Key())
	if f.assetKeys[k] {
		return false, nil
	}
	f.assetKeys[k] = true
	a := Asset{Type: string(t.Type), Value: t.Value, Ports: t.Ports.String()}
	if len(f.assets) < findings.MaxAssets {
		f.assets = append(f.assets, a)
	} else {
		label := a.Value
		if a.Ports != "" {
			label += " (ports " + a.Ports + ")"
		}
		f.others = append(f.others, label)
		f.overflow++
	}
	return true, c.keep(len(a.Value) + len(a.Ports))
}

// text adds a Markdown part to a field of a draft, counting it.
func (c *collector) text(dst *[]string, md string) error {
	md = strings.TrimSpace(md)
	if md == "" {
		return nil
	}
	*dst = append(*dst, md)
	return c.keep(len(md))
}

// result builds the findings of the drafts.
func (c *collector) result() (Result, error) {
	res := Result{Tool: c.tool, Findings: make([]Finding, 0, len(c.drafts)), Hosts: c.hosts, SkippedAssets: c.skipped}
	if res.Hosts == nil {
		res.Hosts = []Host{}
	}
	for _, f := range c.drafts {
		res.Findings = append(res.Findings, f.finding())
	}
	return res, nil
}

func (f *draft) finding() Finding {
	out := Finding{
		Key: f.key, Title: oneLine(f.title, findings.MaxTitle), Severity: f.severity, Confidence: f.confidence,
		Assets: f.assets, Problem: f.problem,
	}
	if out.Title == "" {
		out.Title = "Untitled " + f.key
	}
	if f.cvss != "" {
		// A vector that scores replaces the tool's severity;
		// one that does not is left out rather than refusing the finding.
		if s, err := cvss.Parse(f.cvss); err == nil {
			out.CVSS = s.Vector
			out.Severity = string(findings.SeverityOf(s.Rating))
		}
	}
	if _, ok := findings.ParseSeverity(out.Severity); !ok && out.Problem == nil {
		out.Problem = &Problem{Field: "severity", Reason: findings.ReasonUnknownSeverity}
	}
	desc := newSection(findings.MaxMarkdown, "parts")
	for _, p := range f.description {
		desc.add(p)
	}
	if len(f.details) > 0 {
		desc.add("**" + f.detailsTitle + "**")
		for _, p := range f.details {
			desc.add(p)
		}
	}
	out.ExtraAssets = f.overflow
	if len(f.others) > 0 {
		list := newSection(findings.MaxMarkdown/3, "hosts")
		for _, o := range f.others {
			list.add("- " + markdown.EscapeInline(o))
		}
		desc.add("**Further affected hosts**\n\n" + strings.ReplaceAll(list.String(), "\n\n", "\n"))
	}
	out.Description = desc.String()
	out.Impact = join(f.impact)
	out.Recommendation = join(f.recommendation)
	out.References = join(f.references)
	return out
}

// join joins parts of a field within the length limit.
func join(parts []string) string {
	s := newSection(findings.MaxMarkdown, "parts")
	for _, p := range parts {
		s.add(p)
	}
	return s.String()
}

// portList returns ports as a sorted list for a scope target.
func portList(ports map[int]bool) string {
	if len(ports) == 0 {
		return ""
	}
	list := slices.Sorted(maps.Keys(ports))
	parts := make([]string, len(list))
	for i, p := range list {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ",")
}

// rank orders severities, higher first.
func rank(s string) int {
	switch s {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}
