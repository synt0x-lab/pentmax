package toolimport

import (
	"encoding/xml"
	"errors"
	"io"
	"strconv"
	"strings"

	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/scope"
)

// maxPluginOutput bounds the plugin output kept per host, in characters.
const maxPluginOutput = 4096

// nessusItemFields are the children of a ReportItem that are kept.
var nessusItemFields = map[string]bool{
	"description": true, "synopsis": true, "solution": true, "see_also": true, "cve": true,
	"cvss3_vector": true, "cvss4_vector": true, "plugin_output": true, "risk_factor": true,
}

// nessusSeverities maps the severity attribute of a report item.
var nessusSeverities = map[string]string{"0": "info", "1": "low", "2": "medium", "3": "high", "4": "critical"}

// parseNessus reads a .nessus (v2) file: one finding per plugin with the
// hosts and ports it reported, and every scanned host as a suggestion. The
// policy part (scan settings, possibly credentials) is skipped unread.
func parseNessus(d *decoder) (Result, error) {
	c := newCollector(d, ToolNessus)
	err := walk(d, func(t xml.StartElement) (bool, error) {
		switch t.Name.Local {
		case "Policy":
			return false, d.skip()
		case "ReportHost":
			return false, c.nessusHost(t)
		default:
			// Report and anything unknown: descend (Report holds the hosts).
			return true, nil
		}
	})
	if err != nil {
		return Result{}, err
	}
	return c.result()
}

// walk calls visit for every element below the document element. visit
// either consumes the element (false) or asks to descend into it (true).
func walk(d *decoder, visit func(t xml.StartElement) (bool, error)) error {
	depth := 0
	for {
		tok, err := d.next()
		if errors.Is(err, io.EOF) {
			return &FileError{Line: d.line(), Reason: ReasonMalformed}
		}
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			descend, err := visit(t)
			if err != nil {
				return err
			}
			if descend {
				depth++
			}
		case xml.EndElement:
			if depth == 0 {
				return nil // the document element ends
			}
			depth--
		}
	}
}

func (c *collector) nessusHost(start xml.StartElement) error {
	name := ""
	for _, a := range start.Attr {
		if a.Name.Local == "name" {
			name = strings.TrimSpace(a.Value)
		}
	}
	for {
		tok, err := c.d.next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return &FileError{Line: c.d.line(), Reason: ReasonMalformed}
			}
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "HostProperties":
				props, err := c.d.record(t, func(n string) bool { return n == "tag" })
				if err != nil {
					return err
				}
				if err := c.nessusProperties(name, props); err != nil {
					return err
				}
			case "ReportItem":
				item, err := c.d.record(t, func(n string) bool { return nessusItemFields[n] })
				if err != nil {
					return err
				}
				if err := c.nessusItem(name, item); err != nil {
					return err
				}
			default:
				if err := c.d.skip(); err != nil {
					return err
				}
			}
		case xml.EndElement:
			if name != "" {
				return c.host(hostType(name), name, "")
			}
			return nil
		}
	}
}

func (c *collector) nessusProperties(name string, props *node) error {
	for _, tag := range props.children("tag") {
		v := strings.TrimSpace(string(tag.text))
		switch tag.attr("name") {
		case "host-ip":
			if err := c.host(scope.TypeIP, v, ""); err != nil {
				return err
			}
		case "host-fqdn":
			if v != name {
				if err := c.host(scope.TypeDomain, v, ""); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (c *collector) nessusItem(host string, item *node) error {
	plugin := strings.TrimSpace(item.attr("pluginID"))
	if plugin == "" || len(plugin) > 20 || strings.Trim(plugin, "0123456789") != "" {
		return nil // not a plugin result
	}
	f, fresh, err := c.draft("nessus:"+plugin, func() *draft {
		return &draft{title: item.attr("pluginName"), detailsTitle: "Plugin output"}
	})
	if err != nil {
		return err
	}
	sev, known := nessusSeverities[strings.TrimSpace(item.attr("severity"))]
	if !known {
		sev = strings.ToLower(strings.TrimSpace(item.childText("risk_factor")))
		if sev == "none" {
			sev = "info"
		}
	}
	if rank(sev) > rank(f.severity) || fresh {
		f.severity = sev
	}
	if fresh {
		if err := c.nessusText(f, plugin, item); err != nil {
			return err
		}
	}
	port, _ := strconv.Atoi(strings.TrimSpace(item.attr("port")))
	ports := ""
	if port > 0 && port <= 65535 {
		ports = strconv.Itoa(port)
	}
	added, err := c.asset(f, hostType(host), host, ports)
	if err != nil || !added {
		return err
	}
	out := strings.TrimSpace(item.childText("plugin_output"))
	if out == "" {
		return nil
	}
	label := host
	if ports != "" {
		label += " port " + ports + "/" + oneLine(item.attr("protocol"), 10)
	}
	part := "_" + markdown.EscapeInline(oneLine(label, 300)) + "_\n\n" + codeBlock(truncate(out, maxPluginOutput))
	return c.text(&f.details, part)
}

// nessusText fills the texts of a plugin's finding from its first report.
func (c *collector) nessusText(f *draft, plugin string, item *node) error {
	f.cvss = nessusVector(item)
	if err := c.text(&f.description, plainText(item.childText("synopsis"))); err != nil {
		return err
	}
	if err := c.text(&f.description, plainText(item.childText("description"))); err != nil {
		return err
	}
	if err := c.text(&f.recommendation, plainText(item.childText("solution"))); err != nil {
		return err
	}
	var refs []string
	for _, l := range strings.Fields(clean(item.childText("see_also"))) {
		refs = append(refs, "- "+webLink("", l))
	}
	for _, cve := range item.children("cve") {
		if id := oneLine(string(cve.text), 40); id != "" {
			refs = append(refs, "- "+markdown.EscapeInline(id))
		}
	}
	refs = append(refs, "- Nessus plugin "+webLink(markdown.EscapeInline(plugin), "https://www.tenable.com/plugins/nessus/"+plugin))
	return c.text(&f.references, strings.Join(refs, "\n"))
}

// nessusVector returns the item's CVSS 3.1 or 4.0 vector. Nessus mostly
// reports CVSS 3.0, which pentmax does not score: such findings
// keep the tool's severity.
func nessusVector(item *node) string {
	for _, name := range []string{"cvss3_vector", "cvss4_vector"} {
		v := strings.TrimSpace(item.childText(name))
		if strings.HasPrefix(v, "CVSS:3.1/") || strings.HasPrefix(v, "CVSS:4.0/") {
			return v
		}
	}
	return ""
}
