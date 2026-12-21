package toolimport

import (
	"encoding/xml"
	"strconv"
	"strings"

	"github.com/synt0x-lab/pentmax/internal/scope"
)

var nmapFields = map[string]bool{
	"status": true, "address": true, "hostnames": true, "hostname": true, "ports": true, "port": true, "state": true,
}

// parseNmap reads Nmap XML output (-oX): every host that is up becomes a
// suggestion, its address and names with the open ports. Nmap reports no
// vulnerabilities, so it yields no findings.
func parseNmap(d *decoder) (Result, error) {
	c := newCollector(d, ToolNmap)
	err := walk(d, func(t xml.StartElement) (bool, error) {
		if t.Name.Local != "host" {
			return false, d.skip()
		}
		h, err := d.record(t, func(n string) bool { return nmapFields[n] })
		if err != nil {
			return false, err
		}
		return false, c.nmapHost(h)
	})
	if err != nil {
		return Result{}, err
	}
	return c.result()
}

func (c *collector) nmapHost(h *node) error {
	if s := h.child("status"); s != nil && s.attr("state") != "up" {
		return nil
	}
	open := map[int]bool{}
	if ps := h.child("ports"); ps != nil {
		for _, p := range ps.children("port") {
			st := p.child("state")
			if st == nil || st.attr("state") != "open" {
				continue
			}
			if n, err := strconv.Atoi(strings.TrimSpace(p.attr("portid"))); err == nil && n > 0 && n <= 65535 {
				open[n] = true
			}
		}
	}
	ports := portList(open)
	for _, a := range h.children("address") {
		if t := a.attr("addrtype"); t == "ipv4" || t == "ipv6" {
			if err := c.host(scope.TypeIP, a.attr("addr"), ports); err != nil {
				return err
			}
		}
	}
	if hn := h.child("hostnames"); hn != nil {
		for _, n := range hn.children("hostname") {
			if err := c.host(scope.TypeDomain, n.attr("name"), ports); err != nil {
				return err
			}
		}
	}
	return nil
}
