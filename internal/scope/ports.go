package scope

import (
	"slices"
	"strconv"
	"strings"
)

// MaxPortEntries bounds the comma-separated entries of a port list.
const MaxPortEntries = 50

// PortRange is an inclusive range of TCP/UDP ports.
type PortRange struct{ Lo, Hi uint16 }

// PortSet is a sorted list of disjoint, non-adjacent port ranges. The empty
// set means all ports (no restriction).
type PortSet []PortRange

// ParsePorts parses "80, 443,8000-8100": ports 1–65535, ranges as
// first-last, at most MaxPortEntries entries. Overlapping and adjacent
// entries are merged.
func ParsePorts(s string) (PortSet, bool) {
	parts := strings.Split(s, ",")
	if len(parts) > MaxPortEntries {
		return nil, false
	}
	out := make(PortSet, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		first, last, isRange := strings.Cut(p, "-")
		lo, ok := parsePort(first)
		if !ok {
			return nil, false
		}
		hi := lo
		if isRange {
			if hi, ok = parsePort(last); !ok || hi < lo {
				return nil, false
			}
		}
		out = append(out, PortRange{lo, hi})
	}
	slices.SortFunc(out, func(a, b PortRange) int { return int(a.Lo) - int(b.Lo) })
	merged := out[:1]
	for _, r := range out[1:] {
		last := &merged[len(merged)-1]
		if int(r.Lo) <= int(last.Hi)+1 {
			last.Hi = max(last.Hi, r.Hi)
			continue
		}
		merged = append(merged, r)
	}
	return merged, true
}

func parsePort(s string) (uint16, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 5 || strings.Trim(s, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 {
		return 0, false
	}
	return uint16(n), true
}

// String formats the set as it is stored: "80,443,8000-8100"; "" for all.
func (p PortSet) String() string {
	parts := make([]string, 0, len(p))
	for _, r := range p {
		if r.Lo == r.Hi {
			parts = append(parts, strconv.Itoa(int(r.Lo)))
		} else {
			parts = append(parts, strconv.Itoa(int(r.Lo))+"-"+strconv.Itoa(int(r.Hi)))
		}
	}
	return strings.Join(parts, ",")
}

// All reports whether the set means every port.
func (p PortSet) All() bool { return len(p) == 0 }

// Covers reports whether every port of o is in p.
func (p PortSet) Covers(o PortSet) bool {
	if p.All() {
		return true
	}
	if o.All() {
		return false
	}
	for _, r := range o {
		// p is merged, so a covered range lies within one range of p.
		if !slices.ContainsFunc(p, func(q PortRange) bool { return q.Lo <= r.Lo && r.Hi <= q.Hi }) {
			return false
		}
	}
	return true
}

// Meets reports whether p and o share a port.
func (p PortSet) Meets(o PortSet) bool {
	if p.All() || o.All() {
		return true
	}
	for _, a := range p {
		for _, b := range o {
			if a.Lo <= b.Hi && b.Lo <= a.Hi {
				return true
			}
		}
	}
	return false
}
