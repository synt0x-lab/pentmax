// Package scope manages the scope items of engagements:
// typed targets that are in or out of scope.
//
// This file and its siblings ports.go, overlap.go and csv.go are pure: they
// validate and normalize targets, detect overlaps and parse CSV imports.
// service.go stores items through the query scope.
package scope

import (
	"crypto/sha256"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/synt0x-lab/pentmax/internal/validate"
)

// Type is the kind of a scope item.
type Type string

// The scope item types. Only the first five are parsed; the
// others are free text.
const (
	TypeDomain       Type = "domain"
	TypeIP           Type = "ip"
	TypeCIDR         Type = "cidr"
	TypeIPRange      Type = "ip_range"
	TypeURL          Type = "url"
	TypeAPI          Type = "api"
	TypeMobileApp    Type = "mobile_app"
	TypeCloudAccount Type = "cloud_account"
	TypeOther        Type = "other"
)

// Types lists every type in display order.
var Types = []Type{
	TypeDomain, TypeIP, TypeCIDR, TypeIPRange, TypeURL,
	TypeAPI, TypeMobileApp, TypeCloudAccount, TypeOther,
}

// ParseType returns the type named s (case-insensitive).
func ParseType(s string) (Type, bool) {
	t := Type(strings.ToLower(strings.TrimSpace(s)))
	for _, k := range Types {
		if k == t {
			return t, true
		}
	}
	return "", false
}

// Limits of the stored fields, in characters (the API spec states the same).
const (
	MaxValue     = 2048
	MaxFreeText  = 500
	MaxNotes     = 2000
	MaxDomain    = 253
	MaxIPv4Range = 1 << 16
)

// Reasons why a field is not valid. They are stable API values (problem
// member "reason", CSV row errors) that the UI turns into messages.
const (
	ReasonRequired        = "required"
	ReasonInvalid         = "invalid"
	ReasonTooLong         = "too_long"
	ReasonASCIIOnly       = "ascii_only"
	ReasonRangeTooLarge   = "range_too_large"
	ReasonPortsNotAllowed = "ports_not_allowed"
	ReasonUnknownType     = "unknown_type"
)

// FieldError reports an input field that is not valid.
type FieldError struct {
	// Field is the API name of the field: type, value, ports or notes.
	Field string
	// Reason is one of the Reason constants.
	Reason string
}

func (e *FieldError) Error() string { return "invalid " + e.Field + ": " + e.Reason }

func fieldErr(field, reason string) *FieldError { return &FieldError{Field: field, Reason: reason} }

// hostKind tells what a target covers for overlap detection.
type hostKind int

const (
	hostNone hostKind = iota // free text: never overlaps
	hostAddr                 // an address range lo..hi of one family
	hostName                 // a DNS name, or all names below it
)

// Target is a normalized scope target.
type Target struct {
	Type Type
	// Value is the normalized value that is stored and shown.
	Value string
	// Ports is the normalized port list; empty means all ports.
	Ports PortSet

	kind     hostKind
	lo, hi   netip.Addr
	name     string
	wildcard bool
	urlPort  PortSet
}

// Key identifies a target within an engagement: the same type, value and
// ports may appear only once, in or out of scope.
func (t Target) Key() []byte {
	h := sha256.Sum256([]byte(string(t.Type) + "\x00" + t.Value + "\x00" + t.Ports.String()))
	return h[:]
}

// Parse validates and normalizes a target. The returned error is a
// *FieldError.
func Parse(typ Type, value, ports string) (Target, error) {
	v, ok := validate.Line(value, 1, MaxValue)
	if !ok {
		if strings.TrimSpace(value) == "" {
			return Target{}, fieldErr("value", ReasonRequired)
		}
		if len([]rune(strings.TrimSpace(value))) > MaxValue {
			return Target{}, fieldErr("value", ReasonTooLong)
		}
		return Target{}, fieldErr("value", ReasonInvalid)
	}
	t := Target{Type: typ}
	var reason string
	switch typ {
	case TypeDomain:
		t.name, t.wildcard, reason = parseDomain(v, true)
		t.kind, t.Value = hostName, t.name
		if t.wildcard {
			t.Value = "*." + t.name
		}
	case TypeIP:
		var a netip.Addr
		a, reason = parseAddr(v)
		t.kind, t.lo, t.hi, t.Value = hostAddr, a, a, a.String()
	case TypeCIDR:
		t, reason = parseCIDR(t, v)
	case TypeIPRange:
		t, reason = parseRange(t, v)
	case TypeURL:
		t, reason = parseURL(t, v)
	case TypeAPI, TypeMobileApp, TypeCloudAccount, TypeOther:
		if len([]rune(v)) > MaxFreeText {
			reason = ReasonTooLong
		}
		t.Value = v
	default:
		return Target{}, fieldErr("type", ReasonUnknownType)
	}
	if reason != "" {
		return Target{}, fieldErr("value", reason)
	}

	if strings.TrimSpace(ports) != "" {
		if !t.allowsPorts() {
			return Target{}, fieldErr("ports", ReasonPortsNotAllowed)
		}
		ps, ok := ParsePorts(ports)
		if !ok {
			return Target{}, fieldErr("ports", ReasonInvalid)
		}
		t.Ports = ps
	}
	return t, nil
}

// allowsPorts: a URL carries its port, free text has none.
func (t Target) allowsPorts() bool {
	switch t.Type {
	case TypeDomain, TypeIP, TypeCIDR, TypeIPRange:
		return true
	case TypeURL, TypeAPI, TypeMobileApp, TypeCloudAccount, TypeOther:
		return false
	default:
		return false
	}
}

// parseDomain accepts ASCII host names (internationalized names in their
// xn-- form), lower-cased, without a trailing dot, optionally with one
// leading "*." label. Non-ASCII input is refused rather than converted, so
// that look-alike characters (homographs) cannot slip into a scope.
func parseDomain(s string, allowWildcard bool) (name string, wildcard bool, reason string) {
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if allowWildcard && strings.HasPrefix(s, "*.") {
		wildcard, s = true, s[2:]
	}
	for _, r := range s {
		if r > 0x7f {
			return "", false, ReasonASCIIOnly
		}
	}
	if s == "" || len(s) > MaxDomain {
		return "", false, ReasonInvalid
	}
	labels := strings.Split(s, ".")
	if wildcard && len(labels) < 2 {
		return "", false, ReasonInvalid // "*.com" is not a scope
	}
	for _, l := range labels {
		if !validLabel(l) {
			return "", false, ReasonInvalid
		}
	}
	// A numeric last label is an address typed as a name, e.g. 10.0.0.1.
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return "", false, ReasonInvalid
	}
	return s, wildcard, ""
}

func validLabel(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := range len(l) {
		c := l[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// parseAddr accepts IPv4 and IPv6 addresses without a zone; IPv4-mapped
// IPv6 addresses become IPv4.
func parseAddr(s string) (netip.Addr, string) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, ReasonInvalid
	}
	return a.Unmap(), ""
}

// parseCIDR accepts a network; host bits are cleared (10.0.0.5/24 becomes
// 10.0.0.0/24).
func parseCIDR(t Target, s string) (Target, string) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return t, ReasonInvalid
	}
	if a := p.Addr(); a.Is4In6() {
		if p.Bits() < 96 {
			return t, ReasonInvalid
		}
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	p = p.Masked()
	t.kind, t.lo, t.hi, t.Value = hostAddr, p.Addr(), lastAddr(p), p.String()
	return t, ""
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// parseRange accepts "first-last" of one family, first <= last. IPv4
// ranges are limited to 65,536 addresses as a guard against typos; larger
// networks are written as CIDR.
func parseRange(t Target, s string) (Target, string) {
	first, last, ok := strings.Cut(s, "-")
	if !ok {
		return t, ReasonInvalid
	}
	lo, r1 := parseAddr(first)
	hi, r2 := parseAddr(last)
	if r1 != "" || r2 != "" || lo.Is4() != hi.Is4() || hi.Less(lo) {
		return t, ReasonInvalid
	}
	if lo.Is4() {
		l, h := lo.As4(), hi.As4()
		n := uint64(beUint32(h)) - uint64(beUint32(l)) + 1
		if n > MaxIPv4Range {
			return t, ReasonRangeTooLarge
		}
	}
	t.kind, t.lo, t.hi, t.Value = hostAddr, lo, hi, lo.String()+"-"+hi.String()
	return t, ""
}

func beUint32(b [4]byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// parseURL accepts absolute http(s) URLs with a host and without
// credentials. Scheme and host are lower-cased, a default port is removed,
// the fragment is dropped. The target covers the host on that port.
func parseURL(t Target, s string) (Target, string) {
	u, err := url.Parse(s)
	if err != nil || u.Opaque != "" || u.User != nil {
		return t, ReasonInvalid
	}
	scheme := strings.ToLower(u.Scheme)
	def := map[string]uint16{"http": 80, "https": 443}[scheme]
	if def == 0 {
		return t, ReasonInvalid
	}
	host := u.Hostname()
	if host == "" {
		return t, ReasonInvalid
	}
	port := def
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return t, ReasonInvalid
		}
		port = uint16(n)
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" {
			return t, ReasonInvalid
		}
		a = a.Unmap()
		t.kind, t.lo, t.hi = hostAddr, a, a
		host = a.String()
		if a.Is6() {
			host = "[" + host + "]"
		}
	} else {
		name, _, reason := parseDomain(host, false)
		if reason != "" {
			return t, reason
		}
		t.kind, t.name, host = hostName, name, name
	}
	u.Scheme = scheme
	u.Host = host
	if port != def {
		u.Host = host + ":" + strconv.Itoa(int(port))
	}
	u.Fragment, u.RawFragment = "", ""
	t.Value = u.String()
	if len([]rune(t.Value)) > MaxValue {
		return t, ReasonTooLong
	}
	// The port is part of the value; it limits overlaps, not the Ports field.
	t.urlPort = PortSet{{port, port}}
	return t, ""
}
