package clientip

import (
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestResolve(t *testing.T) {
	t.Parallel()

	trusted := []netip.Prefix{netip.MustParsePrefix("172.30.0.0/24"), netip.MustParsePrefix("10.0.0.5/32")}
	res := NewResolver(trusted)
	none := NewResolver(nil)

	tests := []struct {
		name   string
		res    *Resolver
		remote string
		xff    []string
		want   string
	}{
		{"no proxies trusted ignores header", none, "203.0.113.9:4000", []string{"1.2.3.4"}, "203.0.113.9"},
		{"untrusted peer ignores header", res, "203.0.113.9:4000", []string{"1.2.3.4"}, "203.0.113.9"},
		{"trusted peer without header", res, "172.30.0.2:4000", nil, "172.30.0.2"},
		{"trusted peer, one hop", res, "172.30.0.2:4000", []string{"198.51.100.7"}, "198.51.100.7"},
		{
			"spoofed entries left of the real client are ignored", res, "172.30.0.2:4000",
			[]string{"6.6.6.6, 198.51.100.7"},
			"198.51.100.7",
		},
		{
			"chain of trusted proxies", res, "172.30.0.2:4000",
			[]string{"6.6.6.6, 198.51.100.7, 10.0.0.5"},
			"198.51.100.7",
		},
		{
			"multiple header lines are concatenated", res, "172.30.0.2:4000",
			[]string{"6.6.6.6", "198.51.100.7"},
			"198.51.100.7",
		},
		{
			"garbage stops at the last trusted hop", res, "172.30.0.2:4000",
			[]string{"198.51.100.7, not-an-ip"},
			"172.30.0.2",
		},
		{"zone rejected", res, "172.30.0.2:4000", []string{"fe80::1%eth0"}, "172.30.0.2"},
		{"ipv4-mapped is unmapped", res, "172.30.0.2:4000", []string{"::ffff:198.51.100.7"}, "198.51.100.7"},
		{"ipv6 client", res, "172.30.0.2:4000", []string{"2001:db8::1"}, "2001:db8::1"},
		{"all hops trusted gives leftmost", res, "172.30.0.2:4000", []string{"172.30.0.9, 10.0.0.5"}, "172.30.0.9"},
		{"ipv6 peer", none, "[2001:db8::2]:443", nil, "2001:db8::2"},
		{"mapped peer is unmapped", none, "[::ffff:192.0.2.1]:443", nil, "192.0.2.1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
			r.RemoteAddr = tt.remote
			for _, v := range tt.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			if got := tt.res.Resolve(r).String(); got != tt.want {
				t.Errorf("Resolve = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestResolveBoundsHops(t *testing.T) {
	t.Parallel()

	res := NewResolver([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
	r.RemoteAddr = "10.0.0.1:1"
	// 100 trusted hops: only maxHops are examined, the rest is ignored.
	r.Header.Set("X-Forwarded-For", "198.51.100.1,"+strings.TrimSuffix(strings.Repeat("10.1.1.1,", 100), ","))
	if got := res.Resolve(r).String(); got != "10.1.1.1" {
		t.Errorf("Resolve = %s, want a trusted hop (bounded walk)", got)
	}
}

func TestRateKey(t *testing.T) {
	t.Parallel()

	if got := RateKey(netip.MustParseAddr("192.0.2.1")); got != "192.0.2.1" {
		t.Errorf("v4 key = %s", got)
	}
	a := RateKey(netip.MustParseAddr("2001:db8:1:2:aaaa::1"))
	b := RateKey(netip.MustParseAddr("2001:db8:1:2:bbbb::2"))
	if a != b || a != "2001:db8:1:2::/64" {
		t.Errorf("v6 keys = %s, %s; want the same /64", a, b)
	}
	if RateKey(netip.Addr{}) != "invalid" {
		t.Error("invalid address key")
	}
}
