// Package clientip determines the address of the client that sent a request,
// honoring X-Forwarded-For only from configured trusted proxies.
//
// The algorithm is "rightmost untrusted": starting with the TCP peer, every
// hop that is a trusted proxy is skipped and the first untrusted address is
// the client. Entries left of it are client-controlled and never used. With
// no trusted proxies, X-Forwarded-For is ignored completely.
package clientip

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// maxHops bounds how many X-Forwarded-For entries are examined.
const maxHops = 16

// Resolver determines client addresses.
type Resolver struct {
	trusted []netip.Prefix
}

// NewResolver returns a resolver that trusts X-Forwarded-For from the given
// proxies (config.ParseTrustedProxies).
func NewResolver(trusted []netip.Prefix) *Resolver {
	return &Resolver{trusted: trusted}
}

// Resolve returns the client address of r. It returns the zero Addr only
// when the TCP peer address cannot be parsed (never for real connections).
func (res *Resolver) Resolve(r *http.Request) netip.Addr {
	peer := peerAddr(r.RemoteAddr)
	if !peer.IsValid() || !res.isTrusted(peer) {
		return peer
	}

	hops := forwardedFor(r.Header.Values("X-Forwarded-For"))
	client := peer
	for i := len(hops) - 1; i >= 0 && len(hops)-i <= maxHops; i-- {
		a, err := netip.ParseAddr(hops[i])
		if err != nil || a.Zone() != "" {
			// A trusted proxy never writes garbage; whatever is left of it
			// was supplied by the client. Use the last trusted hop.
			return client
		}
		client = a.Unmap()
		if !res.isTrusted(client) {
			return client
		}
	}
	return client
}

func (res *Resolver) isTrusted(a netip.Addr) bool {
	for _, p := range res.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// forwardedFor splits all X-Forwarded-For header lines into hops, in order.
func forwardedFor(values []string) []string {
	var hops []string
	for _, v := range values {
		for part := range strings.SplitSeq(v, ",") {
			if part = strings.TrimSpace(part); part != "" {
				hops = append(hops, part)
			}
		}
	}
	return hops
}

func peerAddr(remote string) netip.Addr {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return a.WithZone("").Unmap()
}

type addrKey struct{}

// WithAddr returns a copy of ctx carrying the client address.
func WithAddr(ctx context.Context, a netip.Addr) context.Context {
	return context.WithValue(ctx, addrKey{}, a)
}

// FromContext returns the client address stored by WithAddr (the zero Addr
// if there is none).
func FromContext(ctx context.Context) netip.Addr {
	a, _ := ctx.Value(addrKey{}).(netip.Addr)
	return a
}

// RateKey returns the key under which a client address is rate limited:
// the address itself for IPv4, the /64 network for IPv6, because a single
// IPv6 subscriber usually controls a whole /64.
func RateKey(a netip.Addr) string {
	if !a.IsValid() {
		return "invalid"
	}
	if a.Is4() {
		return a.String()
	}
	p, _ := a.Prefix(64)
	return p.String()
}
