package server

import (
	"net/http"
	"net/netip"
	"strings"
)

func trustedAddr(a netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// clientIP returns the request's client address. X-Forwarded-For is only
// honoured when the direct peer is a trusted proxy; then the rightmost
// address that is not itself a trusted proxy is the client.
func clientIP(r *http.Request, trusted []netip.Prefix) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	peer := ap.Addr().Unmap()
	if !trustedAddr(peer, trusted) {
		return peer.String()
	}
	var hops []netip.Addr
	for _, h := range r.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(h, ",") {
			a, err := netip.ParseAddr(strings.TrimSpace(part))
			if err != nil {
				return peer.String() // malformed chain: trust nothing in it
			}
			hops = append(hops, a.Unmap())
		}
	}
	if len(hops) == 0 {
		return peer.String()
	}
	for i := len(hops) - 1; i >= 0; i-- {
		if !trustedAddr(hops[i], trusted) {
			return hops[i].String()
		}
	}
	return hops[0].String()
}
