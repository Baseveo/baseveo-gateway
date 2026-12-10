package proxy

import (
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// clientIP gives the address the rate limit counts requests by. It is the TCP peer address,
// unless the peer is one of trustedProxies: X-Forwarded-For is then read from the right, past
// every trusted proxy, and the first address that is not one is the client. Entries further left
// were written by the client and could be forged to dodge the limit, so they are never read.
func clientIP(request *http.Request, trustedProxies []netip.Prefix) string {
	host, _, err := net.SplitHostPort(request.RemoteAddr)
	if err != nil {
		host = request.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	client := normalize(peer)
	if !isTrusted(client, trustedProxies) {
		return client.String()
	}

	hops := forwardedFor(request.Header)
	for _, hop := range slices.Backward(hops) {
		address, valid := parseHop(hop)
		if !valid {
			// A trusted proxy wrote something unreadable: stop at the last address known to be real.
			break
		}
		client = address
		if !isTrusted(client, trustedProxies) {
			break
		}
	}
	return client.String()
}

// forwardedFor lists the entries of every X-Forwarded-For header, in order: a proxy may add a
// header line instead of appending to the existing one.
func forwardedFor(header http.Header) []string {
	var hops []string
	for _, line := range header.Values("X-Forwarded-For") {
		for hop := range strings.SplitSeq(line, ",") {
			hops = append(hops, strings.TrimSpace(hop))
		}
	}
	return hops
}

// parseHop reads one X-Forwarded-For entry, with or without a port, as some proxies add one.
func parseHop(hop string) (netip.Addr, bool) {
	if address, err := netip.ParseAddr(hop); err == nil {
		return normalize(address), true
	}
	if addressPort, err := netip.ParseAddrPort(hop); err == nil {
		return normalize(addressPort.Addr()), true
	}
	return netip.Addr{}, false
}

// normalize counts an IPv4 client the same whether it arrives as IPv4 or IPv4-mapped IPv6.
func normalize(address netip.Addr) netip.Addr {
	return address.Unmap().WithZone("")
}

func isTrusted(address netip.Addr, trustedProxies []netip.Prefix) bool {
	for _, prefix := range trustedProxies {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}
