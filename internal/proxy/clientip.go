package proxy

import (
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// clientKey gives what the rate limit counts the request by: the client's IPv4 address, or the
// network of the configured length around its IPv6 address.
func (handler *Handler) clientKey(request *http.Request) string {
	client, valid := clientIP(request, handler.dependencies.TrustedProxies)
	if !valid {
		return peerHost(request)
	}
	return handler.addressKey(client)
}

// addressKey gives what client is counted by.
func (handler *Handler) addressKey(client netip.Addr) string {
	if client.Is4() {
		return client.String()
	}
	bits := handler.dependencies.IPv6RateLimitPrefixBits
	if bits == 0 {
		bits = DefaultIPv6RateLimitPrefixBits
	}
	network, err := client.Prefix(bits)
	if err != nil {
		// Only a length outside 0-128 gets here, which configuration refuses.
		return client.String()
	}
	return network.String()
}

// clientIP gives the address the rate limit counts requests by. It is the TCP peer address,
// unless the peer is one of trustedProxies: X-Forwarded-For is then read from the right, past
// every trusted proxy, and the first address that is not one is the client. Entries further left
// were written by the client and could be forged to dodge the limit, so they are never read. It
// reports false when the peer address cannot be read.
func clientIP(request *http.Request, trustedProxies []netip.Prefix) (netip.Addr, bool) {
	peer, err := netip.ParseAddr(peerHost(request))
	if err != nil {
		return netip.Addr{}, false
	}
	client := normalize(peer)
	if !isTrusted(client, trustedProxies) {
		return client, true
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
	return client, true
}

// peerHost is the TCP peer's address without its port.
func peerHost(request *http.Request) string {
	host, _, err := net.SplitHostPort(request.RemoteAddr)
	if err != nil {
		return request.RemoteAddr
	}
	return host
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
