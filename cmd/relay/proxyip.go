package main

import (
	"net"
	"net/http"
	"strings"
)

// isTrustedProxyPeer reports whether a TCP peer address may be a reverse proxy
// of ours: loopback (a Caddy on the same host) or a private RFC 1918 / ULA
// address (a Caddy container on a Docker bridge network). Public addresses are
// never trusted, so a stranger can not spoof X-Forwarded-For. addr may be
// "host:port" or a bare host.
func isTrustedProxyPeer(addr string) bool {
	ip := parseIPLoose(addr)
	return ip != nil && (ip.IsLoopback() || ip.IsPrivate())
}

// parseIPLoose parses "1.2.3.4", "1.2.3.4:80", "[::1]:80", "::1" and "[::1]".
func parseIPLoose(s string) net.IP {
	s = strings.TrimSpace(s)
	if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
		return ip
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return net.ParseIP(h)
	}
	return nil
}

func isPrivateOrLoopback(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
}

// forwardedClientIP picks the client address out of proxy headers:
// the rightmost non-private, non-loopback X-Forwarded-For entry (entries to
// its right were added by our own trusted proxies; entries to its left are
// whatever the client claimed), else the first valid X-Forwarded-For entry,
// else X-Real-IP. It returns "" when no header holds a valid IP.
func forwardedClientIP(h http.Header) string {
	var ips []net.IP
	for _, line := range h.Values("X-Forwarded-For") {
		for _, part := range strings.Split(line, ",") {
			if ip := parseIPLoose(part); ip != nil {
				ips = append(ips, ip)
			}
		}
	}
	for i := len(ips) - 1; i >= 0; i-- {
		if !isPrivateOrLoopback(ips[i]) {
			return ips[i].String()
		}
	}
	if len(ips) > 0 {
		return ips[0].String()
	}
	if ip := parseIPLoose(h.Get("X-Real-IP")); ip != nil {
		return ip.String()
	}
	return ""
}

// rateLimitKey is the identity the per-IP rate limiter charges a request to.
// Forwarded headers are honoured ONLY when trustProxy is set AND the TCP peer
// is loopback/private; in every other case (flag off, or a public caller that
// could forge the headers) the key is the peer's own address.
func rateLimitKey(trustProxy bool, remoteAddr string, h http.Header) string {
	peer := remoteAddr
	if ip := parseIPLoose(remoteAddr); ip != nil {
		peer = ip.String()
	}
	if trustProxy && isTrustedProxyPeer(remoteAddr) {
		if ip := forwardedClientIP(h); ip != "" {
			return ip
		}
	}
	return peer
}
