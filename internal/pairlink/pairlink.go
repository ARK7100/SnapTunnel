// Package pairlink builds and parses the single copy-pasteable
//
//	mytunnel://<host>:<port>?token=<token>&fp=<64-hex>[&domain=<d>&scheme=<http|https>]
//
// pairing link that replaces juggling -relay, -token and -cert-fp. The relay
// prints one in its startup block; the client accepts one with -pair, in the
// UI, or as "pairingLink" in POST /api/tunnel/start.
//
// Pure standard library. The token travels inside the link, so a link is a
// secret: callers must never log it or write it to disk.
package pairlink

import (
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Scheme is the URL scheme of a pairing link.
const Scheme = "mytunnel"

// Link is a parsed pairing link.
type Link struct {
	Host   string // hostname or IP, no brackets
	Port   string // control port, decimal
	Token  string
	FP     string // 64 lowercase hex chars
	Domain string // optional public domain (normalized), e.g. example.duckdns.org
	Scheme string // optional public URL scheme: "http" or "https"
}

// Addr returns host:port suitable for dialing (IPv6 bracketed).
func (l Link) Addr() string { return net.JoinHostPort(l.Host, l.Port) }

// ---------------------------------------------------------------- normalizers

// NormalizeFP strips colons/spaces/dashes, lowercases, and checks for exactly
// 64 hex characters (a SHA-256 digest).
func NormalizeFP(s string) (string, error) {
	s = strings.ToLower(strings.NewReplacer(":", "", " ", "", "-", "", "\t", "").Replace(strings.TrimSpace(s)))
	if len(s) != 64 {
		return "", errors.New("fingerprint must be a SHA-256 hash: 64 hex characters (colons allowed)")
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", errors.New("fingerprint must be hexadecimal")
	}
	return s, nil
}

var domainRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:[0-9]{1,5})?$`)

// NormalizeDomain trims whitespace and strips a leading http:// or https://,
// a leading "*." (wildcard notation) and trailing slashes, then lowercases and
// validates what is left (a DNS name with an optional :port). "" stays "".
func NormalizeDomain(s string) (string, error) {
	s = strings.TrimSpace(s)
	low := strings.ToLower(s)
	switch {
	case strings.HasPrefix(low, "https://"):
		s = s[len("https://"):]
	case strings.HasPrefix(low, "http://"):
		s = s[len("http://"):]
	}
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimRight(s, "/")
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "", nil
	}
	if !domainRE.MatchString(s) {
		return "", errors.New("invalid public domain " + strconv.Quote(s) + ": want a DNS name such as example.duckdns.org")
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		if n, err := strconv.Atoi(s[i+1:]); err != nil || n < 1 || n > 65535 {
			return "", errors.New("invalid port in public domain " + strconv.Quote(s))
		}
	}
	return s, nil
}

// NormalizeScheme accepts "http" or "https" (any case). "" stays "".
func NormalizeScheme(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "", "http", "https":
		return s, nil
	}
	return "", errors.New(`public scheme must be "http" or "https"`)
}

// ---------------------------------------------------------------------- build

// Build renders a pairing link. host may be a hostname, an IP, or a
// human-readable placeholder such as "<this-server-ip>" (relay banner); it is
// emitted as is, with port appended. fp is lowercased with colons stripped.
// domain and scheme are only included when domain is non-empty.
func Build(host, port, token, fp, domain, scheme string) string {
	hostport := host + ":" + port
	if ip := net.ParseIP(host); ip != nil && strings.Contains(host, ":") {
		hostport = net.JoinHostPort(host, port)
	}
	q := url.Values{}
	q.Set("token", token)
	q.Set("fp", strings.ToLower(strings.ReplaceAll(fp, ":", "")))
	if domain != "" {
		q.Set("domain", domain)
		if scheme != "" {
			q.Set("scheme", scheme)
		}
	}
	// url.Values.Encode sorts keys; emit the documented order instead.
	var b strings.Builder
	b.WriteString(Scheme + "://" + hostport + "?")
	order := []string{"token", "fp", "domain", "scheme"}
	first := true
	for _, k := range order {
		if v, ok := q[k]; ok {
			if !first {
				b.WriteByte('&')
			}
			first = false
			b.WriteString(k + "=" + url.QueryEscape(v[0]))
		}
	}
	return b.String()
}

// ---------------------------------------------------------------------- parse

// Parse validates and decodes a pairing link. Errors are phrased for the
// person who pasted it.
func Parse(raw string) (Link, error) {
	var l Link
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return l, errors.New("pairing link is empty")
	}
	if i := strings.Index(raw, "://"); i < 0 || !strings.EqualFold(raw[:i], Scheme) {
		return l, errors.New("pairing link must start with " + Scheme + "://")
	}
	if strings.Contains(raw, "<") || strings.Contains(raw, ">") {
		return l, errors.New("pairing link still contains a <placeholder>: replace it with the relay's real address")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return l, errors.New("malformed pairing link: " + trimErr(err))
	}
	if u.User != nil || (u.Path != "" && u.Path != "/") {
		return l, errors.New("pairing link must look like " + Scheme + "://host:port?token=...&fp=...")
	}
	l.Host = u.Hostname()
	if l.Host == "" {
		return l, errors.New("pairing link has no host")
	}
	l.Port = u.Port()
	if l.Port == "" {
		return l, errors.New("pairing link has no port (expected host:port)")
	}
	if n, err := strconv.Atoi(l.Port); err != nil || n < 1 || n > 65535 {
		return l, errors.New("pairing link has an invalid port")
	}
	q := u.Query()
	if l.Token = q.Get("token"); strings.TrimSpace(l.Token) == "" {
		return l, errors.New("pairing link has no token")
	}
	l.Token = strings.TrimSpace(l.Token)
	if l.FP, err = NormalizeFP(q.Get("fp")); err != nil {
		if q.Get("fp") == "" {
			return l, errors.New("pairing link has no fp (certificate fingerprint)")
		}
		return l, errors.New("pairing link has an invalid fp: " + err.Error())
	}
	if l.Domain, err = NormalizeDomain(q.Get("domain")); err != nil {
		return l, errors.New("pairing link has an invalid domain: " + err.Error())
	}
	if l.Scheme, err = NormalizeScheme(q.Get("scheme")); err != nil {
		return l, errors.New("pairing link has an invalid scheme: " + err.Error())
	}
	if l.Domain == "" {
		l.Scheme = "" // a scheme without a domain has nothing to apply to
	} else if l.Scheme == "" {
		l.Scheme = "https"
	}
	return l, nil
}

func trimErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err.Error()
	}
	return err.Error()
}
