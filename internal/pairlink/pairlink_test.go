package pairlink

import (
	"strings"
	"testing"
)

const fpLower = "0f9003404c23ecfb419c1db6c566deacf48c761e3a35e1fa3015ee4a3fe81dba"

func colonUpper(fp string) string {
	var parts []string
	for i := 0; i < len(fp); i += 2 {
		parts = append(parts, strings.ToUpper(fp[i:i+2]))
	}
	return strings.Join(parts, ":")
}

func TestNormalizeDomain(t *testing.T) {
	for in, want := range map[string]string{
		"":                            "",
		"   ":                         "",
		"example.duckdns.org":         "example.duckdns.org",
		"  Example.DuckDNS.org  ":     "example.duckdns.org",
		"https://example.org":         "example.org",
		"HTTP://example.org/":         "example.org",
		"*.example.org":               "example.org",
		"https://*.example.org///":    "example.org",
		" http://*.Demo.example.org/": "demo.example.org",
		"example.org:8443":            "example.org:8443",
	} {
		got, err := NormalizeDomain(in)
		if err != nil || got != want {
			t.Errorf("NormalizeDomain(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"exa mple.org", "example.org/path", "-bad.org", "a..b", "example.org:0", "example.org:99999", "exa_mple.org", "<x>"} {
		if got, err := NormalizeDomain(bad); err == nil {
			t.Errorf("NormalizeDomain(%q) = %q, want an error", bad, got)
		}
	}
}

func TestNormalizeScheme(t *testing.T) {
	for in, want := range map[string]string{"": "", "http": "http", " HTTPS ": "https"} {
		if got, err := NormalizeScheme(in); err != nil || got != want {
			t.Errorf("NormalizeScheme(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"ftp", "tcp", "https://", "ws"} {
		if _, err := NormalizeScheme(bad); err == nil {
			t.Errorf("NormalizeScheme(%q) accepted", bad)
		}
	}
}

func TestBuildThenParseRoundTrips(t *testing.T) {
	for _, c := range []struct{ host, port, token, domain, scheme string }{
		{"203.0.113.7", "9000", "tok", "", ""},
		{"relay.example.org", "9000", "tok", "", ""},
		{"example.duckdns.org", "9000", "a b&c=d/é+", "example.duckdns.org", "https"},
		{"2001:db8::1", "9443", "tok", "", ""},
		{"example.org", "9000", "tok", "example.org", "http"},
	} {
		link := Build(c.host, c.port, c.token, colonUpper(fpLower), c.domain, c.scheme)
		l, err := Parse(link)
		if err != nil {
			t.Fatalf("Parse(%q): %v", link, err)
		}
		if l.Host != c.host || l.Port != c.port || l.Token != c.token || l.FP != fpLower || l.Domain != c.domain || l.Scheme != c.scheme {
			t.Errorf("round trip of %q gave %+v", link, l)
		}
	}
	// the documented parameter order, and fp lowercased without colons
	got := Build("h.example", "9000", "t", colonUpper(fpLower), "d.example", "https")
	if want := "mytunnel://h.example:9000?token=t&fp=" + fpLower + "&domain=d.example&scheme=https"; got != want {
		t.Errorf("Build = %q, want %q", got, want)
	}
	// without a domain neither domain nor scheme appear
	if got := Build("h", "1", "t", fpLower, "", "https"); strings.Contains(got, "domain") || strings.Contains(got, "scheme") {
		t.Errorf("domain-less link carries public params: %q", got)
	}
}

func TestParseDefaultsAndNormalization(t *testing.T) {
	// domain without scheme defaults to https; a scheme without domain is dropped
	l, err := Parse("MYTUNNEL://Relay.Example.org:9000?token=t&fp=" + colonUpper(fpLower) + "&domain=https://*.Example.org/")
	if err != nil || l.Domain != "example.org" || l.Scheme != "https" || l.FP != fpLower || l.Host != "Relay.Example.org" {
		t.Fatalf("%+v %v", l, err)
	}
	l, err = Parse("mytunnel://1.2.3.4:9000?token=t&fp=" + fpLower + "&scheme=http")
	if err != nil || l.Scheme != "" || l.Domain != "" || l.Addr() != "1.2.3.4:9000" {
		t.Fatalf("%+v %v", l, err)
	}
	if l, _ = Parse("mytunnel://[::1]:9000?token=t&fp=" + fpLower); l.Addr() != "[::1]:9000" {
		t.Fatalf("ipv6 addr %q", l.Addr())
	}
}

func TestParseRejectsBadLinks(t *testing.T) {
	ok := "token=t&fp=" + fpLower
	for _, c := range []struct{ link, want string }{
		{"", "empty"},
		{"https://1.2.3.4:9000?" + ok, "must start with mytunnel://"},
		{"1.2.3.4:9000?" + ok, "must start with mytunnel://"},
		{"mytunnels://1.2.3.4:9000?" + ok, "must start with mytunnel://"},
		{"mytunnel://:9000?" + ok, "no host"},
		{"mytunnel://1.2.3.4?" + ok, "no port"},
		{"mytunnel://1.2.3.4:0?" + ok, "invalid port"},
		{"mytunnel://1.2.3.4:70000?" + ok, "invalid port"},
		{"mytunnel://1.2.3.4:9000?fp=" + fpLower, "no token"},
		{"mytunnel://1.2.3.4:9000?token=&fp=" + fpLower, "no token"},
		{"mytunnel://1.2.3.4:9000?token=t", "no fp"},
		{"mytunnel://1.2.3.4:9000?token=t&fp=abcd", "invalid fp"},
		{"mytunnel://1.2.3.4:9000?token=t&fp=" + fpLower + "00", "invalid fp"},
		{"mytunnel://1.2.3.4:9000?token=t&fp=" + strings.Repeat("zz", 32), "invalid fp"},
		{"mytunnel://1.2.3.4:9000?token=t&fp=" + fpLower + "&scheme=ftp&domain=a.org", "invalid scheme"},
		{"mytunnel://1.2.3.4:9000?token=t&fp=" + fpLower + "&domain=a b", "invalid domain"},
		{"mytunnel://<this-server-ip>:9000?" + ok, "placeholder"},
		{"mytunnel://user@1.2.3.4:9000?" + ok, "must look like"},
		{"mytunnel://1.2.3.4:9000/extra?" + ok, "must look like"},
	} {
		_, err := Parse(c.link)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("Parse(%q): error %v, want one containing %q", c.link, err, c.want)
		}
	}
}
