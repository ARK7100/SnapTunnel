package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"snaptunnel/internal/pairlink"
	"snaptunnel/internal/testutil"
)

// ------------------------------------------------- registration reply fields

func TestRegistrationReplyCarriesThePublicDomain(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)

	cases := []struct {
		name               string
		domain, scheme     string
		wantDom, wantSchem string
	}{
		{"unset: nothing added", "", "", "", ""},
		{"https domain", "example.duckdns.org", "https", "example.duckdns.org", "https"},
		{"http domain", "example.org", "http", "example.org", "http"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := startRelay(t, func(s *server) { s.publicDomain, s.publicScheme = c.domain, c.scheme })
			conn, resp := registerWith(t, h.tunnelAddr, registerRequest{Subdomain: "demo", Mode: modeHTTP, Token: testToken})
			defer conn.Close()
			if !resp.OK || resp.PublicDomain != c.wantDom || resp.PublicScheme != c.wantSchem {
				t.Fatalf("%+v", resp)
			}
			if resp.HTTPPort == 0 {
				t.Fatalf("no HTTP port: %+v", resp)
			}
		})
	}
}

func TestRegistrationReplyOmitsEmptyPublicFields(t *testing.T) {
	b, err := json.Marshal(registerResponse{OK: true, Subdomain: "demo", Mode: modeHTTP, HTTPPort: 8080, TCPPort: 8081})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "public") {
		t.Fatalf("unset public fields must be omitted: %s", b)
	}
	b, _ = json.Marshal(registerResponse{OK: true, PublicDomain: "example.org", PublicScheme: "https"})
	if !strings.Contains(string(b), `"publicDomain":"example.org"`) || !strings.Contains(string(b), `"publicScheme":"https"`) {
		t.Fatalf("%s", b)
	}
}

func TestSubdomainFromHostWithPublicDomains(t *testing.T) {
	for host, want := range map[string]string{
		"demo.example.duckdns.org":      "demo",
		"Demo.Example.DuckDNS.org":      "demo",
		"demo.example.duckdns.org:443":  "demo",
		"demo.example.duckdns.org.":     "demo",
		"demo.192.168.1.25.nip.io:8080": "demo",
		"example.duckdns.org":           "example", // the bare domain is not a tunnel: the registry has no such name
		"192.168.1.25:8080":             "",
		"":                              "",
	} {
		if got := subdomainFromHost(host); got != want {
			t.Errorf("%q -> %q, want %q", host, got, want)
		}
	}
}

// A request that reaches the HTTP edge through the reverse proxy with the
// public Host header is routed to the right tunnel.
func TestPublicDomainHostRoutesToTheTunnel(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t, func(s *server) { s.publicDomain, s.publicScheme = "example.duckdns.org", "https" })
	startTunnel(t, h, "demo", modeHTTP, backend(t, "demo").Listener.Addr().String())
	out := rawHTTP(t, h.httpAddr, "GET /hi HTTP/1.1\r\nHost: demo.example.duckdns.org\r\nConnection: close\r\n\r\n")
	if !strings.HasPrefix(out, "HTTP/1.1 200 ") || !strings.Contains(out, "demo|GET|/hi|demo.example.duckdns.org|") {
		t.Fatalf("%q", out)
	}
}

// ------------------------------------------------------------------- banner

func TestBannerPairingLink(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	linkRE := regexp.MustCompile(`(?m)^  (mytunnel://\S+)$`)
	link := func(t *testing.T, banner string) pairlink.Link {
		t.Helper()
		m := linkRE.FindStringSubmatch(banner)
		if m == nil {
			t.Fatalf("no pairing link in:\n%s", banner)
		}
		l, err := pairlink.Parse(m[1])
		if err != nil {
			t.Fatalf("%v in %s", err, m[1])
		}
		return l
	}

	// plain relay on a LAN/VPS address
	l := link(t, startupBanner("203.0.113.7:9000", "tok", false, fp, false))
	if l.Host != "203.0.113.7" || l.Port != "9000" || l.Token != "tok" || l.FP != fp || l.Domain != "" {
		t.Errorf("%+v", l)
	}
	// wildcard control address: placeholder host the operator must replace
	b := startupBanner(":9000", "tok", true, fp, false)
	if !strings.Contains(b, "mytunnel://<this-server-ip>:9000?token=tok&fp="+fp) {
		t.Errorf("wildcard banner:\n%s", b)
	}
	// with a public domain the link names it, scheme included
	l = link(t, startupBannerPublic("0.0.0.0:9000", "tok", false, fp, false, "example.duckdns.org", "https"))
	if l.Host != "example.duckdns.org" || l.Port != "9000" || l.Domain != "example.duckdns.org" || l.Scheme != "https" {
		t.Errorf("%+v", l)
	}
	l = link(t, startupBannerPublic("203.0.113.7:9000", "tok", false, fp, false, "example.org:8443", "http"))
	if l.Host != "example.org" || l.Domain != "example.org:8443" || l.Scheme != "http" {
		t.Errorf("a :port belongs to the public URL, not the control address: %+v", l)
	}
	// no token, no link; only the command line
	b = startupBanner("203.0.113.7:9000", "", false, fp, true)
	if strings.Contains(b, "mytunnel://") || !strings.Contains(b, "snaptunnel -relay 203.0.113.7:9000 -cert-fp "+fp) {
		t.Errorf("open relay banner:\n%s", b)
	}
	if got := publicURLPatternLine("example.org", "https", 8080); got != "public URL pattern: https://<subdomain>.example.org" {
		t.Errorf("%q", got)
	}
	if got := publicURLPatternLine("", "http", 8080); !strings.Contains(got, ".nip.io:8080") {
		t.Errorf("%q", got)
	}
}

// ------------------------------------------------------- binary & flags

func TestRelayBinaryPublicDomainFlags(t *testing.T) {
	bin := buildRelayBinary(t)

	t.Run("banner, READY and registration with -public-domain", func(t *testing.T) {
		p := startRelayBinary(t, bin, []string{"MYTUNNEL_TOKEN="}, localArgs("-token", "secret-tok", "-public-domain", "https://*.Example.DuckDNS.org/", "-trust-proxy")...)
		ready := p.waitLine(t, "READY", 10*time.Second)
		m := readyRE.FindStringSubmatch(ready) // the READY format did not change
		if m == nil {
			t.Fatalf("READY line changed: %q", ready)
		}
		deadline := time.Now().Add(5 * time.Second)
		var out string
		for time.Now().Before(deadline) {
			out = strings.Join(p.output(), "\n")
			// The banner (stdout) and the log lines (stderr) are separate pipes, so wait for both.
			if strings.Contains(out, "Connect from another machine") && strings.Contains(out, "public URL pattern:") {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		want := "mytunnel://example.duckdns.org:" + m[1][strings.LastIndex(m[1], ":")+1:] + "?token=secret-tok&fp=" + m[4] + "&domain=example.duckdns.org&scheme=https"
		if !strings.Contains(out, want) {
			t.Fatalf("banner lacks %s:\n%s", want, out)
		}
		if !strings.Contains(out, "public URL pattern: https://<subdomain>.example.duckdns.org") {
			t.Errorf("no URL pattern line:\n%s", out)
		}
		conn, err := tls.Dial("tcp", m[1], &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		fmt.Fprintf(conn, `{"subdomain":"demo","mode":"http","token":"secret-tok"}`+"\n")
		line, err := readLine(conn, 4096)
		if err != nil || !strings.Contains(string(line), `"publicDomain":"example.duckdns.org"`) || !strings.Contains(string(line), `"publicScheme":"https"`) {
			t.Fatalf("%q %v", line, err)
		}
	})

	t.Run("-public-scheme http", func(t *testing.T) {
		p := startRelayBinary(t, bin, []string{"MYTUNNEL_TOKEN="}, localArgs("-token", "t", "-public-domain", "example.org", "-public-scheme", "HTTP")...)
		m := readyRE.FindStringSubmatch(p.waitLine(t, "READY", 10*time.Second))
		conn, err := tls.Dial("tcp", m[1], &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		fmt.Fprintf(conn, `{"subdomain":"demo","mode":"http","token":"t"}`+"\n")
		line, _ := readLine(conn, 4096)
		if !strings.Contains(string(line), `"publicScheme":"http"`) {
			t.Fatalf("%s", line)
		}
	})

	t.Run("without the flags the reply has no public domain", func(t *testing.T) {
		p := startRelayBinary(t, bin, []string{"MYTUNNEL_TOKEN="}, localArgs("-token", "t")...)
		m := readyRE.FindStringSubmatch(p.waitLine(t, "READY", 10*time.Second))
		conn, err := tls.Dial("tcp", m[1], &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		fmt.Fprintf(conn, `{"subdomain":"demo","mode":"http","token":"t"}`+"\n")
		line, _ := readLine(conn, 4096)
		if strings.Contains(string(line), "public") || !strings.Contains(string(line), `"ok":true`) {
			t.Fatalf("%s", line)
		}
	})

	t.Run("invalid values exit with status 2", func(t *testing.T) {
		for name, args := range map[string][]string{
			"bad domain":      {"-public-domain", "not a domain"},
			"underscore":      {"-public-domain", "bad_host.example.org"},
			"bad scheme":      {"-public-domain", "example.org", "-public-scheme", "ftp"},
			"scheme alone":    {"-public-scheme", "gopher"},
			"domain with url": {"-public-domain", "https://example.org/path/x"},
		} {
			p := startRelayBinary(t, bin, nil, localArgs(append([]string{"-token", "t"}, args...)...)...)
			select {
			case <-p.exited:
				if code := p.cmd.ProcessState.ExitCode(); code != 2 {
					t.Errorf("%s: exit %d\n%s", name, code, strings.Join(p.output(), "\n"))
				}
			case <-time.After(5 * time.Second):
				t.Errorf("%s: relay kept running", name)
			}
		}
	})
}

// ------------------------------------------------------- trust-proxy keys

func TestRateLimitKey(t *testing.T) {
	hdr := func(kv ...string) http.Header {
		h := http.Header{}
		for i := 0; i < len(kv); i += 2 {
			h.Add(kv[i], kv[i+1])
		}
		return h
	}
	for name, c := range map[string]struct {
		trust bool
		peer  string
		h     http.Header
		want  string
	}{
		"flag off, loopback peer: headers ignored":      {false, "127.0.0.1:5000", hdr("X-Forwarded-For", "198.51.100.9"), "127.0.0.1"},
		"flag off, private peer: headers ignored":       {false, "172.18.0.3:5000", hdr("X-Forwarded-For", "198.51.100.9"), "172.18.0.3"},
		"loopback proxy forwards the client":            {true, "127.0.0.1:5000", hdr("X-Forwarded-For", "198.51.100.9"), "198.51.100.9"},
		"docker bridge proxy (10/172/192.168)":          {true, "172.18.0.3:5000", hdr("X-Forwarded-For", "198.51.100.9"), "198.51.100.9"},
		"10/8 proxy":                                    {true, "10.1.2.3:1", hdr("X-Forwarded-For", "198.51.100.9"), "198.51.100.9"},
		"192.168 proxy":                                 {true, "192.168.1.2:1", hdr("X-Forwarded-For", "198.51.100.9"), "198.51.100.9"},
		"IPv6 loopback proxy":                           {true, "[::1]:5000", hdr("X-Forwarded-For", "2001:db8::7"), "2001:db8::7"},
		"public peer cannot spoof":                      {true, "203.0.113.50:5000", hdr("X-Forwarded-For", "198.51.100.9", "X-Real-IP", "198.51.100.9"), "203.0.113.50"},
		"public IPv6 peer cannot spoof":                 {true, "[2001:db8::5]:5000", hdr("X-Forwarded-For", "198.51.100.9"), "2001:db8::5"},
		"rightmost public entry wins over client claim": {true, "127.0.0.1:1", hdr("X-Forwarded-For", "1.1.1.1, 198.51.100.9, 10.0.0.2"), "198.51.100.9"},
		"several header lines":                          {true, "127.0.0.1:1", hdr("X-Forwarded-For", "1.1.1.1", "X-Forwarded-For", "198.51.100.9"), "198.51.100.9"},
		"all private: first valid entry":                {true, "127.0.0.1:1", hdr("X-Forwarded-For", "10.9.9.9, 192.168.0.4"), "10.9.9.9"},
		"garbage entries are skipped":                   {true, "127.0.0.1:1", hdr("X-Forwarded-For", "unknown, , 198.51.100.9"), "198.51.100.9"},
		"X-Real-IP fallback":                            {true, "127.0.0.1:1", hdr("X-Real-IP", "198.51.100.10"), "198.51.100.10"},
		"garbage X-Real-IP falls back to the peer":      {true, "127.0.0.1:1", hdr("X-Real-IP", "nope"), "127.0.0.1"},
		"no headers: the peer":                          {true, "127.0.0.1:1", http.Header{}, "127.0.0.1"},
		"bare host peer":                                {true, "127.0.0.1", hdr("X-Forwarded-For", "198.51.100.9"), "198.51.100.9"},
		"XFF with ports":                                {true, "127.0.0.1:1", hdr("X-Forwarded-For", "198.51.100.9:4444"), "198.51.100.9"},
	} {
		if got := rateLimitKey(c.trust, c.peer, c.h); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestIsTrustedProxyPeer(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:1": true, "[::1]:1": true, "10.0.0.1:1": true, "172.16.0.1:1": true, "172.31.255.1:1": true, "192.168.5.5:1": true, "[fd00::1]:1": true,
		"172.32.0.1:1": false, "11.0.0.1:1": false, "8.8.8.8:53": false, "203.0.113.1:1": false, "[2001:db8::1]:1": false, "100.64.0.1:1": false, "": false, "garbage": false,
	} {
		if got := isTrustedProxyPeer(addr); got != want {
			t.Errorf("%q: %v, want %v", addr, got, want)
		}
	}
}

func statusOf(t *testing.T, raw string) int {
	t.Helper()
	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), nil)
	if err != nil {
		t.Fatalf("%v: %q", err, raw)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// End to end through the HTTP edge: the limiter charges the forwarded client
// only when -trust-proxy is set and the peer is the (loopback) proxy.
func TestTrustProxyRateLimitingIntegration(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	run := func(t *testing.T, trust bool, xff func(i int) string) (ok, limited int) {
		t.Helper()
		h := startRelay(t, func(s *server) {
			s.limiter = newRateLimiter(1) // burst 10 per key
			s.trustProxy = trust
		})
		startTunnel(t, h, "tp", modeHTTP, backend(t, "tp").Listener.Addr().String())
		host := hostFor(h, "tp")
		for i := 0; i < 40; i++ {
			req := "GET /" + fmt.Sprint(i) + " HTTP/1.1\r\nHost: " + host + "\r\n"
			if v := xff(i); v != "" {
				req += "X-Forwarded-For: " + v + "\r\n"
			}
			switch code := statusOf(t, rawHTTP(t, h.httpAddr, req+"Connection: close\r\n\r\n")); code {
			case 200:
				ok++
			case 429:
				limited++
			default:
				t.Fatalf("status %d", code)
			}
		}
		return
	}

	t.Run("trust on: one forwarded client shares one bucket", func(t *testing.T) {
		ok, limited := run(t, true, func(int) string { return "198.51.100.9" })
		if ok < 10 || ok > 12 || limited < 28 {
			t.Fatalf("ok=%d limited=%d", ok, limited)
		}
	})
	t.Run("trust on: distinct forwarded clients each get their own bucket", func(t *testing.T) {
		ok, limited := run(t, true, func(i int) string { return fmt.Sprintf("198.51.100.%d", i+1) })
		if ok != 40 || limited != 0 {
			t.Fatalf("ok=%d limited=%d", ok, limited)
		}
	})
	t.Run("trust off: the header is ignored even from loopback", func(t *testing.T) {
		ok, limited := run(t, false, func(i int) string { return fmt.Sprintf("198.51.100.%d", i+1) })
		if ok < 10 || ok > 12 || limited < 28 {
			t.Fatalf("a spoofed header escaped the limiter: ok=%d limited=%d", ok, limited)
		}
	})
	t.Run("trust on, no header: falls back to the peer", func(t *testing.T) {
		ok, limited := run(t, true, func(int) string { return "" })
		if ok < 10 || ok > 12 || limited < 28 {
			t.Fatalf("ok=%d limited=%d", ok, limited)
		}
	})
}
