package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"snaptunnel/internal/pairlink"
	"snaptunnel/internal/testutil"
)

const pairFP = "0f9003404c23ecfb419c1db6c566deacf48c761e3a35e1fa3015ee4a3fe81dba"

// ----------------------------------------------------------- parsePairingLink

func TestParsePairingLinkValid(t *testing.T) {
	var pairs []string
	for i := 0; i < len(pairFP); i += 2 {
		pairs = append(pairs, strings.ToUpper(pairFP[i:i+2]))
	}
	upper := strings.Join(pairs, ":") // 0F:90:03:...
	for name, c := range map[string]struct {
		link                                        string
		host, port, token, domain, scheme, wantAddr string
	}{
		"bare":              {"mytunnel://203.0.113.7:9000?token=abc&fp=" + pairFP, "203.0.113.7", "9000", "abc", "", "", "203.0.113.7:9000"},
		"colon upper fp":    {"mytunnel://relay.example.org:9000?token=abc&fp=" + upper, "relay.example.org", "9000", "abc", "", "", "relay.example.org:9000"},
		"with domain":       {"mytunnel://example.duckdns.org:9000?token=abc&fp=" + pairFP + "&domain=example.duckdns.org", "example.duckdns.org", "9000", "abc", "example.duckdns.org", "https", "example.duckdns.org:9000"},
		"domain and scheme": {"mytunnel://h.example:9000?token=abc&fp=" + pairFP + "&domain=d.example&scheme=http", "h.example", "9000", "abc", "d.example", "http", "h.example:9000"},
		"encoded token":     {"mytunnel://h.example:9000?token=a%2Bb%26c&fp=" + pairFP, "h.example", "9000", "a+b&c", "", "", "h.example:9000"},
		"ipv6":              {"mytunnel://[2001:db8::1]:9000?token=t&fp=" + pairFP, "2001:db8::1", "9000", "t", "", "", "[2001:db8::1]:9000"},
		"surrounding space": {"  mytunnel://h.example:9000?token=t&fp=" + pairFP + "\n", "h.example", "9000", "t", "", "", "h.example:9000"},
	} {
		l, err := parsePairingLink(c.link)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if l.Host != c.host || l.Port != c.port || l.Token != c.token || l.FP != pairFP || l.Domain != c.domain || l.Scheme != c.scheme || l.Addr() != c.wantAddr {
			t.Errorf("%s: %+v", name, l)
		}
	}
}

func TestParsePairingLinkErrorsAreConfigErrors(t *testing.T) {
	for _, c := range []struct{ link, want string }{
		{"http://203.0.113.7:9000?token=a&fp=" + pairFP, "mytunnel://"},
		{"mytunnel://:9000?token=a&fp=" + pairFP, "no host"},
		{"mytunnel://203.0.113.7?token=a&fp=" + pairFP, "no port"},
		{"mytunnel://203.0.113.7:9000?fp=" + pairFP, "no token"},
		{"mytunnel://203.0.113.7:9000?token=a&fp=abc", "invalid fp"},
		{"mytunnel://203.0.113.7:9000?token=a&fp=" + pairFP[:63], "invalid fp"},
		{"mytunnel://203.0.113.7:9000?token=a", "fp"},
	} {
		_, err := parsePairingLink(c.link)
		var ce *configError
		if err == nil || !errors.As(err, &ce) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v (configError=%v), want %q", c.link, err, errors.As(err, &ce), c.want)
		}
	}
}

// ------------------------------------------------------------ URL precedence

func TestResolvePublicURLPrecedence(t *testing.T) {
	base := urlInputs{Mode: "http", Sub: "demo", RelayHost: "203.0.113.7", HTTPPort: 8080, TCPPort: 8081}
	with := func(f func(*urlInputs)) urlInputs { in := base; f(&in); return in }
	for name, c := range map[string]struct {
		in   urlInputs
		want string
	}{
		"nip.io on the relay host":    {base, "http://demo.203.0.113.7.nip.io:8080"},
		"hostname relay, no nip.io":   {with(func(i *urlInputs) { i.RelayHost = "relay.example.org" }), "http://demo.relay.example.org:8080"},
		"loopback relay (This PC)":    {with(func(i *urlInputs) { i.RelayHost = "127.0.0.1" }), "http://demo.127.0.0.1.nip.io:8080"},
		"LAN IP replaces loopback":    {with(func(i *urlInputs) { i.RelayHost = "127.0.0.1"; i.LANIP = "192.168.1.25" }), "http://demo.192.168.1.25.nip.io:8080"},
		"LAN port 80 is omitted":      {with(func(i *urlInputs) { i.LANIP = "192.168.1.25"; i.HTTPPort = 80 }), "http://demo.192.168.1.25.nip.io"},
		"relay response domain":       {with(func(i *urlInputs) { i.RelayDomain, i.RelayScheme = "example.duckdns.org", "https" }), "https://demo.example.duckdns.org"},
		"relay domain defaults https": {with(func(i *urlInputs) { i.RelayDomain = "example.org" }), "https://demo.example.org"},
		"relay http domain":           {with(func(i *urlInputs) { i.RelayDomain, i.RelayScheme = "example.org", "http" }), "http://demo.example.org"},
		"pair beats relay": {with(func(i *urlInputs) {
			i.PairDomain, i.PairScheme = "pair.example", "http"
			i.RelayDomain, i.RelayScheme = "relay.example", "https"
		}), "http://demo.pair.example"},
		"override beats pair and relay": {with(func(i *urlInputs) {
			i.OverrideDomain, i.OverrideScheme = "over.example", "https"
			i.PairDomain = "pair.example"
			i.RelayDomain = "relay.example"
		}), "https://demo.over.example"},
		"override domain only": {with(func(i *urlInputs) {
			i.OverrideDomain = "over.example"
			i.RelayDomain, i.RelayScheme = "relay.example", "http"
		}), "https://demo.over.example"},
		"scheme override alone applies": {with(func(i *urlInputs) { i.OverrideScheme = "http"; i.RelayDomain, i.RelayScheme = "relay.example", "https" }), "http://demo.relay.example"},
		"scheme override w/o domain":    {with(func(i *urlInputs) { i.OverrideScheme = "https" }), "http://demo.203.0.113.7.nip.io:8080"},
		"domain beats LAN IP":           {with(func(i *urlInputs) { i.LANIP = "192.168.1.25"; i.RelayDomain = "example.org" }), "https://demo.example.org"},
		"domain with port":              {with(func(i *urlInputs) { i.RelayDomain, i.RelayScheme = "example.org:8443", "https" }), "https://demo.example.org:8443"},
		"multi-label domain":            {with(func(i *urlInputs) { i.RelayDomain = "example.duckdns.org" }), "https://demo.example.duckdns.org"},
		"tcp mode ignores domains":      {with(func(i *urlInputs) { i.Mode = "tcp"; i.RelayDomain = "example.org" }), "tcp://203.0.113.7:8081"},
		"tcp mode on LAN":               {with(func(i *urlInputs) { i.Mode = "tcp"; i.RelayHost = "127.0.0.1"; i.LANIP = "192.168.1.25" }), "tcp://192.168.1.25:8081"},
	} {
		if got := resolvePublicURL(c.in); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// The pre-existing helper is untouched.
	if got := publicURL("http", "demo", "1.2.3.4", 8080, 8081); got != "http://demo.1.2.3.4.nip.io:8080" {
		t.Errorf("publicURL: %q", got)
	}
}

// The Manager applies the precedence to what the relay really answered.
func TestManagerPublicURLFromRegistrationPairAndOverride(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	fake := newFakeRelay(t, true, func(int, registerRequest) registerResponse {
		return registerResponse{OK: true, HTTPPort: 8080, TCPPort: 8081, PublicDomain: "example.duckdns.org", PublicScheme: "https"}
	})
	run := func(mod func(*tunnelConfig)) string {
		t.Helper()
		m := NewManager(context.Background(), quietLog)
		defer m.Stop()
		cfg := testCfg(fake)
		mod(&cfg)
		if cfg.Scope == "lan" { // Local Wi-Fi needs a managed relay: pretend this loopback one is ours
			m.setLocal(&localRelay{addr: cfg.RelayAddr, scope: "lan", token: "tok", fp: cfg.CertFP})
		}
		if err := m.Start(cfg); err != nil {
			t.Fatal(err)
		}
		return m.Status().PublicURL
	}
	if got := run(func(*tunnelConfig) {}); got != "https://demo.example.duckdns.org" {
		t.Errorf("relay response: %q", got)
	}
	if got := run(func(c *tunnelConfig) { c.PairDomain, c.PairScheme = "pair.example.org", "http" }); got != "http://demo.pair.example.org" {
		t.Errorf("pair: %q", got)
	}
	if got := run(func(c *tunnelConfig) { c.PairDomain = "pair.example.org"; c.OverrideDomain = "x.example.net" }); got != "https://demo.x.example.net" {
		t.Errorf("override: %q", got)
	}
	// A relay without -public-domain: the nip.io URL, with the LAN IP in Local Wi-Fi mode.
	plain := newFakeRelay(t, true, okReply)
	if got := run(func(c *tunnelConfig) { c.RelayAddr, c.CertFP = plain.addr, plain.fp }); got != "http://demo.127.0.0.1.nip.io:8080" {
		t.Errorf("nip.io: %q", got)
	}
	if got := run(func(c *tunnelConfig) {
		c.RelayAddr, c.CertFP, c.Scope, c.LANIP = plain.addr, plain.fp, "lan", "192.168.1.25"
	}); got != "http://demo.192.168.1.25.nip.io:8080" {
		t.Errorf("LAN: %q", got)
	}
	// A LAN IP is only used when the scope really is lan.
	if got := run(func(c *tunnelConfig) {
		c.RelayAddr, c.CertFP, c.Scope, c.LANIP = plain.addr, plain.fp, "local", "192.168.1.25"
	}); got != "http://demo.127.0.0.1.nip.io:8080" {
		t.Errorf("stale LAN IP: %q", got)
	}
}

// ------------------------------------------------- pairingLink in /api/tunnel/start

func TestStartWithOnlyAPairingLinkConnectsToARealRelay(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	rp := startRelayProc(t, "")
	_, port := echoBackend(t)
	h := startClient(t)
	link := pairlink.Build("127.0.0.1", portOf(t, rp.tunnelAddr), testToken, rp.fp, "", "")

	// No relayAddr, token or certFP typed anywhere: the link carries all three.
	code, raw := h.api(t, "POST", "/api/tunnel/start", map[string]any{"localPort": port, "subdomain": "paired", "pairingLink": link})
	var st Status
	_ = json.Unmarshal(raw, &st)
	if code != 200 || !st.Connected || st.RelayAddr != rp.tunnelAddr {
		t.Fatalf("%d %s", code, raw)
	}
	if resp, body := publicDo(t, st.PublicURL, "GET", "/x", ""); resp.StatusCode != 200 || !strings.HasPrefix(body, "GET|/x|") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	h.api(t, "POST", "/api/tunnel/stop", nil)

	// Same link, a wrong pin typed by hand wins over the link (manual edits are respected) and fails closed.
	code, raw = h.api(t, "POST", "/api/tunnel/start", map[string]any{"localPort": port, "subdomain": "paired", "pairingLink": link, "certFP": strings.Repeat("ab", 32)})
	if code == 200 || !strings.Contains(string(raw), "fingerprint mismatch") {
		t.Fatalf("typed certFP must override the link: %d %s", code, raw)
	}
}

func TestPairingLinkSecretsNeverGoToAnotherRelay(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	linked := newFakeRelay(t, false, okReply)
	other := newFakeRelay(t, false, okReply)
	h := startClient(t)
	link := pairlink.Build("127.0.0.1", portOf(t, linked.addr), "LINK-SECRET-TOKEN", linked.fp, "link.example.org", "https")

	// The user typed another relay: the link's token and pin must not travel there.
	h.api(t, "POST", "/api/tunnel/start", map[string]any{"localPort": 9, "subdomain": "x", "relayAddr": other.addr, "pairingLink": link})
	for _, r := range other.reqs() {
		if strings.Contains(r.Token, "LINK-SECRET") {
			t.Fatalf("pairing token sent to a relay the link does not name: %+v", r)
		}
	}
	if len(linked.reqs()) != 0 {
		t.Fatalf("the linked relay was contacted although another was requested")
	}
}

func TestPairingLinkDomainAppliesOnlyToItsOwnRelay(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	fake := newFakeRelay(t, true, okReply)
	h := startClient(t)
	link := pairlink.Build("127.0.0.1", portOf(t, fake.addr), "tok", fake.fp, "pair.example.org", "https")
	start := func(extra map[string]any) Status {
		t.Helper()
		body := map[string]any{"localPort": 9, "subdomain": "demo", "relayAddr": fake.addr, "token": "tok", "certFP": fake.fp}
		for k, v := range extra {
			body[k] = v
		}
		code, raw := h.api(t, "POST", "/api/tunnel/start", body)
		if code != 200 {
			t.Fatalf("%d %s", code, raw)
		}
		var st Status
		_ = json.Unmarshal(raw, &st)
		return st
	}
	if st := start(map[string]any{"pairingLink": link}); st.PublicURL != "https://demo.pair.example.org" {
		t.Errorf("link domain: %q", st.PublicURL)
	}
	// A -pair default behaves the same, but only for the relay it names.
	h.m.defPair = &pairlink.Link{Host: "127.0.0.1", Port: portOf(t, fake.addr), Domain: "flag.example.org", Scheme: "http"}
	if st := start(nil); st.PublicURL != "http://demo.flag.example.org" {
		t.Errorf("-pair default domain: %q", st.PublicURL)
	}
	h.m.defPair = &pairlink.Link{Host: "127.0.0.1", Port: "1", Domain: "flag.example.org", Scheme: "http"}
	if st := start(nil); st.PublicURL != "http://demo.127.0.0.1.nip.io:8080" {
		t.Errorf("-pair for another relay leaked its domain: %q", st.PublicURL)
	}
	// -public-domain / -public-scheme overrides beat the link.
	h.m.overrideDomain, h.m.overrideScheme = "override.example.net", "http"
	if st := start(map[string]any{"pairingLink": link}); st.PublicURL != "http://demo.override.example.net" {
		t.Errorf("override: %q", st.PublicURL)
	}
}

func TestStartRejectsBadPairingLinks(t *testing.T) {
	h := startClient(t)
	for _, link := range []string{
		"http://203.0.113.7:9000?token=a&fp=" + pairFP, "mytunnel://203.0.113.7:9000?fp=" + pairFP,
		"mytunnel://203.0.113.7:9000?token=a&fp=12", "mytunnel://203.0.113.7?token=a&fp=" + pairFP, "garbage",
	} {
		code, raw := h.api(t, "POST", "/api/tunnel/start", map[string]any{"localPort": 9, "subdomain": "x", "pairingLink": link})
		if code != 400 || !strings.Contains(string(raw), "pairing link") {
			t.Errorf("%q: %d %s", link, code, raw)
		}
	}
}

func portOf(t *testing.T, addr string) string {
	t.Helper()
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// ---------------------------------------------------- command-line flags (binary)

var (
	clientBinOnce sync.Once
	clientBinPath string
	clientBinErr  error
)

func clientBinary(t *testing.T) string {
	t.Helper()
	clientBinOnce.Do(func() {
		goTool, err := exec.LookPath("go")
		if err != nil {
			clientBinErr = err
			return
		}
		dir, err := os.MkdirTemp("", "snaptunnel-client-*")
		if err != nil {
			clientBinErr = err
			return
		}
		clientBinPath = filepath.Join(dir, "client")
		if runtime.GOOS == "windows" {
			clientBinPath += ".exe"
		}
		if out, err := exec.Command(goTool, "build", "-o", clientBinPath, "snaptunnel/cmd/client").CombinedOutput(); err != nil {
			clientBinErr = errors.New(err.Error() + "\n" + string(out))
		}
	})
	if clientBinErr != nil {
		t.Fatal(clientBinErr)
	}
	return clientBinPath
}

func TestPairAndPublicFlagsValidateOnStartup(t *testing.T) {
	bin := clientBinary(t)
	for name, args := range map[string][]string{
		"bad pair scheme":   {"-pair", "https://1.2.3.4:9000?token=a&fp=" + pairFP},
		"pair no token":     {"-pair", "mytunnel://1.2.3.4:9000?fp=" + pairFP},
		"pair bad fp":       {"-pair", "mytunnel://1.2.3.4:9000?token=a&fp=zz"},
		"bad public scheme": {"-public-scheme", "ftp"},
		"bad public domain": {"-public-domain", "not a domain/x"},
	} {
		cmd := exec.Command(bin, append([]string{"-no-browser", "-ui", "127.0.0.1:0"}, args...)...)
		var errb bytes.Buffer
		cmd.Stderr = &errb
		done := make(chan error, 1)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.ExitCode() != 2 || !strings.Contains(errb.String(), "invalid -") {
				t.Errorf("%s: exit %v stderr %q, want status 2 and 'invalid -...'", name, err, errb.String())
			}
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			t.Errorf("%s: client did not exit", name)
		}
	}
}

func TestPairFlagPointsTheUIAtTheLinkedRelay(t *testing.T) {
	bin := clientBinary(t)
	ui := freePort(t)
	link := pairlink.Build("203.0.113.9", "9443", "tok", pairFP, "pub.example.org", "https")
	cmd := exec.Command(bin, "-no-browser", "-ui", ui, "-pair", link, "-public-domain", "https://*.Override.Example.org/")
	var out syncBuf // written by os/exec's copier goroutine while we read it
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	var st Status
	testutil.Eventually(t, 10*time.Second, "UI up with the paired relay", func() bool {
		c, err := net.DialTimeout("tcp", ui, 200*time.Millisecond)
		if err != nil {
			return false
		}
		c.Close()
		return true
	})
	hc := newClient()
	_, body := hc.get(t, "http://"+ui, "/api/status")
	if err := json.Unmarshal([]byte(body), &st); err != nil || st.DefaultRelay != "203.0.113.9:9443" || st.LocalRelay != "" {
		t.Fatalf("status %s %v\nlog:\n%s", body, err, out.String())
	}
	if strings.Contains(out.String(), "tok") && strings.Contains(out.String(), "token=") {
		t.Errorf("the pairing token appeared in the console output:\n%s", out.String())
	}
}
