package main

import (
	"context"
	"encoding/json"
	"net"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"snaptunnel/internal/testutil"
)

// reachable reports whether something accepts TCP connections at addr.
func reachable(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func exitedNow(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func exited(lr *localRelay) bool {
	select {
	case <-lr.done:
		return true
	case <-time.After(3 * time.Second):
		return false
	}
}

// firstRealLANIP returns a non-loopback IPv4 of this machine, or "".
func firstRealLANIP() string {
	for _, c := range rankLANIPs(systemIfaces(), "") {
		return c.IP
	}
	return ""
}

func unspecified(hostport string) bool {
	h, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return false
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsUnspecified()
}

// Switching This PC <-> Local Wi-Fi stops the old managed relay, starts a fresh
// one with the same token, keeps the control port on loopback, and binds the
// HTTP/TCP edges on every interface only for Local Wi-Fi.
func TestManagedRelayRestartSwitchesBetweenLocalAndLAN(t *testing.T) {
	inRelayDir(t)
	addr := freePort(t)
	first, err := maybeStartLocalRelay(quietLog, &syncBuf{}, true, addr, "")
	if err != nil || first == nil {
		t.Fatalf("%v %v", first, err)
	}
	m := NewManager(context.Background(), quietLog)
	m.autoRelay = true
	m.setLocal(first)
	defer m.closeLocal(quietLog)

	if first.scope != "local" || unspecified(first.httpAddr) || first.httpPort == 0 || first.tcpPort == 0 {
		t.Fatalf("This PC relay: scope %q http %q (%d) tcp %d", first.scope, first.httpAddr, first.httpPort, first.tcpPort)
	}
	if reachable("127.0.0.1:"+strconv.Itoa(first.httpPort)) != true {
		t.Fatal("This PC edge not reachable on loopback")
	}

	switchTo := func(scope string) (*localRelay, tunnelConfig) {
		t.Helper()
		cfg := tunnelConfig{Scope: scope, RelayAddr: addr, RelayHost: "127.0.0.1", Token: "stale", CertFP: "stale"}
		m.opMu.Lock()
		err := m.ensureManagedRelay(&cfg)
		m.opMu.Unlock()
		if err != nil {
			t.Fatalf("switch to %s: %v", scope, err)
		}
		return m.getLocal(), cfg
	}

	// --- This PC -> Local Wi-Fi
	lan, cfg := switchTo("lan")
	if lan == first || !exited(first) {
		t.Fatalf("the This PC relay was not replaced and reaped (same=%v)", lan == first)
	}
	if lan.scope != "lan" || lan.token != first.token {
		t.Fatalf("scope %q token reused=%v", lan.scope, lan.token == first.token)
	}
	if lan.fp == first.fp || len(lan.fp) != 64 {
		t.Fatalf("a restarted relay must present its own fresh certificate: %q vs %q", lan.fp, first.fp)
	}
	if cfg.RelayAddr != lan.addr || cfg.Token != lan.token || cfg.CertFP != lan.fp {
		t.Fatalf("cfg not updated with the new relay: %+v vs %+v", cfg, lan)
	}
	if h, _, _ := net.SplitHostPort(lan.addr); h != "127.0.0.1" {
		t.Fatalf("control must stay on loopback, got %s", lan.addr)
	}
	if !unspecified(lan.httpAddr) {
		t.Fatalf("HTTP edge %q is not bound on all interfaces", lan.httpAddr)
	}
	if lan.httpPort == 0 || lan.tcpPort == 0 {
		t.Fatalf("ports %d %d", lan.httpPort, lan.tcpPort)
	}
	if !reachable("127.0.0.1:"+strconv.Itoa(lan.httpPort)) || !reachable("127.0.0.1:"+strconv.Itoa(lan.tcpPort)) {
		t.Fatal("LAN-mode edges are not reachable")
	}
	if ip := firstRealLANIP(); ip != "" {
		if !reachable(net.JoinHostPort(ip, strconv.Itoa(lan.httpPort))) {
			t.Errorf("HTTP edge not reachable on the LAN address %s", ip)
		}
		if reachable(net.JoinHostPort(ip, lan.addr[strings.LastIndex(lan.addr, ":")+1:])) {
			t.Errorf("control port reachable on the LAN address %s: it must stay loopback-only", ip)
		}
	} else {
		t.Log("no non-loopback IPv4 here: the LAN-address reachability probe is skipped")
	}
	// The relay we got works with the credentials we hold.
	if tc, err := pinnedTLSConfig(lan.fp, false); err != nil || tc == nil {
		t.Fatalf("%v", err)
	}

	// Asking for the scope it already has does nothing.
	again, _ := switchTo("lan")
	if again != lan || exitedNow(again.done) {
		t.Fatal("an unchanged scope restarted the relay")
	}

	// --- Local Wi-Fi -> This PC
	local, cfg2 := switchTo("local")
	if local == lan || !exited(lan) {
		t.Fatal("the Local Wi-Fi relay was not replaced and reaped")
	}
	if local.scope != "local" || local.token != first.token || unspecified(local.httpAddr) {
		t.Fatalf("%+v", local)
	}
	if cfg2.CertFP != local.fp || cfg2.Token != local.token {
		t.Fatalf("cfg %+v", cfg2)
	}
	if ip := firstRealLANIP(); ip != "" && reachable(net.JoinHostPort(ip, strconv.Itoa(local.httpPort))) {
		t.Errorf("This PC mode exposes the HTTP edge on %s", ip)
	}
	if !reachable("127.0.0.1:" + strconv.Itoa(local.httpPort)) {
		t.Error("This PC edge unreachable on loopback")
	}

	// --- application exit tears the current relay down
	m.closeLocal(quietLog)
	if !exited(local) {
		t.Fatal("closeLocal left the relay running")
	}
	if m.getLocal() != nil {
		t.Fatal("closeLocal kept a reference")
	}
}

// Typed credentials survive a relay restart; only blanks follow the new relay.
func TestManagedRelayRestartKeepsExplicitCredentials(t *testing.T) {
	inRelayDir(t)
	addr := freePort(t)
	first, err := maybeStartLocalRelay(quietLog, &syncBuf{}, true, addr, "")
	if err != nil || first == nil {
		t.Fatal(err)
	}
	m := NewManager(context.Background(), quietLog)
	m.setLocal(first)
	defer m.closeLocal(quietLog)
	typedFP := strings.Repeat("cd", 32)
	cfg := tunnelConfig{Scope: "lan", RelayAddr: addr, RelayHost: "127.0.0.1", Token: "typed-token", CertFP: typedFP, ReqToken: "typed-token", ReqFP: typedFP}
	m.opMu.Lock()
	err = m.ensureManagedRelay(&cfg)
	m.opMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Token != "typed-token" || cfg.CertFP != typedFP {
		t.Fatalf("explicit credentials were replaced: %+v", cfg)
	}
}

func TestEnsureManagedRelayNeverTouchesRemoteOrForeignRelays(t *testing.T) {
	inRelayDir(t)
	m := NewManager(context.Background(), quietLog)
	m.autoRelay = true

	// A remote relay: prepareLocked never even considers launching anything,
	// whatever the scope says.
	remote := tunnelConfig{Scope: "lan", LANIP: "192.168.1.25", RelayAddr: "203.0.113.7:9000", RelayHost: "203.0.113.7"}
	m.opMu.Lock()
	_, err := m.prepareLocked(&remote)
	m.opMu.Unlock()
	if err != nil || m.getLocal() != nil || remote.RelayAddr != "203.0.113.7:9000" {
		t.Fatalf("remote relay was touched: err=%v local=%v cfg=%+v", err, m.getLocal(), remote)
	}

	// A relay somebody else started on loopback: This PC leaves it alone,
	// Local Wi-Fi is refused with an explanation (its edges would not be reachable).
	rp := startRelayProc(t, "")
	foreign := tunnelConfig{Scope: "local", RelayAddr: rp.tunnelAddr, RelayHost: "127.0.0.1", CertFP: rp.fp}
	m.opMu.Lock()
	err = m.ensureManagedRelay(&foreign)
	m.opMu.Unlock()
	if err != nil || m.getLocal() != nil {
		t.Fatalf("local scope on a foreign relay: %v", err)
	}
	foreign.Scope = "lan"
	m.opMu.Lock()
	err = m.ensureManagedRelay(&foreign)
	m.opMu.Unlock()
	if err == nil || !strings.Contains(err.Error(), "Local Wi-Fi needs the relay that Snap Tunnel launches itself") {
		t.Fatalf("lan on a foreign relay: %v", err)
	}
	if exitedNow(rp.exited) {
		t.Fatal("the foreign relay was stopped")
	}

	// Nothing listening and nothing of ours yet: Local Wi-Fi launches our own.
	addr := freePort(t)
	fresh := tunnelConfig{Scope: "lan", RelayAddr: addr, RelayHost: "127.0.0.1"}
	m.opMu.Lock()
	err = m.ensureManagedRelay(&fresh)
	m.opMu.Unlock()
	if err != nil || m.getLocal() == nil || m.getLocal().scope != "lan" || fresh.CertFP != m.getLocal().fp || fresh.Token != m.getLocal().token {
		t.Fatalf("fresh lan launch: %v %+v", err, fresh)
	}
	m.closeLocal(quietLog)

	// With -auto-relay=false nothing is ever launched.
	m2 := NewManager(context.Background(), quietLog)
	cfg := tunnelConfig{Scope: "lan", RelayAddr: freePort(t), RelayHost: "127.0.0.1"}
	m2.opMu.Lock()
	err = m2.ensureManagedRelay(&cfg)
	m2.opMu.Unlock()
	if err == nil || m2.getLocal() != nil {
		t.Fatalf("auto-relay off: %v", err)
	}
}

// The whole thing through the HTTP API: URLs, status fields, tunnel traffic
// across the restart, and teardown.
func TestE2EScopeSwitchThroughTheAPI(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	inRelayDir(t)
	withLANIPs(t, []lanIP{{IP: "192.168.1.25", Iface: "Wi-Fi"}, {IP: "10.0.0.5", Iface: "Ethernet"}})
	addr := freePort(t)
	lr, err := maybeStartLocalRelay(quietLog, &syncBuf{}, true, addr, "")
	if err != nil || lr == nil {
		t.Fatal(err)
	}
	h := startClient(t)
	h.m.setLocal(lr)
	h.m.defaultRelay = addr
	defer h.m.closeLocal(quietLog)
	_, port := echoBackend(t)

	start := func(extra map[string]any) (int, Status, []byte) {
		t.Helper()
		body := map[string]any{"localPort": port, "subdomain": "scope", "relayAddr": addr}
		for k, v := range extra {
			body[k] = v
		}
		code, raw := h.api(t, "POST", "/api/tunnel/start", body)
		var st Status
		_ = json.Unmarshal(raw, &st)
		return code, st, raw
	}

	// Default (no networkScope) = This PC.
	code, st, raw := start(nil)
	if code != 200 || st.NetworkScope != "local" || st.LANIP != "" || st.HTTPPort != lr.httpPort ||
		!strings.HasPrefix(st.PublicURL, "http://scope.127.0.0.1.nip.io:") {
		t.Fatalf("This PC: %d %s", code, raw)
	}
	if resp, body := publicDo(t, st.PublicURL, "GET", "/a", ""); resp.StatusCode != 200 || !strings.HasPrefix(body, "GET|/a|") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}

	// Local Wi-Fi with the default (recommended) address.
	code, st, raw = start(map[string]any{"networkScope": "lan"})
	cur := h.m.getLocal()
	if code != 200 || st.NetworkScope != "lan" || st.LANIP != "192.168.1.25" || cur == lr || cur.scope != "lan" ||
		st.LocalRelay != cur.addr || st.HTTPPort != cur.httpPort ||
		st.PublicURL != "http://scope.192.168.1.25.nip.io:"+strconv.Itoa(cur.httpPort) {
		t.Fatalf("Local Wi-Fi: %d %s (relay %+v)", code, raw, cur)
	}
	if !exited(lr) {
		t.Fatal("the This PC relay is still running")
	}
	// Traffic flows through the NEW relay (the nip.io name resolves to this host; the test dials loopback).
	if resp, body := publicDo(t, st.PublicURL, "GET", "/b", ""); resp.StatusCode != 200 || !strings.HasPrefix(body, "GET|/b|") {
		t.Fatalf("after restart: %d %q", resp.StatusCode, body)
	}

	// A specific LAN address.
	code, st, raw = start(map[string]any{"networkScope": "lan", "lanIP": "10.0.0.5"})
	if code != 200 || st.LANIP != "10.0.0.5" || !strings.HasPrefix(st.PublicURL, "http://scope.10.0.0.5.nip.io:") || h.m.getLocal() != cur {
		t.Fatalf("explicit lanIP: %d %s", code, raw) // same scope: the relay is not restarted again
	}

	// Rejected requests change nothing.
	for name, body := range map[string]map[string]any{
		"foreign lanIP": {"networkScope": "lan", "lanIP": "8.8.8.8"},
		"bad scope":     {"networkScope": "wan"},
	} {
		if code, _, raw := start(body); code != 400 {
			t.Errorf("%s: %d %s", name, code, raw)
		}
	}
	if h.m.getLocal() != cur {
		t.Fatal("a rejected request replaced the relay")
	}

	// Back to This PC.
	code, st, raw = start(map[string]any{"networkScope": "local"})
	back := h.m.getLocal()
	if code != 200 || st.NetworkScope != "local" || st.LANIP != "" || back.scope != "local" || back.token != lr.token ||
		!strings.HasPrefix(st.PublicURL, "http://scope.127.0.0.1.nip.io:") {
		t.Fatalf("back to This PC: %d %s", code, raw)
	}
	if runtime.GOOS != "windows" { // Windows keeps a just-closed port busy for a moment
		if resp, body := publicDo(t, st.PublicURL, "GET", "/c", ""); resp.StatusCode != 200 || !strings.HasPrefix(body, "GET|/c|") {
			t.Fatalf("%d %q", resp.StatusCode, body)
		}
	}

	// A relay we do not own: This PC uses it, Local Wi-Fi is a clear 400.
	rp := startRelayProc(t, "")
	code, _, raw = start(map[string]any{"relayAddr": rp.tunnelAddr, "token": testToken, "certFP": rp.fp})
	if code != 200 {
		t.Fatalf("foreign relay, This PC: %d %s", code, raw)
	}
	code, _, raw = start(map[string]any{"relayAddr": rp.tunnelAddr, "token": testToken, "certFP": rp.fp, "networkScope": "lan"})
	if code != 400 || !strings.Contains(string(raw), "Local Wi-Fi needs the relay that Snap Tunnel launches itself") {
		t.Fatalf("foreign relay, Local Wi-Fi: %d %s", code, raw)
	}
}
