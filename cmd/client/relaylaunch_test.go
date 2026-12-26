package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"snaptunnel/internal/testutil"
)

const (
	portBusyText = "another program is already using"
	noPinText    = "no relay certificate fingerprint"
)

// putRelay copies the compiled relay into dir under the given file name.
func putRelay(t *testing.T, dir, name string) {
	t.Helper()
	data, err := os.ReadFile(relayBinary(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o755); err != nil {
		t.Fatal(err)
	}
}

// The relay is found under its release download name too, and the short name wins.
func TestRelayBinaryPathAcceptsReleaseAssetName(t *testing.T) {
	dir := t.TempDir()
	chdir(t, dir)
	names := relayBinaryNames()
	for i := len(names) - 1; i >= 0; i-- { // least preferred first
		if err := os.WriteFile(filepath.Join(dir, names[i]), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		if got, err := relayBinaryPath(); err != nil || filepath.Base(got) != names[i] {
			t.Fatalf("with %s present: %q %v", names[i], got, err)
		}
	}
}

// With the port free but no relay binary, both scopes name the missing file
// rather than blaming the port or asking for a certificate fingerprint, and both
// work once the file is there, without a restart.
func TestE2EMissingRelayBinaryIsReportedThenPickedUp(t *testing.T) {
	relayBinary(t) // compile it before leaving the package directory
	for _, scope := range []string{"local", "lan"} {
		t.Run(scope, func(t *testing.T) {
			testutil.CheckNoLeaks(t, clientLeakPatterns...)
			withLANIPs(t, []lanIP{{IP: "192.168.1.25", Iface: "Wi-Fi"}})
			dir := t.TempDir()
			chdir(t, dir)
			addr := freePort(t)
			h := startClient(t)
			h.m.autoRelay, h.m.defaultRelay = true, addr
			defer h.m.closeLocal(quietLog)
			_, port := echoBackend(t)
			body := map[string]any{"localPort": port, "subdomain": "late", "relayAddr": addr, "networkScope": scope}

			asset := relayBinaryNames()[1]
			code, raw := h.api(t, "POST", "/api/tunnel/start", body)
			if code != 400 || !strings.Contains(string(raw), asset) || !strings.Contains(string(raw), "not found") {
				t.Fatalf("missing binary: %d %s", code, raw)
			}
			for _, wrong := range []string{portBusyText, noPinText} {
				if strings.Contains(string(raw), wrong) {
					t.Fatalf("missing binary misreported as %q: %s", wrong, raw)
				}
			}

			putRelay(t, dir, asset)
			// Values left over from another relay must not get in the way.
			body["token"], body["certFP"] = "stale", strings.Repeat("ab", 32)
			code, raw = h.api(t, "POST", "/api/tunnel/start", body)
			var st Status
			_ = json.Unmarshal(raw, &st)
			if code != 200 || !st.Connected || st.NetworkScope != scope {
				t.Fatalf("after adding %s: %d %s", asset, code, raw)
			}
			if resp, got := publicDo(t, st.PublicURL, "GET", "/x", ""); resp.StatusCode != 200 || !strings.HasPrefix(got, "GET|/x|") {
				t.Fatalf("%d %q", resp.StatusCode, got)
			}
		})
	}
}

// A managed relay that died (ended in Task Manager) is replaced on the next start.
func TestE2EDeadManagedRelayIsReplaced(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	inRelayDir(t)
	addr := freePort(t)
	lr, err := maybeStartLocalRelay(quietLog, &syncBuf{}, true, addr, "")
	if err != nil || lr == nil {
		t.Fatalf("%v %v", lr, err)
	}
	h := startClient(t)
	h.m.autoRelay, h.m.defaultRelay = true, addr
	h.m.setLocal(lr)
	defer h.m.closeLocal(quietLog)
	_ = lr.cmd.Process.Kill()
	select {
	case <-lr.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the killed relay was not reaped")
	}

	_, port := echoBackend(t)
	code, raw := h.api(t, "POST", "/api/tunnel/start", map[string]any{"localPort": port, "subdomain": "again", "relayAddr": addr})
	cur := h.m.getLocal()
	if code != 200 || cur == nil || cur == lr || cur.fp == lr.fp {
		t.Fatalf("dead relay not replaced: %d %s", code, raw)
	}
}

// "The port is taken" is reported only when it is, in both scopes, whether a
// relay or some unrelated program holds it; with its pin, This PC may use a
// relay somebody else started.
func TestOccupiedRelayPortErrors(t *testing.T) {
	inRelayDir(t)
	rp := startRelayProc(t, "")
	ln, err := net.Listen("tcp", "127.0.0.1:0") // not a relay
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	m := NewManager(context.Background(), quietLog)
	m.autoRelay = true
	try := func(cfg tunnelConfig) string {
		t.Helper()
		cfg.RelayHost = "127.0.0.1"
		m.opMu.Lock()
		defer m.opMu.Unlock()
		if err := m.ensureManagedRelay(&cfg); err != nil {
			return err.Error()
		}
		return ""
	}
	for _, addr := range []string{rp.tunnelAddr, ln.Addr().String()} {
		for _, scope := range []string{"local", "lan"} {
			got := try(tunnelConfig{Scope: scope, RelayAddr: addr})
			if !strings.Contains(got, portBusyText+" "+addr) || strings.Contains(got, "not found") || strings.Contains(got, noPinText) {
				t.Errorf("%s with %s taken: %q", scope, addr, got)
			}
		}
	}
	if got := try(tunnelConfig{Scope: "local", RelayAddr: rp.tunnelAddr, CertFP: rp.fp}); got != "" {
		t.Errorf("This PC with a pinned relay: %q", got)
	}
	if m.getLocal() != nil {
		t.Error("a relay was launched over an occupied port")
	}
	m.autoRelay = false
	if got := try(tunnelConfig{Scope: "lan", RelayAddr: freePort(t)}); !strings.Contains(got, "-auto-relay=false") || strings.Contains(got, portBusyText) {
		t.Errorf("auto-relay off: %q", got)
	}
}
