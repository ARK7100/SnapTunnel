package main

// Tests for the managed local relay and the UI state around it, the opt-in
// saved remote relay, the managed relay's console filter and the pairing-link
// parser.

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"snaptunnel/internal/testutil"
)

// startManaged launches the real relay the way Snap Tunnel does at startup and
// hands it to a fresh client harness, exactly like main() does.
func startManaged(t *testing.T) (*clientHarness, *localRelay, *syncBuf) {
	t.Helper()
	inRelayDir(t)
	addr := freePort(t)
	out := &syncBuf{}
	lr, err := maybeStartLocalRelay(quietLog, out, true, addr, "")
	if err != nil || lr == nil {
		t.Fatalf("managed relay not started: %v %v", lr, err)
	}
	t.Cleanup(func() { lr.stop(quietLog) })
	h := startClient(t)
	h.m.autoRelay, h.m.defaultRelay = true, addr
	h.m.setLocal(lr)
	t.Cleanup(h.m.closeLocal2)
	return h, lr, out
}

// closeLocal2 stops whatever managed relay is current (a scope switch replaces it).
func (m *Manager) closeLocal2() { m.closeLocal(quietLog) }

func startBody(extra map[string]any) map[string]any {
	b := map[string]any{"subdomain": "reg", "mode": "http"}
	for k, v := range extra {
		b[k] = v
	}
	return b
}

func sharedFolder(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func decodeStatus(t *testing.T, code int, raw []byte) Status {
	t.Helper()
	var st Status
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	if code != 200 {
		t.Fatalf("HTTP %d: %s", code, raw)
	}
	return st
}

// 1. Managed local relay: Start in Folder mode with every credential field
// blank connects, whichever spelling of the relay the UI sends (and even a
// stale, remembered LAN address of this very PC).
func TestManagedLocalRelayFolderStartWithBlankCredentials(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	h, lr, _ := startManaged(t)
	port := lr.addr[strings.LastIndex(lr.addr, ":")+1:]
	dir := sharedFolder(t)

	spellings := []string{"", lr.addr, "localhost:" + port, "[::1]:" + port, "tls://127.0.0.1:" + port + "/"}
	if ip := firstRealLANIP(); ip != "" { // the exact stale-state failure: this PC's LAN address + the managed port
		spellings = append(spellings, net.JoinHostPort(ip, port))
	}
	for _, relay := range spellings {
		for _, mode := range []string{"folder", "file", "port"} {
			body := startBody(map[string]any{"relayAddr": relay, "targetMode": mode, "token": "", "certFP": "", "pairingLink": ""})
			switch mode {
			case "folder":
				body["targetPath"] = dir
			case "file":
				body["targetPath"] = filepath.Join(dir, "index.html")
			default:
				_, p := echoBackend(t)
				body["localPort"] = p
			}
			code, raw := h.api(t, "POST", "/api/tunnel/start", body)
			st := decodeStatus(t, code, raw)
			if !st.Connected || st.RelayAddr != lr.addr || st.NetworkScope != "local" {
				t.Fatalf("relay %q mode %s: %+v", relay, mode, st)
			}
			h.api(t, "POST", "/api/tunnel/stop", nil)
		}
	}
}

// Stale typed credentials for the managed relay (its certificate is new on
// every launch) never win over its in-memory ones.
func TestManagedLocalRelayIgnoresStaleTypedCredentials(t *testing.T) {
	h, lr, _ := startManaged(t)
	_, port := echoBackend(t)
	code, raw := h.api(t, "POST", "/api/tunnel/start", startBody(map[string]any{
		"relayAddr": lr.addr, "localPort": port, "targetMode": "port",
		"token": "stale-token", "certFP": strings.Repeat("ab", 32),
	}))
	if st := decodeStatus(t, code, raw); !st.Connected {
		t.Fatalf("%+v", st)
	}
}

// This PC -> Local Wi-Fi -> This PC keeps working with blank credentials,
// although each switch restarts the managed relay with a new certificate.
func TestManagedLocalRelaySwitchScopesWithBlankCredentials(t *testing.T) {
	if firstRealLANIP() == "" {
		t.Skip("no non-loopback IPv4 address: Local Wi-Fi cannot be selected here")
	}
	h, lr, _ := startManaged(t)
	_, port := echoBackend(t)
	for i, scope := range []string{"local", "lan", "local", "lan", "local"} {
		code, raw := h.api(t, "POST", "/api/tunnel/start", startBody(map[string]any{
			"relayAddr": lr.addr, "localPort": port, "targetMode": "port", "networkScope": scope,
		}))
		st := decodeStatus(t, code, raw)
		if !st.Connected || st.NetworkScope != scope {
			t.Fatalf("step %d (%s): %+v", i, scope, st)
		}
		if scope == "lan" && !strings.Contains(st.PublicURL, ".nip.io") {
			t.Fatalf("Local Wi-Fi URL %q", st.PublicURL)
		}
		if got := h.m.getLocal(); got == nil || got.scope != scope {
			t.Fatalf("step %d: managed relay scope %+v", i, got)
		}
	}
}

// 2. A failed connect after the built-in file server started tears it down.
func TestFailedConnectClosesBuiltInFileServer(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	h := startClient(t)
	fake := newFakeRelay(t, false, okReply)
	dir := sharedFolder(t)
	// No token, no fingerprint, not the managed relay: "no relay certificate fingerprint".
	code, raw := h.api(t, "POST", "/api/tunnel/start", startBody(map[string]any{
		"relayAddr": fake.addr, "targetMode": "folder", "targetPath": dir,
	}))
	if code == 200 {
		t.Fatalf("started without credentials: %s", raw)
	}
	var reply struct {
		Error  string
		Status Status
	}
	_ = json.Unmarshal(raw, &reply)
	if !strings.Contains(reply.Error, "no relay certificate fingerprint") {
		t.Fatalf("unexpected error: %s", raw)
	}
	fsPort := reply.Status.LocalPort
	if fsPort == 0 {
		t.Fatalf("status carries no file-server port: %s", raw)
	}
	testutil.Eventually(t, 3*time.Second, "file server port closes", func() bool {
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(fsPort)), 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return false
		}
		return true
	})
	h.m.opMu.Lock()
	left := h.m.static
	h.m.opMu.Unlock()
	if left != nil {
		t.Fatal("a closed file server is still referenced")
	}
	if len(fake.reqs()) != 0 {
		t.Fatalf("a registration was sent without a pinned certificate: %v", fake.reqs())
	}
}

// 3. A pairing link's token / pin go only to the host the link names, but the
// managed local relay is never blocked or starved by a stale link.
func TestPairingLinkScopingNeverBlocksManagedRelay(t *testing.T) {
	h, lr, _ := startManaged(t)
	_, port := echoBackend(t)

	linked := newFakeRelay(t, false, okReply)
	other := newFakeRelay(t, false, okReply)
	link := "mytunnel://" + linked.addr + "?token=link-token&fp=" + linked.fp

	// The link names relay A; the UI points at relay B: B must receive nothing.
	code, _ := h.api(t, "POST", "/api/tunnel/start", startBody(map[string]any{
		"relayAddr": other.addr, "localPort": port, "pairingLink": link,
	}))
	if code == 200 || len(other.reqs()) != 0 {
		t.Fatalf("the link's secrets reached a different host (code %d, %d registrations)", code, len(other.reqs()))
	}
	h.api(t, "POST", "/api/tunnel/stop", nil)

	// A stale link for a remote relay does not stop the managed relay either.
	for _, relay := range []string{lr.addr, "localhost:" + lr.addr[strings.LastIndex(lr.addr, ":")+1:], "[::1]:" + lr.addr[strings.LastIndex(lr.addr, ":")+1:]} {
		code, raw := h.api(t, "POST", "/api/tunnel/start", startBody(map[string]any{
			"relayAddr": relay, "localPort": port, "pairingLink": link,
		}))
		if st := decodeStatus(t, code, raw); !st.Connected || st.RelayAddr != lr.addr {
			t.Fatalf("relay %q: %+v", relay, st)
		}
		if len(linked.reqs()) != 0 {
			t.Fatal("the managed relay's request went to the link's host")
		}
		h.api(t, "POST", "/api/tunnel/stop", nil)
	}
}

// 4. saved-relay.json
func useSavedRelayFile(t *testing.T) string {
	t.Helper()
	old := savedRelayPathOverride
	p := filepath.Join(t.TempDir(), "cfg", configDirName, savedRelayFile)
	savedRelayPathOverride = p
	t.Cleanup(func() { savedRelayPathOverride = old })
	return p
}

func TestSavedRelayOptInLifecycle(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	path := useSavedRelayFile(t)
	fake := newFakeRelay(t, true, func(attempt int, req registerRequest) registerResponse {
		if req.Token != "remote-token" {
			return registerResponse{Error: "bad token", Code: 401}
		}
		return registerResponse{OK: true, HTTPPort: 8080, TCPPort: 8081}
	})
	h := startClient(t)
	_, port := echoBackend(t)
	link := "mytunnel://" + fake.addr + "?token=remote-token&fp=" + fake.fp + "&domain=Tunnels.Example.org&scheme=https"

	// rememberRelay absent / false: nothing is written.
	for _, remember := range []any{nil, false} {
		body := startBody(map[string]any{"relayAddr": fake.addr, "localPort": port, "pairingLink": link})
		if remember != nil {
			body["rememberRelay"] = remember
		}
		code, raw := h.api(t, "POST", "/api/tunnel/start", body)
		if st := decodeStatus(t, code, raw); !st.Connected || st.SavedRelay != nil {
			t.Fatalf("%+v", st)
		}
		h.api(t, "POST", "/api/tunnel/stop", nil)
		if _, err := os.Stat(path); err == nil {
			t.Fatal("saved-relay.json was written although rememberRelay was not ticked")
		}
		if _, err := os.Stat(filepath.Dir(path)); err == nil {
			t.Fatal("the config directory was created without opt-in")
		}
	}

	// rememberRelay true: written atomically with private permissions.
	code, raw := h.api(t, "POST", "/api/tunnel/start", startBody(map[string]any{
		"relayAddr": fake.addr, "localPort": port, "pairingLink": link, "rememberRelay": true,
	}))
	st := decodeStatus(t, code, raw)
	if !st.Connected || st.SavedRelay == nil || !st.SavedRelay.Saved {
		t.Fatalf("%+v", st)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rec savedRelay
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.RelayAddr != fake.addr || rec.Token != "remote-token" || rec.CertFP != fake.fp || rec.PublicDomain != "tunnels.example.org" || rec.PublicScheme != "https" {
		t.Fatalf("%+v", rec)
	}
	if runtime.GOOS != "windows" { // Windows has no POSIX modes
		if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
			t.Fatalf("file mode %v", fi.Mode().Perm())
		}
		if fi, _ := os.Stat(filepath.Dir(path)); fi.Mode().Perm() != 0o700 {
			t.Fatalf("dir mode %v", fi.Mode().Perm())
		}
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}
	h.api(t, "POST", "/api/tunnel/stop", nil)

	// GET: metadata only, never the token.
	code, raw = h.api(t, "GET", "/api/saved-relay", nil)
	if code != 200 || strings.Contains(string(raw), "remote-token") || strings.Contains(string(raw), fake.fp) {
		t.Fatalf("%d %s", code, raw)
	}
	var meta map[string]any
	_ = json.Unmarshal(raw, &meta)
	if meta["saved"] != true || meta["relayAddr"] != fake.addr || meta["hasToken"] != true || meta["publicDomain"] != "tunnels.example.org" ||
		meta["publicScheme"] != "https" || meta["certFPPrefix"] != fake.fp[:12] {
		t.Fatalf("%v", meta)
	}
	if _, ok := meta["token"]; ok {
		t.Fatalf("token exposed: %v", meta)
	}
	// ... also inside /api/status.
	if _, raw = h.api(t, "GET", "/api/status", nil); strings.Contains(string(raw), "remote-token") {
		t.Fatalf("status leaks the token: %s", raw)
	}

	// DELETE removes it, and again (idempotent).
	for i := 0; i < 2; i++ {
		if code, raw = h.api(t, "DELETE", "/api/saved-relay", nil); code != 200 {
			t.Fatalf("DELETE #%d: %d %s", i+1, code, raw)
		}
		if _, err := os.Stat(path); err == nil {
			t.Fatal("saved-relay.json still exists")
		}
	}
	_, raw = h.api(t, "GET", "/api/saved-relay", nil)
	if !strings.Contains(string(raw), `"saved":false`) {
		t.Fatalf("%s", raw)
	}
	if code, _ = h.api(t, "POST", "/api/saved-relay", nil); code != 405 {
		t.Fatalf("POST accepted: %d", code)
	}
}

// Startup load: the saved relay connects with blank credentials (one click),
// its secrets go nowhere else, and Reset to local (blank / managed relay)
// works immediately next to it.
func TestSavedRelayStartupLoadOneClickAndResetToLocal(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	path := useSavedRelayFile(t)
	fake := newFakeRelay(t, true, func(attempt int, req registerRequest) registerResponse {
		if req.Token != "saved-token" {
			return registerResponse{Error: "bad token", Code: 401}
		}
		return registerResponse{OK: true, HTTPPort: 8080, TCPPort: 8081}
	})
	if err := writeSavedRelay(savedRelay{RelayAddr: fake.addr, Token: "saved-token", CertFP: fake.fp, PublicDomain: "x.example.org", PublicScheme: "https"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}

	h, lr, _ := startManaged(t) // the managed relay runs alongside, as at startup
	loaded, err := loadSavedRelay()
	if err != nil || loaded == nil {
		t.Fatalf("%v %v", loaded, err)
	}
	h.m.setSaved(loaded)
	if st := h.status(t); st.SavedRelay == nil || !st.SavedRelay.Saved || st.SavedRelay.RelayAddr != fake.addr || !st.AutoRelay || st.LocalRelay != lr.addr {
		t.Fatalf("%+v", st)
	}
	_, port := echoBackend(t)

	// One click: blank token / pin.
	code, raw := h.api(t, "POST", "/api/tunnel/start", startBody(map[string]any{"relayAddr": fake.addr, "localPort": port}))
	st := decodeStatus(t, code, raw)
	if !st.Connected || st.PublicURL != "https://reg.x.example.org" {
		t.Fatalf("%+v", st)
	}
	h.api(t, "POST", "/api/tunnel/stop", nil)

	// Reset to local: the UI puts the managed address (or blank) back.
	code, raw = h.api(t, "POST", "/api/tunnel/start", startBody(map[string]any{"relayAddr": lr.addr, "localPort": port}))
	if st := decodeStatus(t, code, raw); !st.Connected || st.RelayAddr != lr.addr || strings.HasPrefix(st.PublicURL, "https://") {
		t.Fatalf("%+v", st)
	}
	h.api(t, "POST", "/api/tunnel/stop", nil)

	// The saved secrets are not sent to some other relay.
	other := newFakeRelay(t, false, okReply)
	if code, _ = h.api(t, "POST", "/api/tunnel/start", startBody(map[string]any{"relayAddr": other.addr, "localPort": port})); code == 200 || len(other.reqs()) != 0 {
		t.Fatalf("saved credentials leaked to another relay (code %d, %d)", code, len(other.reqs()))
	}

	// Forget while idle.
	if code, _ = h.api(t, "DELETE", "/api/saved-relay", nil); code != 200 {
		t.Fatal(code)
	}
	if st := h.status(t); st.SavedRelay != nil {
		t.Fatalf("%+v", st.SavedRelay)
	}
}

func TestSavedRelayFileHandling(t *testing.T) {
	path := useSavedRelayFile(t)
	if s, err := loadSavedRelay(); s != nil || err != nil {
		t.Fatalf("missing file: %v %v", s, err)
	}
	if err := writeSavedRelay(savedRelay{RelayAddr: "relay.example.org:9000", Token: "t", CertFP: strings.Repeat("AB", 32)}); err != nil {
		t.Fatal(err)
	}
	// Replacing an existing file keeps working and leaves no temp files.
	if err := writeSavedRelay(savedRelay{RelayAddr: "relay.example.org:9000", Token: "t2", CertFP: strings.Repeat("ab", 32)}); err != nil {
		t.Fatal(err)
	}
	s, err := loadSavedRelay()
	if err != nil || s.Token != "t2" || s.CertFP != strings.Repeat("ab", 32) {
		t.Fatalf("%+v %v", s, err)
	}
	if es, _ := os.ReadDir(filepath.Dir(path)); len(es) != 1 {
		t.Fatalf("%v", es)
	}
	for name, content := range map[string]string{"not json": "{", "no relay": `{"token":"x"}`, "bad pin": `{"relayAddr":"a.b:1","certFP":"zz"}`} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if s, err := loadSavedRelay(); err == nil || s != nil {
			t.Errorf("%s accepted: %+v", name, s)
		}
	}
	if err := deleteSavedRelay(); err != nil {
		t.Fatal(err)
	}
	if err := deleteSavedRelay(); err != nil {
		t.Fatalf("second delete: %v", err)
	}
	// The environment variable redirects the default location (portable installs, tests).
	savedRelayPathOverride = ""
	envPath := filepath.Join(t.TempDir(), "elsewhere.json")
	t.Setenv(savedRelayEnv, envPath)
	if p, err := savedRelayPath(); err != nil || p != envPath {
		t.Fatalf("%q %v", p, err)
	}
	savedRelayPathOverride = path
}

// A remembered relay is only for remote relays: ticking the box with the
// managed local relay writes nothing.
func TestRememberRelayIgnoredForManagedLocalRelay(t *testing.T) {
	path := useSavedRelayFile(t)
	h, lr, _ := startManaged(t)
	_, port := echoBackend(t)
	code, raw := h.api(t, "POST", "/api/tunnel/start", startBody(map[string]any{"relayAddr": lr.addr, "localPort": port, "rememberRelay": true}))
	if st := decodeStatus(t, code, raw); !st.Connected || st.SavedRelay != nil {
		t.Fatalf("%+v", st)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("the managed relay's per-run secrets were written to disk")
	}
}

// 5. The managed relay's console output drops the copy-paste blocks; a relay
// started on its own still prints them.
func TestRelayConsoleFilter(t *testing.T) {
	banner := strings.Join([]string{
		"Snap Tunnel relay is ready",
		"  auth token : <token>  (auto-generated for this run)",
		"  cert sha256: " + strings.Repeat("ab", 32),
		`Pairing link (paste it into Snap Tunnel, or run: snaptunnel -pair "<link>"):`,
		"  mytunnel://127.0.0.1:9000?token=<token>&fp=" + strings.Repeat("ab", 32),
		"Connect from another machine:",
		"  snaptunnel -relay 127.0.0.1:9000 -cert-fp " + strings.Repeat("ab", 32) + " -token <token>",
		"time=2026-01-01 level=INFO msg=\"relay started\"",
	}, "\n")
	var f relayConsoleFilter
	var kept []string
	for _, l := range strings.Split(banner, "\n") {
		if f.keep(l) {
			kept = append(kept, l)
		}
	}
	got := strings.Join(kept, "\n")
	for _, bad := range []string{"Pairing link", "Connect from another machine", "mytunnel://", "-cert-fp", "snaptunnel -relay"} {
		if strings.Contains(got, bad) {
			t.Errorf("%q survived the filter:\n%s", bad, got)
		}
	}
	for _, good := range []string{"Snap Tunnel relay is ready", "cert sha256", "relay started"} {
		if !strings.Contains(got, good) {
			t.Errorf("%q was filtered out:\n%s", good, got)
		}
	}
}

func TestManagedRelayConsoleHidesPairingLinesButStandaloneRelayKeepsThem(t *testing.T) {
	inRelayDir(t)
	var out syncBuf
	lr, err := maybeStartLocalRelay(quietLog, &out, true, freePort(t), "")
	if err != nil || lr == nil {
		t.Fatalf("%v %v", lr, err)
	}
	defer lr.stop(quietLog)
	testutil.Eventually(t, 10*time.Second, "banner reaches the console", func() bool {
		return strings.Contains(out.String(), "cert sha256")
	})
	time.Sleep(200 * time.Millisecond) // let the rest of the banner arrive
	s := out.String()
	for _, bad := range []string{"Pairing link", "Connect from another machine", "mytunnel://", lr.token} {
		if strings.Contains(s, bad) {
			t.Fatalf("managed relay console shows %q:\n%s", bad, s)
		}
	}

	rp := startRelayProc(t, "")
	testutil.Eventually(t, 10*time.Second, "standalone banner", func() bool {
		return strings.Contains(rp.logText(), "Connect from another machine")
	})
	if !strings.Contains(rp.logText(), "Pairing link") {
		t.Fatalf("standalone relay does not print the pairing link:\n%s", rp.logText())
	}
}

// 6. Pairing links as Windows / shells deliver them; a bare fingerprint gets a hint.
func TestParsePairingLinkTolerance(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	base := "mytunnel://relay.example.org:9000?token=tok&fp=" + fp
	for name, raw := range map[string]string{
		"plain":                base,
		"trailing slash":       base + "/",
		"slash before query":   "mytunnel://relay.example.org:9000/?token=tok&fp=" + fp,
		"double quotes":        `"` + base + `"`,
		"quotes and slash":     `"` + base + `/"`,
		"single quotes":        "'" + base + "'",
		"typographic quotes":   "\u201c" + base + "\u201d",
		"spaces and newline":   "  " + base + " \r\n",
		"backslash (registry)": base + `\`,
		"scheme in upper case": "MYTUNNEL://relay.example.org:9000?token=tok&fp=" + fp,
		"with public domain":   base + "&domain=t.example.org&scheme=https/",
		"colon separated pin":  "mytunnel://relay.example.org:9000?token=tok&fp=" + strings.TrimSuffix(strings.Repeat("ab:", 32), ":"),
	} {
		l, err := parsePairingLink(raw)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if l.Host != "relay.example.org" || l.Port != "9000" || l.Token != "tok" || l.FP != fp {
			t.Errorf("%s: %+v", name, l)
		}
	}
	if l, _ := parsePairingLink(base + "&domain=t.example.org&scheme=https/"); l.Domain != "t.example.org" || l.Scheme != "https" {
		t.Errorf("%+v", l)
	}

	// Still rejected.
	for name, raw := range map[string]string{
		"empty":        "",
		"no token":     "mytunnel://relay.example.org:9000?fp=" + fp,
		"wrong scheme": "https://relay.example.org:9000?token=tok&fp=" + fp,
		"placeholder":  "mytunnel://<this-server-ip>:9000?token=tok&fp=" + fp,
		"only a slash": "/",
	} {
		if _, err := parsePairingLink(raw); err == nil {
			t.Errorf("%s accepted", name)
		}
	}

	// A bare 64-hex fingerprint (plain or colon-separated) points at Cert SHA-256.
	colon := strings.TrimSuffix(strings.Repeat("AB:", 32), ":")
	for _, raw := range []string{fp, colon, " " + fp + " ", `"` + fp + `"`} {
		_, err := parsePairingLink(raw)
		if err == nil || !strings.Contains(err.Error(), "Cert SHA-256") || !strings.Contains(err.Error(), "mytunnel://") {
			t.Errorf("%q: %v", raw, err)
		}
		var ce *configError
		if !asConfigError(err, &ce) {
			t.Errorf("%q: not a configError: %T", raw, err)
		}
	}
}

func asConfigError(err error, target **configError) bool {
	ce, ok := err.(*configError)
	if ok {
		*target = ce
	}
	return ok
}

// The API reports it to the UI as a 400 with the same hint.
func TestStartWithBareFingerprintAsPairingLink(t *testing.T) {
	h := startClient(t)
	code, raw := h.api(t, "POST", "/api/tunnel/start", startBody(map[string]any{
		"relayAddr": "relay.example.org:9000", "localPort": 3000, "pairingLink": strings.Repeat("ab", 32),
	}))
	if code != 400 || !strings.Contains(string(raw), "Cert SHA-256") {
		t.Fatalf("%d %s", code, raw)
	}
}

// -pair "<link>" as the Windows URI handler passes it.
func TestPairFlagStyleLinksResolveLikeThePlainLink(t *testing.T) {
	fp := strings.Repeat("cd", 32)
	plain, err := parsePairingLink("mytunnel://203.0.113.9:9000?token=t&fp=" + fp)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{`"mytunnel://203.0.113.9:9000?token=t&fp=` + fp + `/"`, `mytunnel://203.0.113.9:9000/?token=t&fp=` + fp + `/`} {
		got, err := parsePairingLink(raw)
		if err != nil || got != plain {
			t.Errorf("%q: %+v %v", raw, got, err)
		}
	}
}

// The status carries what the UI needs to avoid stale state.
func TestStatusExposesRelayModeFlags(t *testing.T) {
	h := startClient(t)
	h.m.autoRelay, h.m.relayOverride, h.m.defaultRelay = true, true, "relay.example.org:9000"
	st := h.status(t)
	if !st.AutoRelay || !st.RelayOverride || st.DefaultRelay != "relay.example.org:9000" || st.SavedRelay != nil {
		t.Fatalf("%+v", st)
	}
}

// 7. Public URLs are shown / copied / QR-encoded verbatim: http:// stays http://.
func TestPublicURLSchemeIsVerbatim(t *testing.T) {
	h, lr, _ := startManaged(t)
	_, port := echoBackend(t)
	code, raw := h.api(t, "POST", "/api/tunnel/start", startBody(map[string]any{"relayAddr": lr.addr, "localPort": port}))
	st := decodeStatus(t, code, raw)
	if !strings.HasPrefix(st.PublicURL, "http://reg.127.0.0.1.nip.io:") {
		t.Fatalf("%q", st.PublicURL)
	}
	code, svg := h.api(t, "GET", "/api/qr", nil)
	if code != 200 || !strings.Contains(string(svg), "<svg") {
		t.Fatalf("%d", code)
	}
	if want, err := qrSVG(st.PublicURL); err != nil || string(svg) != want {
		t.Fatalf("the QR does not encode the exact public URL (%v)", err)
	}
	if strings.Contains(st.PublicURL, "https://") {
		t.Fatal("scheme upgraded")
	}
}

// The dashboard keeps its contract with the agent.
func TestDashboardHasRelayControlsAndNoRememberedRelay(t *testing.T) {
	h := startClient(t)
	code, body := h.api(t, "GET", "/", nil)
	if code != 200 {
		t.Fatal(code)
	}
	html := string(body)
	for _, want := range []string{
		"Remote relay", "Reset to local", "Remember this relay", "Forget", "rememberRelay", "/api/saved-relay",
		"Pairing link", "Cert SHA-256", "Auth token", "Relay server", "Local Wi-Fi", "This PC",
		"A pairing link starts with mytunnel:// — paste a 64-hex fingerprint into Cert SHA-256 below",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("dashboard lacks %q", want)
		}
	}
	// The browser must never persist the relay, token or pin.
	for _, bad := range []string{"ls.set('mt.relay'", `ls.set("mt.relay"`, "fpKey(", "localStorage.setItem('mt.token"} {
		if strings.Contains(html, bad) {
			t.Errorf("dashboard contains %q", bad)
		}
	}
	if strings.Contains(html, "replace('http:', 'https:')") || strings.Contains(html, `replace("http:", "https:")`) {
		t.Error("dashboard upgrades http to https")
	}
}
