package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"snaptunnel/internal/testutil"
	"snaptunnel/protocol"
)

// ============================================================ fingerprints

func TestNormalizeFingerprint(t *testing.T) {
	const lower = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	var colons []string
	for i := 0; i < 64; i += 2 {
		colons = append(colons, strings.ToUpper(lower[i:i+2]))
	}
	good := map[string]string{
		"lower":            lower,
		"upper":            strings.ToUpper(lower),
		"colons upper":     strings.Join(colons, ":"),
		"colons lower":     strings.ToLower(strings.Join(colons, ":")),
		"spaces":           strings.Join(colons, " "),
		"dashes":           strings.Join(colons, "-"),
		"surrounding ws":   "  \t" + lower + "\n",
		"mixed separators": lower[:20] + ":" + lower[20:40] + " " + lower[40:],
	}
	for name, in := range good {
		got, err := normalizeFingerprint(in)
		if err != nil || got != lower {
			t.Errorf("%s: normalizeFingerprint(%q) = %q, %v", name, in, got, err)
		}
	}
	for name, in := range map[string]string{
		"empty":        "",
		"short":        lower[:63],
		"long":         lower + "0",
		"not hex":      strings.Repeat("zz", 32),
		"sha1 length":  lower[:40],
		"only colons":  strings.Repeat(":", 64),
		"unicode":      strings.Repeat("é", 32),
		"hex with 0x":  "0x" + lower[:62],
		"double colon": lower[:62] + "::",
	} {
		if got, err := normalizeFingerprint(in); err == nil {
			t.Errorf("%s: accepted %q as %q", name, in, got)
		} else {
			var ce *configError
			if !errors.As(err, &ce) {
				t.Errorf("%s: error %T is not a configError", name, err)
			}
		}
	}
}

func TestPinnedTLSConfig(t *testing.T) {
	cert := []byte("a certificate")
	sum := sha256.Sum256(cert)
	fp := hex.EncodeToString(sum[:])

	t.Run("no fingerprint and not insecure is refused", func(t *testing.T) {
		cfg, err := pinnedTLSConfig("", false)
		if cfg != nil || err != errNoFingerprint {
			t.Fatalf("got %v, %v", cfg, err)
		}
		for _, want := range []string{"fingerprint", "-cert-fp", "-insecure"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error does not mention %q: %v", want, err)
			}
		}
	})
	t.Run("insecure without a fingerprint skips verification explicitly", func(t *testing.T) {
		cfg, err := pinnedTLSConfig("", true)
		if err != nil || !cfg.InsecureSkipVerify || cfg.VerifyPeerCertificate != nil || cfg.MinVersion != tls.VersionTLS13 {
			t.Fatalf("%+v %v", cfg, err)
		}
	})
	t.Run("a malformed fingerprint is refused even with -insecure", func(t *testing.T) {
		for _, insecure := range []bool{false, true} {
			if cfg, err := pinnedTLSConfig("not-a-fingerprint", insecure); cfg != nil || err == nil {
				t.Fatalf("insecure=%v: %v %v", insecure, cfg, err)
			}
		}
	})
	t.Run("a fingerprint always installs the mandatory verifier", func(t *testing.T) {
		for _, insecure := range []bool{false, true} {
			cfg, err := pinnedTLSConfig(strings.ToUpper(fp), insecure) // -insecure must not weaken a pin
			if err != nil || cfg.VerifyPeerCertificate == nil || !cfg.InsecureSkipVerify || cfg.MinVersion != tls.VersionTLS13 {
				t.Fatalf("insecure=%v: %+v %v", insecure, cfg, err)
			}
			if err := cfg.VerifyPeerCertificate([][]byte{cert}, nil); err != nil {
				t.Fatalf("matching certificate rejected: %v", err)
			}
			if err := cfg.VerifyPeerCertificate([][]byte{cert, []byte("intermediate")}, nil); err != nil {
				t.Fatalf("the leaf is what is pinned: %v", err)
			}
			err = cfg.VerifyPeerCertificate([][]byte{[]byte("an impostor")}, nil)
			if err == nil || !strings.Contains(err.Error(), "mismatch") || !strings.Contains(err.Error(), fp) {
				t.Fatalf("impostor accepted or unhelpful error: %v", err)
			}
			if err := cfg.VerifyPeerCertificate([][]byte{[]byte("an impostor"), cert}, nil); err == nil {
				t.Fatal("a pinned certificate in the chain but not as the leaf was accepted")
			}
			if err := cfg.VerifyPeerCertificate(nil, nil); err == nil {
				t.Fatal("no certificate accepted")
			}
		}
	})
	t.Run("colon and mixed-case spellings pin the same certificate", func(t *testing.T) {
		var parts []string
		for i := 0; i < 64; i += 2 {
			parts = append(parts, strings.ToUpper(fp[i:i+2]))
		}
		cfg, err := pinnedTLSConfig(strings.Join(parts, ":"), false)
		if err != nil || cfg.VerifyPeerCertificate([][]byte{cert}, nil) != nil {
			t.Fatalf("%v", err)
		}
	})
}

// ================================================ a scripted in-process relay

// fakeRelay is a TLS server speaking just the registration handshake, so the
// client's retry / clientID / pinning behaviour can be driven precisely.
type fakeRelay struct {
	ln   net.Listener
	addr string
	fp   string

	mu       sync.Mutex
	requests []registerRequest
	conns    []net.Conn
	handler  func(attempt int, req registerRequest) registerResponse
	serve    bool // after an OK reply, run a live protocol session on the connection
	sessions []*protocol.Session
}

func newFakeRelay(t *testing.T, serve bool, handler func(attempt int, req registerRequest) registerResponse) *fakeRelay {
	t.Helper()
	certFile, keyFile, fp := writeTestCert(t)
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRelay{ln: ln, addr: ln.Addr().String(), fp: fp, handler: handler, serve: serve}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.handle(c)
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, s := range f.sessions {
			s.Close()
		}
		for _, c := range f.conns {
			c.Close()
		}
	})
	return f
}

func (f *fakeRelay) handle(c net.Conn) {
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := readLine(c, 4096)
	if err != nil {
		c.Close()
		return
	}
	var req registerRequest
	_ = json.Unmarshal([]byte(line), &req)
	f.mu.Lock()
	f.requests = append(f.requests, req)
	attempt := len(f.requests)
	f.conns = append(f.conns, c)
	f.mu.Unlock()

	resp := f.handler(attempt, req)
	b, _ := json.Marshal(resp)
	_ = c.SetReadDeadline(time.Time{})
	_, _ = c.Write(append(b, '\n'))
	if !resp.OK {
		c.Close()
		return
	}
	if f.serve {
		sess := protocol.NewSession(c, protocol.Config{PingInterval: time.Second})
		f.mu.Lock()
		f.sessions = append(f.sessions, sess)
		f.mu.Unlock()
	}
}

func (f *fakeRelay) reqs() []registerRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]registerRequest(nil), f.requests...)
}

func (f *fakeRelay) dropConnections() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, s := range f.sessions {
		s.Close()
	}
	for _, c := range f.conns {
		c.Close()
	}
}

func okReply(attempt int, req registerRequest) registerResponse {
	return registerResponse{OK: true, HTTPPort: 8080, TCPPort: 8081}
}

func testCfg(f *fakeRelay) tunnelConfig {
	return tunnelConfig{
		LocalPort: 9, Subdomain: "demo", Mode: "http",
		RelayAddr: f.addr, RelayHost: "127.0.0.1",
		Token: "tok", CertFP: f.fp, ClientID: "",
	}
}

// ===================================================== clientID & first attempt

func TestIsRetryable(t *testing.T) {
	timeout := &net.OpError{Op: "read", Err: &timeoutErr{}}
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"409 conflict":           {&rejectedError{"in use", 409}, true},
		"401 bad token":          {&rejectedError{"invalid auth token", 401}, false},
		"other rejection":        {&rejectedError{"bad mode", 0}, false},
		"config error":           {errNoFingerprint, false},
		"EOF during handshake":   {fmt.Errorf("handshake read: %w", io.EOF), true},
		"unexpected EOF":         {fmt.Errorf("handshake read: %w", io.ErrUnexpectedEOF), true},
		"connection reset":       {fmt.Errorf("handshake read: %w", syscall.ECONNRESET), true},
		"read timeout":           {fmt.Errorf("handshake read: %w", timeout), true},
		"connection refused":     {fmt.Errorf("cannot reach relay: %w", &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}), false},
		"pin mismatch (dial)":    {fmt.Errorf("cannot reach relay: %w", &net.OpError{Op: "dial", Err: errors.New("fingerprint mismatch")}), false},
		"unrelated error":        {errors.New("boom"), false},
		"wrapped 409":            {fmt.Errorf("x: %w", &rejectedError{"in use", 409}), true},
		"context canceled":       {context.Canceled, false},
		"nil-ish wrapped config": {fmt.Errorf("x: %w", &configError{"y"}), false},
	} {
		if got := isRetryable(tc.err); got != tc.want {
			t.Errorf("%s: isRetryable = %v, want %v", name, got, tc.want)
		}
	}
}

type timeoutErr struct{}

func (*timeoutErr) Error() string   { return "i/o timeout" }
func (*timeoutErr) Timeout() bool   { return true }
func (*timeoutErr) Temporary() bool { return true }

func TestStartRetriesTransientConflictThenSucceeds(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	f := newFakeRelay(t, true, func(n int, req registerRequest) registerResponse {
		if n <= 2 { // our own stale session is still being reaped
			return registerResponse{Error: `subdomain "demo" is already in use`, Code: 409}
		}
		return okReply(n, req)
	})
	m := NewManager(context.Background(), quietLog)
	defer m.Stop()
	start := time.Now()
	if err := m.Start(testCfg(f)); err != nil {
		t.Fatalf("Start failed although the conflict cleared on the third attempt: %v", err)
	}
	reqs := f.reqs()
	if len(reqs) != 3 {
		t.Fatalf("%d attempts, want 3", len(reqs))
	}
	if d := time.Since(start); d < 2*firstAttemptDelay {
		t.Fatalf("retries were not spaced out: %v", d)
	}
	if reqs[0].ClientID == "" || reqs[0].ClientID != reqs[1].ClientID || reqs[1].ClientID != reqs[2].ClientID {
		t.Fatalf("clientID must be generated once and kept across attempts: %+v", reqs)
	}
	for _, r := range reqs {
		if r.Token != "tok" || r.Subdomain != "demo" || r.Mode != "http" {
			t.Fatalf("handshake content wrong: %+v", r)
		}
	}
	if st := m.Status(); st.State != "connected" {
		t.Fatalf("state %q", st.State)
	}
}

func TestStartLiveConflictFailsAfterBoundedRetries(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	f := newFakeRelay(t, false, func(n int, req registerRequest) registerResponse {
		return registerResponse{Error: `subdomain "demo" is already in use`, Code: 409}
	})
	m := NewManager(context.Background(), quietLog)
	defer m.Stop()
	err := m.Start(testCfg(f))
	var rej *rejectedError
	if !errors.As(err, &rej) || rej.code != 409 {
		t.Fatalf("Start = %v, want a 409 rejection", err)
	}
	if n := len(f.reqs()); n != 1+firstAttemptRetries {
		t.Fatalf("%d attempts, want exactly %d (no infinite loop on a live conflict)", n, 1+firstAttemptRetries)
	}
	time.Sleep(4 * firstAttemptDelay)
	if n := len(f.reqs()); n != 1+firstAttemptRetries {
		t.Fatalf("client kept retrying after reporting failure: %d attempts", n)
	}
	if st := m.Status(); st.State != "stopped" || !strings.Contains(st.LastError, "already in use") {
		t.Fatalf("status %+v", st)
	}
}

func TestStartDoesNotRetryAuthFailures(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	f := newFakeRelay(t, false, func(n int, req registerRequest) registerResponse {
		return registerResponse{Error: "unauthorized: invalid auth token", Code: 401}
	})
	m := NewManager(context.Background(), quietLog)
	defer m.Stop()
	err := m.Start(testCfg(f))
	var rej *rejectedError
	if !errors.As(err, &rej) || rej.code != 401 {
		t.Fatalf("Start = %v", err)
	}
	time.Sleep(3 * firstAttemptDelay)
	if n := len(f.reqs()); n != 1 {
		t.Fatalf("a rejected token was retried %d times", n)
	}
}

func TestClientIDIsStableAcrossReconnectsAndFreshPerStart(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	f := newFakeRelay(t, true, okReply)
	m := NewManager(context.Background(), quietLog)
	defer m.Stop()
	if err := m.Start(testCfg(f)); err != nil {
		t.Fatal(err)
	}
	f.dropConnections() // the network blips
	testutil.Eventually(t, 15*time.Second, "client re-registers", func() bool { return len(f.reqs()) >= 2 })
	testutil.Eventually(t, 5*time.Second, "reconnected", func() bool { return m.Status().Connected })
	reqs := f.reqs()
	if reqs[0].ClientID == "" || reqs[0].ClientID != reqs[1].ClientID {
		t.Fatalf("clientID changed on reconnect: %q -> %q", reqs[0].ClientID, reqs[1].ClientID)
	}
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(reqs[0].ClientID) {
		t.Fatalf("clientID %q is not 16 hex chars", reqs[0].ClientID)
	}

	// A new Start is a new run: new identity.
	m.Stop()
	if err := m.Start(testCfg(f)); err != nil {
		t.Fatal(err)
	}
	all := f.reqs()
	if last := all[len(all)-1]; last.ClientID == reqs[0].ClientID {
		t.Fatalf("clientID reused across Starts: %q", last.ClientID)
	}
	if a, b := newClientID(), newClientID(); a == b {
		t.Fatalf("newClientID repeated: %s", a)
	}
}

// ===================================================== certificate pinning E2E

func TestE2EPinnedFingerprintMatchMismatchAndMissing(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	rp := startRelayProc(t, "")
	_, port := echoBackend(t)

	startBody := func(fp string) map[string]any {
		return map[string]any{"localPort": port, "subdomain": "pin", "relayAddr": rp.tunnelAddr, "token": testToken, "certFP": fp}
	}
	var out struct {
		Error  string `json:"error"`
		Status Status `json:"status"`
	}
	decode := func(b []byte) { out.Error, out.Status = "", Status{}; _ = json.Unmarshal(b, &out) }

	t.Run("mismatch is refused and explained", func(t *testing.T) {
		h := startClient(t)
		wrong := strings.Repeat("ab", 32)
		code, body := h.api(t, "POST", "/api/tunnel/start", startBody(wrong))
		decode(body)
		if code != http.StatusBadGateway || !strings.Contains(out.Error, "fingerprint mismatch") ||
			!strings.Contains(out.Error, rp.fp) || !strings.Contains(out.Error, wrong) {
			t.Fatalf("%d %s", code, body)
		}
		if out.Status.State != "stopped" || !strings.Contains(out.Status.LastError, "fingerprint mismatch") {
			t.Fatalf("the UI status does not carry the error: %+v", out.Status)
		}
	})
	t.Run("a mismatch never reaches the registration step (token stays private)", func(t *testing.T) {
		f := newFakeRelay(t, false, okReply)
		h := startClient(t)
		code, _ := h.api(t, "POST", "/api/tunnel/start", map[string]any{
			"localPort": 3000, "subdomain": "pin", "relayAddr": f.addr, "token": testToken, "certFP": rp.fp, // some other relay's pin
		})
		if code != http.StatusBadGateway {
			t.Fatalf("status %d", code)
		}
		if n := len(f.reqs()); n != 0 {
			t.Fatalf("the token was sent to an unverified relay (%d registrations)", n)
		}
	})
	t.Run("match works, in any spelling", func(t *testing.T) {
		var colon []string
		for i := 0; i < 64; i += 2 {
			colon = append(colon, strings.ToUpper(rp.fp[i:i+2]))
		}
		h := startClient(t)
		code, body := h.api(t, "POST", "/api/tunnel/start", startBody(strings.Join(colon, ":")))
		decode(body)
		var st Status
		_ = json.Unmarshal(body, &st)
		if code != 200 || !st.Connected {
			t.Fatalf("%d %s", code, body)
		}
	})
	t.Run("missing fingerprint is refused with a clear message", func(t *testing.T) {
		h := startClient(t)
		code, body := h.api(t, "POST", "/api/tunnel/start", startBody(""))
		decode(body)
		if code != http.StatusBadRequest || !strings.Contains(out.Error, "fingerprint") || !strings.Contains(out.Error, "-insecure") {
			t.Fatalf("%d %s", code, body)
		}
		if out.Status.State != "stopped" || !strings.Contains(out.Status.LastError, "fingerprint") {
			t.Fatalf("status %+v", out.Status)
		}
	})
	t.Run("malformed fingerprint is a 400", func(t *testing.T) {
		h := startClient(t)
		code, body := h.api(t, "POST", "/api/tunnel/start", startBody("12345"))
		decode(body)
		if code != http.StatusBadRequest || !strings.Contains(out.Error, "64 hex") {
			t.Fatalf("%d %s", code, body)
		}
	})
	t.Run("-insecure connects without a fingerprint", func(t *testing.T) {
		h := startClient(t)
		h.m.insecure = true
		code, body := h.api(t, "POST", "/api/tunnel/start", startBody(""))
		decode(body)
		var st Status
		_ = json.Unmarshal(body, &st)
		if code != 200 || !st.Connected {
			t.Fatalf("%d %s", code, body)
		}
	})
	t.Run("-cert-fp default is used when the UI leaves it blank", func(t *testing.T) {
		h := startClient(t)
		h.m.defCertFP, h.m.defToken = rp.fp, testToken
		b := startBody("")
		b["token"] = ""
		code, body := h.api(t, "POST", "/api/tunnel/start", b)
		decode(body)
		var st Status
		_ = json.Unmarshal(body, &st)
		if code != 200 || !st.Connected {
			t.Fatalf("%d %s", code, body)
		}
	})
}

func TestE2EAuthToken(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	rp := startRelayProc(t, "")
	_, port := echoBackend(t)
	body := func(tok string) map[string]any {
		return map[string]any{"localPort": port, "subdomain": "tok", "relayAddr": rp.tunnelAddr, "token": tok, "certFP": rp.fp}
	}
	for name, tok := range map[string]string{"wrong": "definitely-not-it", "missing": ""} {
		t.Run(name, func(t *testing.T) {
			h := startClient(t)
			code, raw := h.api(t, "POST", "/api/tunnel/start", body(tok))
			var out struct {
				Error  string `json:"error"`
				Status Status `json:"status"`
			}
			_ = json.Unmarshal(raw, &out)
			if code != http.StatusUnauthorized || !strings.Contains(out.Error, "auth token") {
				t.Fatalf("%d %s", code, raw)
			}
			if out.Status.State != "stopped" || !strings.Contains(out.Status.LastError, "auth token") {
				t.Fatalf("status %+v", out.Status)
			}
			if tok != "" && strings.Contains(string(raw), tok) {
				t.Fatalf("the rejected token is echoed back by the API: %s", raw)
			}
		})
	}
	t.Run("correct", func(t *testing.T) {
		h := startClient(t)
		if code, raw := h.api(t, "POST", "/api/tunnel/start", body(testToken)); code != 200 {
			t.Fatalf("%d %s", code, raw)
		}
	})
}

func TestE2EGhostTakeoverSameClientAfterRestart(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	rp := startRelayProc(t, "")
	_, port := echoBackend(t)
	// A previous run of "the same laptop": registered, then gone silent.
	conn, err := tls.Dial("tcp", rp.tunnelAddr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = fmt.Fprintf(conn, `{"subdomain":"ghost","mode":"http","token":%q,"clientId":"other-run"}`+"\n", testToken)
	if line, err := readLine(conn, 4096); err != nil || !strings.Contains(line, `"ok":true`) {
		t.Fatalf("holder: %q %v", line, err)
	}
	h := startClient(t)
	start := time.Now()
	code, raw := h.api(t, "POST", "/api/tunnel/start", map[string]any{
		"localPort": port, "subdomain": "ghost", "relayAddr": rp.tunnelAddr, "token": testToken, "certFP": rp.fp,
	})
	// The ghost never answers the relay's PING, so after the probe window the
	// new client takes over (the relay's probe is 2s; the client may retry once).
	if code != 200 {
		t.Fatalf("%d %s (after %v)", code, raw, time.Since(start))
	}
}

// ===================================================== credential resolution

func TestResolveCredsNeverLeaksLocalSecretsToOtherRelays(t *testing.T) {
	m := &Manager{
		defToken: "cli-token", defCertFP: strings.Repeat("c1", 32),
		local: &localRelay{addr: "127.0.0.1:9000", token: "local-secret", fp: strings.Repeat("a1", 32)},
	}
	cases := []struct {
		name, tok, fp, relay string
		wantTok, wantFP      string
	}{
		{"local relay, blank fields -> local creds", "", "", "127.0.0.1:9000", "local-secret", strings.Repeat("a1", 32)},
		{"localhost alias of the local relay", "", "", "localhost:9000", "local-secret", strings.Repeat("a1", 32)},
		{"ipv6 loopback alias", "", "", "[::1]:9000", "local-secret", strings.Repeat("a1", 32)},
		{"local relay, explicit token wins", "mine", "", "127.0.0.1:9000", "mine", strings.Repeat("a1", 32)},
		{"local relay, explicit fp wins", "", strings.Repeat("ee", 32), "127.0.0.1:9000", "local-secret", strings.Repeat("ee", 32)},
		{"different loopback port -> CLI defaults, not local creds", "", "", "127.0.0.1:9001", "cli-token", strings.Repeat("c1", 32)},
		{"remote host -> CLI defaults, never local creds", "", "", "relay.example.com:9000", "cli-token", strings.Repeat("c1", 32)},
		{"remote host with the local port", "", "", "203.0.113.7:9000", "cli-token", strings.Repeat("c1", 32)},
		{"remote host, explicit values", "t", strings.Repeat("dd", 32), "203.0.113.7:9000", "t", strings.Repeat("dd", 32)},
		{"whitespace-only counts as blank", "  ", " \t", "relay.example.com:9000", "cli-token", strings.Repeat("c1", 32)},
		{"values are trimmed", " t ", " " + strings.Repeat("dd", 32) + " ", "x:1", "t", strings.Repeat("dd", 32)},
	}
	for _, c := range cases {
		tok, fp := m.resolveCreds(c.tok, c.fp, c.relay)
		if tok != c.wantTok || fp != c.wantFP {
			t.Errorf("%s: got (%q, %q), want (%q, %q)", c.name, tok, fp, c.wantTok, c.wantFP)
		}
	}

	// No local relay and no defaults: nothing is invented.
	bare := &Manager{}
	if tok, fp := bare.resolveCreds("", "", "127.0.0.1:9000"); tok != "" || fp != "" {
		t.Fatalf("got (%q, %q)", tok, fp)
	}
	// Local creds must not leak through even when the remote has NO defaults.
	only := &Manager{local: m.local}
	if tok, fp := only.resolveCreds("", "", "relay.example.com:9000"); tok != "" || fp != "" {
		t.Fatalf("local relay secrets resolved for a remote host: (%q, %q)", tok, fp)
	}
}

func TestSameRelayAndLoopbackHelpers(t *testing.T) {
	for host, want := range map[string]bool{
		"127.0.0.1": true, "localhost": true, "LOCALHOST": true, "::1": true, "[::1]": true, "127.0.0.2": true,
		"example.com": false, "192.168.1.5": false, "0.0.0.0": false, "": false, "localhost.evil.com": false, "10.0.0.1": false,
	} {
		if got := isLoopbackHost(host); got != want {
			t.Errorf("isLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"127.0.0.1:9000", "127.0.0.1:9000", true},
		{"localhost:9000", "127.0.0.1:9000", true},
		{"[::1]:9000", "127.0.0.1:9000", true},
		{"127.0.0.1:9000", "127.0.0.1:9001", false},
		{"example.com:9000", "example.com:9000", false}, // never "the managed relay"
		{"example.com:9000", "127.0.0.1:9000", false},
		{"127.0.0.1:9000", "example.com:9000", false},
		{"127.0.0.1", "127.0.0.1:9000", false},
		{"", "", false},
	} {
		if got := sameRelay(c.a, c.b); got != c.want {
			t.Errorf("sameRelay(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestParseReady(t *testing.T) {
	fp := strings.Repeat("0f", 32)
	line := "READY control=127.0.0.1:9000 http=127.0.0.1:8080 tcp=127.0.0.1:8081 fp=" + fp
	f, ok := parseReady(line)
	if !ok || f["control"] != "127.0.0.1:9000" || f["http"] != "127.0.0.1:8080" || f["tcp"] != "127.0.0.1:8081" || f["fp"] != fp {
		t.Fatalf("%v %v", f, ok)
	}
	if f, ok := parseReady("  " + line + "\r\n"); !ok || f["fp"] != fp {
		t.Fatalf("whitespace not tolerated: %v %v", f, ok)
	}
	if f, ok := parseReady(strings.ToUpper(line)); ok {
		t.Fatalf("upper-case line accepted: %v", f)
	}
	for name, bad := range map[string]string{
		"empty":         "",
		"banner":        "Snap Tunnel relay is ready",
		"not at start":  "x " + line,
		"no fp":         "READY control=127.0.0.1:9000 http=a tcp=b",
		"short fp":      "READY control=127.0.0.1:9000 http=a tcp=b fp=abcd",
		"non-hex fp":    "READY control=127.0.0.1:9000 http=a tcp=b fp=" + strings.Repeat("zz", 32),
		"no control":    "READY http=a tcp=b fp=" + fp,
		"ready as word": "READYcontrol=a fp=" + fp,
	} {
		if f, ok := parseReady(bad); ok {
			t.Errorf("%s: accepted %q -> %v", name, bad, f)
		}
	}
}

// ======================================================= auto-launched relay

// inRelayDir makes the compiled relay binary discoverable from the working
// directory (the fallback location relayBinaryPath searches) for one test.
func inRelayDir(t *testing.T) string {
	t.Helper()
	src := relayBinary(t)
	dir := t.TempDir()
	name := "relay"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o755); err != nil {
		t.Fatal(err)
	}
	chdir(t, dir)
	return dir
}

func chdir(t *testing.T, dir string) {
	t.Helper()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func TestMaybeStartLocalRelayLaunchesAndStops(t *testing.T) {
	inRelayDir(t)
	addr := freePort(t)
	var out syncBuf

	lr, err := maybeStartLocalRelay(quietLog, &out, true, addr, "")
	if err != nil || lr == nil {
		t.Fatalf("not launched: %v %v", lr, err)
	}
	stopped := false
	defer func() {
		if !stopped {
			lr.stop(quietLog)
		}
	}()
	if lr.addr != addr {
		t.Fatalf("addr %q, want %q", lr.addr, addr)
	}
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(lr.token) {
		t.Fatalf("generated token %q", lr.token)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(lr.fp) {
		t.Fatalf("fingerprint %q", lr.fp)
	}

	// The credentials we were handed really open the relay we were handed.
	cfg, err := pinnedTLSConfig(lr.fp, false)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.Dial("tcp", lr.addr, cfg)
	if err != nil {
		t.Fatalf("pinned dial to the local relay: %v", err)
	}
	_, _ = fmt.Fprintf(conn, `{"subdomain":"launched","mode":"http","token":%q}`+"\n", lr.token)
	line, err := readLine(conn, 4096)
	if err != nil || !strings.Contains(line, `"ok":true`) {
		t.Fatalf("registration with the local relay's own token: %q %v", line, err)
	}
	conn.Close()
	if bad, err := tls.Dial("tcp", lr.addr, cfg); err == nil {
		_, _ = fmt.Fprintf(bad, `{"subdomain":"x","mode":"http","token":"wrong"}`+"\n")
		if l, _ := readLine(bad, 4096); strings.Contains(l, `"ok":true`) {
			t.Fatal("auto-launched relay accepted a wrong token")
		}
		bad.Close()
	}

	// Its output is forwarded with a prefix and never contains the token.
	testutil.Eventually(t, 3*time.Second, "banner forwarded", func() bool { return strings.Contains(out.String(), "Snap Tunnel relay is ready") })
	text := out.String()
	for _, l := range strings.Split(strings.TrimSpace(text), "\n") {
		if !strings.HasPrefix(l, "[relay] ") {
			t.Errorf("forwarded line without prefix: %q", l)
		}
	}
	if strings.Contains(text, lr.token) {
		t.Fatalf("token leaked into the forwarded output:\n%s", text)
	}
	if strings.Contains(text, "READY ") {
		t.Fatalf("the machine-readable READY line should not be echoed:\n%s", text)
	}

	// stop closes stdin; the relay shuts itself down gracefully and promptly.
	start := time.Now()
	lr.stop(quietLog)
	stopped = true
	select {
	case <-lr.done:
	default:
		t.Fatal("stop returned before the relay process was reaped")
	}
	if d := time.Since(start); d > relayStopGrace {
		t.Fatalf("stop took %v: the relay had to be killed instead of exiting on EOF", d)
	}
	if code := lr.cmd.ProcessState.ExitCode(); code != 0 {
		t.Fatalf("relay exit code %d, want 0 (clean shutdown)", code)
	}
	if c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("relay still accepting after stop")
	}
	lr.stop(quietLog) // idempotent
	(*localRelay)(nil).stop(quietLog)
}

func TestMaybeStartLocalRelayUsesExplicitToken(t *testing.T) {
	inRelayDir(t)
	var out syncBuf
	lr, err := maybeStartLocalRelay(quietLog, &out, true, freePort(t), "explicit-secret")
	if err != nil || lr == nil {
		t.Fatalf("%v %v", lr, err)
	}
	defer lr.stop(quietLog)
	if lr.token != "explicit-secret" {
		t.Fatalf("token %q", lr.token)
	}
	testutil.Eventually(t, 3*time.Second, "banner", func() bool { return strings.Contains(out.String(), "auth token") })
	if strings.Contains(out.String(), "explicit-secret") {
		t.Fatalf("explicit token leaked:\n%s", out.String())
	}
}

func TestMaybeStartLocalRelayConditions(t *testing.T) {
	inRelayDir(t) // a relay binary IS available: only the conditions below stop us

	t.Run("-auto-relay=false never launches", func(t *testing.T) {
		lr, err := maybeStartLocalRelay(quietLog, io.Discard, false, freePort(t), "")
		if lr != nil || err != nil {
			t.Fatalf("%v %v", lr, err)
		}
	})
	t.Run("remote relay hosts never launch", func(t *testing.T) {
		for _, a := range []string{"relay.example.com:9000", "203.0.113.7:9000", "tls://my-vps.example.org:9443", "192.168.1.20:9000", "0.0.0.0:9000"} {
			lr, err := maybeStartLocalRelay(quietLog, io.Discard, true, a, "")
			if lr != nil || err != nil {
				t.Fatalf("%s: launched or failed: %v %v", a, lr, err)
			}
		}
	})
	t.Run("something already listening: no launch", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		accepted := make(chan struct{}, 4)
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				accepted <- struct{}{}
				c.Close()
			}
		}()
		lr, err := maybeStartLocalRelay(quietLog, io.Discard, true, ln.Addr().String(), "")
		if lr != nil || err != nil {
			t.Fatalf("launched over a live listener: %v %v", lr, err)
		}
	})
	t.Run("invalid address: no launch", func(t *testing.T) {
		if lr, err := maybeStartLocalRelay(quietLog, io.Discard, true, "bad host:port:x", ""); lr != nil || err != nil {
			t.Fatalf("%v %v", lr, err)
		}
	})
}

func TestMaybeStartLocalRelayWithoutBinaryContinues(t *testing.T) {
	chdir(t, t.TempDir()) // empty: no relay here, and none next to the test executable
	var logs syncBuf
	lg := newTestLogger(&logs)
	lr, err := maybeStartLocalRelay(lg, io.Discard, true, freePort(t), "")
	if lr != nil || err != nil {
		t.Fatalf("a missing relay binary must not be fatal: %v %v", lr, err)
	}
	if !strings.Contains(logs.String(), "not found") {
		t.Fatalf("no explanatory note was logged: %q", logs.String())
	}
}

func TestRelayBinaryPathPrefersExecutableDirThenWorkingDir(t *testing.T) {
	dir := t.TempDir()
	chdir(t, dir)
	name := "relay"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if _, err := relayBinaryPath(); err == nil {
		t.Skip("a relay binary sits next to the test executable")
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := relayBinaryPath()
	if err != nil || filepath.Base(got) != name {
		t.Fatalf("%q %v", got, err)
	}
	// A directory with that name is not a binary.
	_ = os.Remove(filepath.Join(dir, name))
	if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := relayBinaryPath(); err == nil {
		t.Fatalf("a directory was accepted as the relay binary: %q", got)
	}
}

func TestMaybeStartLocalRelayFailureDoesNotHang(t *testing.T) {
	dir := t.TempDir()
	name := "relay"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	// A "relay" that exits immediately without a READY line.
	var script string
	if runtime.GOOS == "windows" {
		t.Skip("shell stub relay is POSIX-only")
	}
	script = "#!/bin/sh\necho oops-not-a-relay\nexit 3\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	chdir(t, dir)
	start := time.Now()
	lr, err := maybeStartLocalRelay(quietLog, io.Discard, true, freePort(t), "")
	if lr != nil || err == nil || !strings.Contains(err.Error(), "before it was ready") || !strings.Contains(err.Error(), "oops-not-a-relay") {
		t.Fatalf("%v %v", lr, err)
	}
	if d := time.Since(start); d > relayReadyTimeout {
		t.Fatalf("waited %v for a relay that had already exited", d)
	}
}

// The managed relay plugs into the Manager: a blank token and fingerprint in
// the UI request resolve to the local relay's credentials, and the tunnel works.
func TestE2EManagedLocalRelayEndToEnd(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	inRelayDir(t)
	addr := freePort(t)
	lr, err := maybeStartLocalRelay(quietLog, io.Discard, true, addr, "")
	if err != nil || lr == nil {
		t.Fatalf("%v %v", lr, err)
	}
	defer lr.stop(quietLog)
	h := startClient(t)
	h.m.local, h.m.defaultRelay = lr, addr
	_, port := echoBackend(t)

	// No token, no fingerprint typed anywhere: the managed relay "just works".
	code, raw := h.api(t, "POST", "/api/tunnel/start", map[string]any{"localPort": port, "subdomain": "one-click", "relayAddr": addr})
	var st Status
	_ = json.Unmarshal(raw, &st)
	if code != 200 || !st.Connected || st.LocalRelay != addr || st.DefaultRelay != addr {
		t.Fatalf("%d %s", code, raw)
	}
	resp, body := publicDo(t, st.PublicURL, "GET", "/hello", "")
	if resp.StatusCode != 200 || !strings.HasPrefix(body, "GET|/hello|") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}

	// Pointing the UI at some other relay must not carry the local secrets along.
	f := newFakeRelay(t, false, okReply)
	h.api(t, "POST", "/api/tunnel/stop", nil)
	code, _ = h.api(t, "POST", "/api/tunnel/start", map[string]any{"localPort": port, "subdomain": "away", "relayAddr": f.addr})
	if code == 200 || len(f.reqs()) != 0 {
		t.Fatalf("a start against a different relay used the local relay's credentials (code %d, %d registrations)", code, len(f.reqs()))
	}
	if h.status(t).LastError == "" {
		t.Fatal("no error surfaced to the UI")
	}
}

// ===================================================== pingSeq in the status

func TestStatusPingSeqAdvancesWithFreshSamples(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	old := pingInterval
	pingInterval = 100 * time.Millisecond
	defer func() { pingInterval = old }()

	rp := startRelayProc(t, "")
	_, port := echoBackend(t)
	h := startClient(t)
	if st := h.status(t); st.PingSeq != 0 {
		t.Fatalf("pingSeq %d before connecting", st.PingSeq)
	}
	h.start(t, rp, "seq", "http", port)

	var seen []uint64
	testutil.Eventually(t, 8*time.Second, "pingSeq reaches 3", func() bool {
		s := h.status(t).PingSeq
		if len(seen) == 0 || seen[len(seen)-1] != s {
			seen = append(seen, s)
		}
		return s >= 3
	})
	for i := 1; i < len(seen); i++ {
		if seen[i] < seen[i-1] {
			t.Fatalf("pingSeq went backwards: %v", seen)
		}
	}
	// Two polls inside one ping interval see the same sample once: the UI must
	// not count it twice. (Same value => no new sample.)
	a := h.status(t)
	b := h.status(t)
	if b.PingSeq < a.PingSeq || b.PingSeq-a.PingSeq > 1 {
		t.Fatalf("back-to-back polls: %d then %d", a.PingSeq, b.PingSeq)
	}

	// The field is always present, and the local-relay fields are omitted when unset.
	_, raw := h.api(t, "GET", "/api/status", nil)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	if _, ok := m["pingSeq"]; !ok {
		t.Fatalf("pingSeq missing from /api/status: %s", raw)
	}
	for _, k := range []string{"localRelay", "defaultRelay"} {
		if _, ok := m[k]; ok {
			t.Fatalf("%s present although unset: %s", k, raw)
		}
	}
	h.api(t, "POST", "/api/tunnel/stop", nil)
	if st := h.status(t); st.PingSeq != 0 {
		t.Fatalf("pingSeq %d after stop", st.PingSeq)
	}
}

func TestStartRequestOmittedAuthFieldsStillParse(t *testing.T) {
	// Minimal clients (curl one-liners) send neither token nor certFP.
	var r startRequest
	if err := json.Unmarshal([]byte(`{"localPort":"3000","subdomain":"a","relayAddr":"x:1"}`), &r); err != nil {
		t.Fatal(err)
	}
	if r.Token != "" || r.CertFP != "" || r.LocalPort != 3000 {
		t.Fatalf("%+v", r)
	}
	if err := json.Unmarshal([]byte(`{"token":"t","certFP":"ab:cd"}`), &r); err != nil || r.Token != "t" || r.CertFP != "ab:cd" {
		t.Fatalf("%+v %v", r, err)
	}
}

func newTestLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug}))
}
