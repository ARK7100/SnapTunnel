package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"snaptunnel/internal/testutil"
	"snaptunnel/protocol"
)

// ======================================================= auth token (C1)

func TestSecureEqual(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"abc", "abc", true},
		{"", "", true},
		{"abc", "abd", false},
		{"abc", "abcd", false},
		{"abc", "", false},
		{"ABC", "abc", false},
		{strings.Repeat("x", 100000), strings.Repeat("x", 100000), true},
	}
	for _, c := range cases {
		if got := secureEqual(c.a, c.b); got != c.want {
			t.Errorf("secureEqual(%.10q, %.10q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestRelayAuthTokenValidation(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t)

	bad := map[string]string{
		"missing":        "",
		"wrong":          strings.Repeat("0", len(testToken)),
		"one char off":   testToken[:len(testToken)-1] + "0",
		"prefix":         testToken[:10],
		"suffix longer":  testToken + "x",
		"upper-cased":    strings.ToUpper(testToken),
		"whitespace":     " " + testToken,
		"very long":      strings.Repeat("a", 4000),
		"json-ish":       `{"x":1}`,
		"null byte tail": testToken + "\x00",
	}
	for name, tok := range bad {
		t.Run("reject/"+name, func(t *testing.T) {
			conn, resp := registerWith(t, h.tunnelAddr, registerRequest{Subdomain: "auth", Mode: modeHTTP, Token: tok})
			defer conn.Close()
			if resp.OK || resp.Code != http.StatusUnauthorized || !strings.Contains(resp.Error, "unauthorized") {
				t.Fatalf("bad token %q accepted or wrong reply: %+v", name, resp)
			}
			// The relay must close the connection after refusing.
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.ReadAll(conn); err != nil && !isClosedErr(err) {
				t.Fatalf("connection left open after auth failure: %v", err)
			}
		})
	}
	if n := h.s.reg.count(); n != 0 {
		t.Fatalf("%d tunnels registered by rejected clients", n)
	}

	t.Run("accept", func(t *testing.T) {
		tc := startTunnel(t, h, "auth", modeHTTP, testutil.ClosedPort(t))
		if !tc.resp.OK {
			t.Fatalf("valid token refused: %+v", tc.resp)
		}
	})

	// A bad token must not reveal whether a name is taken.
	t.Run("no information leak about existing names", func(t *testing.T) {
		conn, resp := registerWith(t, h.tunnelAddr, registerRequest{Subdomain: "auth", Mode: modeHTTP, Token: "nope"})
		defer conn.Close()
		if strings.Contains(resp.Error, "already in use") || resp.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated client learned something: %+v", resp)
		}
	})
}

func isClosedErr(err error) bool {
	return err == io.EOF || strings.Contains(err.Error(), "closed") || strings.Contains(err.Error(), "reset")
}

func TestRelayWithoutConfiguredTokenFailsClosed(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	t.Run("no token and no escape hatch rejects everyone", func(t *testing.T) {
		h := startRelay(t, func(s *server) { s.token = "" })
		for _, tok := range []string{"", "anything", testToken} {
			conn, resp := registerWith(t, h.tunnelAddr, registerRequest{Subdomain: "x", Mode: modeHTTP, Token: tok})
			conn.Close()
			if resp.OK || resp.Code != http.StatusUnauthorized {
				t.Fatalf("token %q accepted by a relay with no token configured: %+v", tok, resp)
			}
		}
	})
	t.Run("-allow-unauthenticated opens it", func(t *testing.T) {
		h := startRelay(t, func(s *server) { s.token, s.allowUnauth = "", true })
		conn, resp := registerWith(t, h.tunnelAddr, registerRequest{Subdomain: "open", Mode: modeHTTP})
		conn.Close()
		if !resp.OK {
			t.Fatalf("explicit escape hatch did not work: %+v", resp)
		}
	})
	t.Run("-allow-unauthenticated never weakens a configured token", func(t *testing.T) {
		h := startRelay(t, func(s *server) { s.allowUnauth = true })
		conn, resp := registerWith(t, h.tunnelAddr, registerRequest{Subdomain: "x", Mode: modeHTTP})
		conn.Close()
		if resp.OK {
			t.Fatal("a configured token was bypassed by -allow-unauthenticated")
		}
	})
}

// ===================================================== certificate pin (C1)

func writeCertPair(t *testing.T) (certFile, keyFile string, der []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "snaptunnel-test-persistent"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile, der
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func TestCertFingerprintMatchesWhatTheRelayServes(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t)
	if !hex64.MatchString(h.fp) {
		t.Fatalf("fingerprint %q is not 64 lowercase hex chars", h.fp)
	}
	conn, err := tls.Dial("tcp", h.tunnelAddr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	sum := sha256.Sum256(conn.ConnectionState().PeerCertificates[0].Raw)
	if got := hex.EncodeToString(sum[:]); got != h.fp {
		t.Fatalf("served certificate hashes to %s but the relay reports %s", got, h.fp)
	}
}

func TestLoadCertPersistentAndFingerprintStable(t *testing.T) {
	certFile, keyFile, der := writeCertPair(t)
	want := sha256.Sum256(der)

	a, err := loadCert(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	b, err := loadCert(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if fa, fb := certFingerprint(a), certFingerprint(b); fa != fb || fa != hex.EncodeToString(want[:]) {
		t.Fatalf("persistent certificate fingerprint unstable or wrong: %s / %s", fa, fb)
	}
	// Without files: fresh in-memory certificates, each with its own identity.
	x, _ := loadCert("", "")
	y, _ := loadCert("", "")
	if certFingerprint(x) == certFingerprint(y) || certFingerprint(x) == "" {
		t.Fatal("self-signed certificates are not unique")
	}
	for _, c := range []struct{ cert, key string }{{certFile, ""}, {"", keyFile}} {
		if _, err := loadCert(c.cert, c.key); err == nil || !strings.Contains(err.Error(), "together") {
			t.Errorf("loadCert(%q,%q) = %v, want 'together' error", c.cert, c.key, err)
		}
	}
	if _, err := loadCert(filepath.Join(t.TempDir(), "missing.pem"), keyFile); err == nil {
		t.Fatal("missing certificate file accepted")
	}
	if got := certFingerprint(tls.Certificate{}); got != "" {
		t.Fatalf("empty certificate fingerprint = %q", got)
	}
}

// ============================================================ ghost takeover (M1)

// deadHolder registers a subdomain over a raw TLS connection and then never
// speaks the tunnel protocol again, like a laptop that vanished from the
// network: the relay still believes in the session until it is probed.
func deadHolder(t *testing.T, h *relayHarness, sub, clientID string) *tls.Conn {
	t.Helper()
	conn, resp := registerWith(t, h.tunnelAddr, registerRequest{Subdomain: sub, Mode: modeHTTP, Token: testToken, ClientID: clientID})
	if !resp.OK {
		conn.Close()
		t.Fatalf("holder registration refused: %+v", resp)
	}
	t.Cleanup(func() { conn.Close() })
	testutil.Eventually(t, 2*time.Second, "holder published", func() bool {
		tn, ok := h.s.reg.get(sub)
		return ok && tn.session() != nil
	})
	return conn
}

func TestRelayGhostTakeover(t *testing.T) {
	t.Run("same clientID evicts its own stale session immediately", func(t *testing.T) {
		testutil.CheckNoLeaks(t, relayLeakPatterns...)
		h := startRelay(t) // default 2s probe: must not be needed
		beOld, beNew := backend(t, "old"), backend(t, "new")
		old := startTunnelWith(t, h, registerRequest{Subdomain: "me", Mode: modeHTTP, Token: testToken, ClientID: "laptop-1"}, beOld.Listener.Addr().String())

		start := time.Now()
		conn, resp := registerWith(t, h.tunnelAddr, registerRequest{Subdomain: "me", Mode: modeHTTP, Token: testToken, ClientID: "laptop-1"})
		if !resp.OK {
			t.Fatalf("reconnect of the same client refused: %+v", resp)
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("same-client takeover took %v; it must not wait for a probe", d)
		}
		sess := protocol.NewSession(conn, protocol.Config{PingInterval: time.Second})
		defer sess.Close()
		go func() { // serve the new tunnel from beNew
			for {
				st, err := sess.Accept()
				if err != nil {
					return
				}
				go func() {
					defer st.Close()
					local, err := net.Dial("tcp", beNew.Listener.Addr().String())
					if err != nil {
						return
					}
					defer local.Close()
					go func() { _, _ = io.Copy(local, st); _ = local.(*net.TCPConn).CloseWrite() }()
					_, _ = io.Copy(st, local)
					_ = st.CloseWrite()
				}()
			}
		}()

		select {
		case <-old.sess.Done():
		case <-time.After(3 * time.Second):
			t.Fatal("stale session was not evicted")
		}
		testutil.Eventually(t, 3*time.Second, "new tunnel published", func() bool {
			tn, ok := h.s.reg.get("me")
			return ok && tn.session() != nil && tn.session().Err() == nil
		})
		c := newClient()
		defer c.CloseIdleConnections()
		_, body := doReq(t, c, h, "GET", hostFor(h, "me"), "/x", "")
		if !strings.HasPrefix(body, "new|GET|/x|") {
			t.Fatalf("traffic still goes to the evicted tunnel: %q", body)
		}
		if h.s.reg.count() != 1 {
			t.Fatalf("registry has %d entries, want 1", h.s.reg.count())
		}
	})

	t.Run("different clientID, dead holder: probe times out, ghost evicted", func(t *testing.T) {
		testutil.CheckNoLeaks(t, relayLeakPatterns...)
		h := startRelay(t, func(s *server) { s.probeWait = 300 * time.Millisecond })
		ghost := deadHolder(t, h, "ghosty", "dead-client")

		start := time.Now()
		conn, resp := registerWith(t, h.tunnelAddr, registerRequest{Subdomain: "ghosty", Mode: modeHTTP, Token: testToken, ClientID: "new-client"})
		defer conn.Close()
		took := time.Since(start)
		if !resp.OK {
			t.Fatalf("takeover of a dead ghost refused: %+v", resp)
		}
		if took < 250*time.Millisecond || took > 3*time.Second {
			t.Fatalf("takeover after %v, want ~the probe timeout (300ms)", took)
		}
		sess := protocol.NewSession(conn, protocol.Config{})
		defer sess.Close()
		// The ghost's connection is gone.
		_ = ghost.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.ReadAll(ghost); err != nil && !isClosedErr(err) {
			t.Fatalf("ghost connection still open: %v", err)
		}
		testutil.Eventually(t, 2*time.Second, "registry points at the new tunnel", func() bool {
			tn, ok := h.s.reg.get("ghosty")
			return ok && tn.clientID == "new-client" && h.s.reg.count() == 1
		})
	})

	t.Run("different clientID, live holder: conflict, holder untouched", func(t *testing.T) {
		testutil.CheckNoLeaks(t, relayLeakPatterns...)
		h := startRelay(t)
		be := backend(t, "live")
		holder := startTunnelWith(t, h, registerRequest{Subdomain: "busy", Mode: modeHTTP, Token: testToken, ClientID: "owner"}, be.Listener.Addr().String())

		conn, resp := registerWith(t, h.tunnelAddr, registerRequest{Subdomain: "busy", Mode: modeHTTP, Token: testToken, ClientID: "intruder"})
		conn.Close()
		if resp.OK || resp.Code != http.StatusConflict || !strings.Contains(resp.Error, "already in use") {
			t.Fatalf("live conflict reply %+v, want 409 'already in use'", resp)
		}
		if holder.sess.Err() != nil {
			t.Fatalf("live holder was disturbed: %v", holder.sess.Err())
		}
		c := newClient()
		defer c.CloseIdleConnections()
		if _, body := doReq(t, c, h, "GET", hostFor(h, "busy"), "/", ""); !strings.HasPrefix(body, "live|GET|") {
			t.Fatalf("holder no longer serves traffic: %q", body)
		}
	})

	t.Run("clients without an id are treated as different clients", func(t *testing.T) {
		testutil.CheckNoLeaks(t, relayLeakPatterns...)
		h := startRelay(t, func(s *server) { s.probeWait = 250 * time.Millisecond })
		live := startTunnelWith(t, h, registerRequest{Subdomain: "noid", Mode: modeHTTP, Token: testToken}, testutil.ClosedPort(t))
		conn, resp := registerWith(t, h.tunnelAddr, registerRequest{Subdomain: "noid", Mode: modeHTTP, Token: testToken})
		conn.Close()
		if resp.OK || resp.Code != http.StatusConflict {
			t.Fatalf("anonymous duplicate against a live tunnel: %+v", resp)
		}
		live.close()
		testutil.Eventually(t, 3*time.Second, "name released", func() bool { _, ok := h.s.reg.get("noid"); return !ok })
		deadHolder(t, h, "noid", "")
		conn, resp = registerWith(t, h.tunnelAddr, registerRequest{Subdomain: "noid", Mode: modeHTTP, Token: testToken})
		defer conn.Close()
		if !resp.OK {
			t.Fatalf("anonymous takeover of an anonymous ghost refused: %+v", resp)
		}
	})

	t.Run("a bad token never evicts anyone", func(t *testing.T) {
		testutil.CheckNoLeaks(t, relayLeakPatterns...)
		h := startRelay(t)
		holder := startTunnelWith(t, h, registerRequest{Subdomain: "safe", Mode: modeHTTP, Token: testToken, ClientID: "same"}, testutil.ClosedPort(t))
		conn, resp := registerWith(t, h.tunnelAddr, registerRequest{Subdomain: "safe", Mode: modeHTTP, Token: "stolen-clientid-guess", ClientID: "same"})
		conn.Close()
		if resp.OK || resp.Code != http.StatusUnauthorized {
			t.Fatalf("reply %+v", resp)
		}
		time.Sleep(100 * time.Millisecond)
		if holder.sess.Err() != nil {
			t.Fatalf("holder evicted by an unauthenticated client: %v", holder.sess.Err())
		}
	})

	t.Run("racing takeovers leave exactly one consistent winner", func(t *testing.T) {
		testutil.CheckNoLeaks(t, relayLeakPatterns...)
		h := startRelay(t)
		var wg sync.WaitGroup
		var mu sync.Mutex
		var sessions []*protocol.Session
		var conns []net.Conn
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				// A registration superseded by a newer one from the same client is
				// closed by the relay, so a read error here is a legitimate outcome.
				conn, err := tls.Dial("tcp", h.tunnelAddr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
				if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				conns = append(conns, conn)
				mu.Unlock()
				_, _ = fmt.Fprintf(conn, `{"subdomain":"flap","mode":"http","token":%q,"clientId":"same-run"}`+"\n", testToken)
				_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				if line, err := readLine(conn, 4096); err == nil && strings.Contains(string(line), `"ok":true`) {
					mu.Lock()
					sessions = append(sessions, protocol.NewSession(conn, protocol.Config{}))
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		testutil.Eventually(t, 3*time.Second, "exactly one live tunnel remains", func() bool {
			tn, ok := h.s.reg.get("flap")
			return ok && h.s.reg.count() == 1 && tn.session() != nil && tn.session().Err() == nil
		})
		for _, s := range sessions {
			s.Close()
		}
		for _, c := range conns {
			c.Close()
		}
	})
}

// rawHTTPOpen sends raw to the HTTP edge WITHOUT half-closing, like a browser
// that keeps waiting for its answer, and returns whatever the relay sent until
// it closed the connection or `wait` elapsed.
func rawHTTPOpen(t *testing.T, addr, raw string, wait time.Duration) string {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(wait))
	if _, err := io.WriteString(c, raw); err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(c)
	return string(b)
}

// ================================================== TE + CL smuggling (M3)

func TestHasConflictingFraming(t *testing.T) {
	cases := []struct {
		name, head string
		want       bool
	}{
		{"neither", "GET / HTTP/1.1\r\nHost: a\r\n\r\n", false},
		{"content-length only", "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\n", false},
		{"chunked only", "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n", false},
		{"both, TE first", "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n", true},
		{"both, CL first", "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n", true},
		{"mixed case", "POST / HTTP/1.1\r\nHost: a\r\ncontent-LENGTH: 3\r\ntransfer-encoding: chunked\r\n\r\n", true},
		{"space before colon", "POST / HTTP/1.1\r\nHost: a\r\nContent-Length : 3\r\nTransfer-Encoding : chunked\r\n\r\n", true},
		{"bare LF line endings", "POST / HTTP/1.1\nHost: a\nContent-Length: 3\nTransfer-Encoding: chunked\n\n", true},
		{"names only inside values", "GET / HTTP/1.1\r\nHost: a\r\nX-Note: Transfer-Encoding Content-Length\r\n\r\n", false},
		{"names inside the request line", "GET /Transfer-Encoding:Content-Length HTTP/1.1\r\nHost: a\r\n\r\n", false},
		{"folded continuation line is not a header", "GET / HTTP/1.1\r\nHost: a\r\nX-A: b\r\n Transfer-Encoding: x\r\nContent-Length: 0\r\n\r\n", false},
	}
	for _, c := range cases {
		if got := hasConflictingFraming([]byte(c.head)); got != c.want {
			t.Errorf("%s: hasConflictingFraming = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestRelayRejectsTransferEncodingWithContentLength(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t)
	var hits atomic.Int64
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.Copy(io.Discard, r.Body)
		fmt.Fprint(w, "ok")
	}))
	defer be.Close()
	startTunnel(t, h, "smuggle", modeHTTP, be.Listener.Addr().String())
	host := hostFor(h, "smuggle")

	for _, raw := range []string{
		"POST / HTTP/1.1\r\nHost: " + host + "\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n",
		"POST / HTTP/1.1\r\nHost: " + host + "\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		"POST / HTTP/1.1\r\nHost: " + host + "\r\ncontent-length: 4\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n",
		// the classic CL.TE smuggling probe
		"POST / HTTP/1.1\r\nHost: " + host + "\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG",
	} {
		out := rawHTTP(t, h.httpAddr, raw)
		if !strings.HasPrefix(out, "HTTP/1.1 400 ") {
			t.Fatalf("TE+CL request answered %.80q, want 400", out)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("%d conflicting-framing request(s) reached the local app", n)
	}

	// Well-formed requests are untouched.
	for _, raw := range []string{
		"POST / HTTP/1.1\r\nHost: " + host + "\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd",
		"POST / HTTP/1.1\r\nHost: " + host + "\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nabcd\r\n0\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: " + host + "\r\nX-Note: Transfer-Encoding Content-Length\r\nConnection: close\r\n\r\n",
	} {
		if out := rawHTTP(t, h.httpAddr, raw); !strings.HasPrefix(out, "HTTP/1.1 200 ") {
			t.Fatalf("legitimate request answered %.80q", out)
		}
	}

	// On a pipelined connection the earlier response is still delivered, then 400.
	out := rawHTTP(t, h.httpAddr,
		"GET /first HTTP/1.1\r\nHost: "+host+"\r\n\r\n"+
			"POST / HTTP/1.1\r\nHost: "+host+"\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n0\r\n\r\n")
	br := bufio.NewReader(strings.NewReader(out))
	r1, err := http.ReadResponse(br, nil)
	if err != nil || r1.StatusCode != 200 {
		t.Fatalf("first pipelined response: %v %v\n%s", r1, err, out)
	}
	_, _ = io.Copy(io.Discard, r1.Body)
	r2, err := http.ReadResponse(br, nil)
	if err != nil || r2.StatusCode != 400 {
		t.Fatalf("second pipelined response: %v %v\n%s", r2, err, out)
	}
}

// ====================================================== response timeout (H3)

// hangingBackend accepts requests and never answers them until released.
func hangingBackend(t *testing.T) (*httptest.Server, chan struct{}, *atomic.Int64) {
	t.Helper()
	release := make(chan struct{})
	var seen atomic.Int64
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		if r.URL.Path == "/fast" {
			fmt.Fprint(w, "fast")
			return
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(release); be.Close() })
	return be, release, &seen
}

func TestRelayUpstreamHangYields504(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t, func(s *server) { s.respTimeout = 300 * time.Millisecond })
	be, _, seen := hangingBackend(t)
	tc := startTunnel(t, h, "hang", modeHTTP, be.Listener.Addr().String())
	host := hostFor(h, "hang")

	start := time.Now()
	out := rawHTTPOpen(t, h.httpAddr, "GET /slow HTTP/1.1\r\nHost: "+host+"\r\n\r\n", 10*time.Second)
	took := time.Since(start)
	br := bufio.NewReader(strings.NewReader(out))
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("hung upstream answered %v / %v\n%.200q", resp, err, out)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "Gateway Timeout") || !resp.Close {
		t.Fatalf("504 page %q close=%v", body, resp.Close)
	}
	if rest, _ := io.ReadAll(br); len(rest) != 0 {
		t.Fatalf("extra bytes after the 504 (a second error page?): %q", rest)
	}
	if took < 250*time.Millisecond || took > 5*time.Second {
		t.Fatalf("504 after %v, want ~300ms", took)
	}
	if seen.Load() != 1 {
		t.Fatalf("backend saw %d requests", seen.Load())
	}
	// The stream was closed, so the tunnel has nothing left in flight and keeps working.
	tn, _ := h.s.reg.get("hang")
	testutil.Eventually(t, 3*time.Second, "stream released", func() bool { return tn.active.Load() == 0 })
	if tc.sess.Err() != nil {
		t.Fatalf("a 504 must not kill the tunnel: %v", tc.sess.Err())
	}
	c := newClient()
	defer c.CloseIdleConnections()
	if _, body := doReq(t, c, h, "GET", host, "/fast", ""); body != "fast|GET|/fast|"+host+"|" && !strings.HasPrefix(body, "fast") {
		t.Fatalf("tunnel unusable after a 504: %q", body)
	}
}

func TestRelayRespTimeoutOnlyCountsUntilBytesFlow(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t, func(s *server) { s.respTimeout = 300 * time.Millisecond })
	// Headers arrive after 100ms (< timeout), the body then trickles for ~900ms
	// (> timeout): the timer must be cleared once bytes flow.
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(100 * time.Millisecond)
		w.WriteHeader(200)
		fl := w.(http.Flusher)
		fl.Flush()
		for i := 0; i < 9; i++ {
			time.Sleep(100 * time.Millisecond)
			fmt.Fprintf(w, "chunk%d;", i)
			fl.Flush()
		}
	}))
	defer be.Close()
	startTunnel(t, h, "trickle", modeHTTP, be.Listener.Addr().String())
	c := newClient()
	defer c.CloseIdleConnections()
	resp, body := doReq(t, c, h, "GET", hostFor(h, "trickle"), "/", "")
	if resp.StatusCode != 200 || !strings.HasSuffix(body, "chunk8;") || len(strings.Split(body, ";")) != 10 {
		t.Fatalf("slow-but-flowing response was cut: %d %q", resp.StatusCode, body)
	}
}

func TestRelayRespTimeoutKeepAliveAndDisabled(t *testing.T) {
	t.Run("second request on a keep-alive connection hangs", func(t *testing.T) {
		testutil.CheckNoLeaks(t, relayLeakPatterns...)
		h := startRelay(t, func(s *server) { s.respTimeout = 300 * time.Millisecond })
		be, _, _ := hangingBackend(t)
		startTunnel(t, h, "ka", modeHTTP, be.Listener.Addr().String())
		host := hostFor(h, "ka")
		conn, err := net.Dial("tcp", h.httpAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		br := bufio.NewReader(conn)
		fmt.Fprintf(conn, "GET /fast HTTP/1.1\r\nHost: %s\r\n\r\n", host)
		r1, err := http.ReadResponse(br, nil)
		if err != nil || r1.StatusCode != 200 {
			t.Fatalf("first response %v %v", r1, err)
		}
		if b, _ := io.ReadAll(r1.Body); string(b) != "fast" {
			t.Fatalf("first body %q", b)
		}
		// The timer is re-armed for every request on the connection.
		fmt.Fprintf(conn, "GET /slow HTTP/1.1\r\nHost: %s\r\n\r\n", host)
		r2, err := http.ReadResponse(br, nil)
		if err != nil || r2.StatusCode != 504 {
			t.Fatalf("second response %v %v", r2, err)
		}
	})
	t.Run("zero disables the timeout", func(t *testing.T) {
		testutil.CheckNoLeaks(t, relayLeakPatterns...)
		h := startRelay(t, func(s *server) { s.respTimeout = 0 })
		be, _, _ := hangingBackend(t)
		startTunnel(t, h, "nolimit", modeHTTP, be.Listener.Addr().String())
		conn, err := net.Dial("tcp", h.httpAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		fmt.Fprintf(conn, "GET /slow HTTP/1.1\r\nHost: %s\r\n\r\n", hostFor(h, "nolimit"))
		_ = conn.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		if n, err := conn.Read(make([]byte, 10)); n != 0 || !isTimeout(err) {
			t.Fatalf("relay answered (%d bytes, %v) although -resp-timeout=0", n, err)
		}
	})
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

func TestRelayRespTimeoutDoesNotApplyToUpgrades(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t, func(s *server) { s.respTimeout = 150 * time.Millisecond; s.idleTimeout = 150 * time.Millisecond })
	be := httptest.NewServer(testutil.WSEchoHandler())
	defer be.Close()
	startTunnel(t, h, "wsq", modeHTTP, be.Listener.Addr().String())
	conn, err := net.Dial("tcp", h.httpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	br, _, err := testutil.WSDial(conn, hostFor(h, "wsq"), "/s")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(600 * time.Millisecond) // 4x both the response and the idle timeout, with no traffic at all
	if err := testutil.WSWriteFrame(conn, 0x1, []byte("still here"), true); err != nil {
		t.Fatal(err)
	}
	op, p, err := testutil.WSReadFrame(br)
	if err != nil || op != 0x1 || string(p) != "still here" {
		t.Fatalf("idle WebSocket was cut: op=%d %q %v", op, p, err)
	}
}

// ================================================================ rate limit

func TestRateLimiterTokenBucket(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	mk := func(rate float64) *rateLimiter {
		l := newRateLimiter(rate)
		l.now = func() time.Time { return now }
		return l
	}
	count := func(l *rateLimiter, key string) int {
		n := 0
		for l.allow(key) {
			n++
			if n > 100000 {
				t.Fatal("limiter never blocks")
			}
		}
		return n
	}

	if newRateLimiter(0) != nil || newRateLimiter(-3) != nil {
		t.Fatal("rate <= 0 must disable the limiter")
	}
	var off *rateLimiter
	for i := 0; i < 1000; i++ {
		if !off.allow("x") {
			t.Fatal("a nil limiter blocked")
		}
	}

	t.Run("burst is max(10, 2*rate)", func(t *testing.T) {
		for rate, want := range map[float64]int{0.5: 10, 1: 10, 5: 10, 10: 20, 100: 200} {
			if got := count(mk(rate), "ip"); got != want {
				t.Errorf("rate %v: burst %d, want %d", rate, got, want)
			}
		}
	})
	t.Run("refills at the configured rate", func(t *testing.T) {
		l := mk(10)
		count(l, "ip") // drain
		now = now.Add(500 * time.Millisecond)
		if got := count(l, "ip"); got != 5 {
			t.Fatalf("after 0.5s at 10/s got %d tokens, want 5", got)
		}
		now = now.Add(time.Hour)
		if got := count(l, "ip"); got != 20 {
			t.Fatalf("refill must cap at the burst: got %d, want 20", got)
		}
	})
	t.Run("keys are independent", func(t *testing.T) {
		l := mk(1)
		count(l, "a")
		if !l.allow("b") {
			t.Fatal("one client's traffic consumed another client's budget")
		}
	})
	t.Run("stale entries are evicted", func(t *testing.T) {
		l := mk(1)
		for i := 0; i < 5000; i++ {
			l.allow(fmt.Sprintf("10.0.%d.%d", i/250, i%250))
		}
		if l.size() != 5000 {
			t.Fatalf("size %d", l.size())
		}
		now = now.Add(limiterSweepEvery + l.ttl)
		l.allow("fresh") // sweeping is triggered by use
		if got := l.size(); got != 1 {
			t.Fatalf("%d entries survived the sweep, want only the active one", got)
		}
	})
	t.Run("janitor sweeps without traffic and stops with its context", func(t *testing.T) {
		l := newRateLimiter(1)
		l.allow("idle")
		l.mu.Lock()
		l.buckets["idle"].last = time.Now().Add(-time.Hour)
		l.mu.Unlock()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { l.run(ctx); close(done) }()
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("janitor ignored its context")
		}
		(*rateLimiter)(nil).run(context.Background()) // nil limiter: returns at once
	})
}

func TestRelayRateLimit429(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t, func(s *server) { s.limiter = newRateLimiter(5) }) // burst 10
	startTunnel(t, h, "rl", modeHTTP, backend(t, "rl").Listener.Addr().String())
	host := hostFor(h, "rl")

	var ok, limited int
	var retryAfter string
	for i := 0; i < 25; i++ { // a fresh connection each time: the limit is per IP, not per connection
		out := rawHTTP(t, h.httpAddr, "GET /"+fmt.Sprint(i)+" HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(out)), nil)
		if err != nil {
			t.Fatalf("request %d: %v\n%q", i, err, out)
		}
		switch resp.StatusCode {
		case 200:
			ok++
		case http.StatusTooManyRequests:
			limited++
			retryAfter = resp.Header.Get("Retry-After")
			if b, _ := io.ReadAll(resp.Body); !strings.Contains(string(b), "Too Many Requests") {
				t.Fatalf("429 page %q", b)
			}
		default:
			t.Fatalf("request %d: status %d", i, resp.StatusCode)
		}
	}
	// 25 requests in a few ms against burst 10 + a trickle of refill at 5/s.
	if ok < 10 || ok > 13 || limited < 12 {
		t.Fatalf("ok=%d limited=%d, want ~10 admitted then 429s", ok, limited)
	}
	if retryAfter == "" {
		t.Fatal("429 without Retry-After")
	}
	time.Sleep(450 * time.Millisecond) // ~2 tokens at 5/s
	if out := rawHTTP(t, h.httpAddr, "GET /again HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n"); !strings.HasPrefix(out, "HTTP/1.1 200 ") {
		t.Fatalf("limiter did not recover: %.60q", out)
	}
}

func TestRelayRateLimitDisabledByDefaultHarness(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t) // limiter == nil, as with -rate-limit 0
	startTunnel(t, h, "free", modeHTTP, backend(t, "free").Listener.Addr().String())
	for i := 0; i < 60; i++ {
		if out := rawHTTP(t, h.httpAddr, "GET / HTTP/1.1\r\nHost: "+hostFor(h, "free")+"\r\nConnection: close\r\n\r\n"); !strings.HasPrefix(out, "HTTP/1.1 200 ") {
			t.Fatalf("request %d limited with the limiter off: %.60q", i, out)
		}
	}
}

// ===================================================================== basic auth

func TestRelayBasicAuth(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t, func(s *server) { s.basicAuth, s.basicUser, s.basicPass = true, "alice", "s3cret:with:colons" })
	var hits atomic.Int64
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "secret-content")
	}))
	defer be.Close()
	startTunnel(t, h, "priv", modeHTTP, be.Listener.Addr().String())
	host := hostFor(h, "priv")

	get := func(authz string) *http.Response {
		hdr := ""
		if authz != "" {
			hdr = "Authorization: " + authz + "\r\n"
		}
		out := rawHTTP(t, h.httpAddr, "GET / HTTP/1.1\r\nHost: "+host+"\r\n"+hdr+"Connection: close\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(out)), nil)
		if err != nil {
			t.Fatalf("authz %q: %v\n%q", authz, err, out)
		}
		return resp
	}
	basic := func(u, p string) string {
		r, _ := http.NewRequest("GET", "http://x", nil)
		r.SetBasicAuth(u, p)
		return r.Header.Get("Authorization")
	}

	for name, authz := range map[string]string{
		"none":            "",
		"wrong password":  basic("alice", "wrong"),
		"wrong user":      basic("mallory", "s3cret:with:colons"),
		"empty":           basic("", ""),
		"password prefix": basic("alice", "s3cret"),
		"password longer": basic("alice", "s3cret:with:colons!"),
		"bearer":          "Bearer abc",
		"not base64":      "Basic !!!!",
	} {
		resp := get(authz)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", name, resp.StatusCode)
			continue
		}
		if got := resp.Header.Get("WWW-Authenticate"); got != `Basic realm="Snap Tunnel"` {
			t.Errorf("%s: WWW-Authenticate = %q", name, got)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("%d unauthenticated request(s) reached the local app", hits.Load())
	}

	resp := get(basic("alice", "s3cret:with:colons"))
	if b, _ := io.ReadAll(resp.Body); resp.StatusCode != 200 || string(b) != "secret-content" {
		t.Fatalf("authorised request: %d %q", resp.StatusCode, b)
	}

	// Per request, not per connection: a keep-alive connection that switches
	// from valid to missing credentials is cut off.
	out := rawHTTP(t, h.httpAddr,
		"GET /1 HTTP/1.1\r\nHost: "+host+"\r\nAuthorization: "+basic("alice", "s3cret:with:colons")+"\r\n\r\n"+
			"GET /2 HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
	br := bufio.NewReader(strings.NewReader(out))
	r1, _ := http.ReadResponse(br, nil)
	if r1 == nil || r1.StatusCode != 200 {
		t.Fatalf("first request: %v", r1)
	}
	_, _ = io.Copy(io.Discard, r1.Body)
	if r2, err := http.ReadResponse(br, nil); err != nil || r2.StatusCode != 401 {
		t.Fatalf("second request without credentials: %v %v", r2, err)
	}
}

func TestRelayBasicAuthDoesNotAffectRawTCPOrDisabled(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t, func(s *server) { s.basicAuth, s.basicUser, s.basicPass = true, "u", "p" })
	startTunnel(t, h, "db", modeTCP, testutil.TCPEchoServer(t))
	c, err := net.Dial("tcp", h.tcpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = c.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("raw TCP tunnel affected by -basic-auth: %q %v", buf, err)
	}

	s := &server{}
	req, _ := http.NewRequest("GET", "http://x/", nil)
	if !s.basicOK(req) {
		t.Fatal("basic auth enforced although disabled")
	}
}

// ====================================================== -max-conns / -max-streams

func TestRelayMaxConnsHTTPAndTCP(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t, func(s *server) { s.maxConns = 2 })
	startTunnel(t, h, "cap", modeHTTP, backend(t, "cap").Listener.Addr().String())
	startTunnel(t, h, "echo", modeTCP, testutil.TCPEchoServer(t))

	var idle []net.Conn
	for i := 0; i < 2; i++ {
		c, err := net.Dial("tcp", h.httpAddr)
		if err != nil {
			t.Fatal(err)
		}
		idle = append(idle, c)
	}
	defer func() {
		for _, c := range idle {
			c.Close()
		}
	}()
	testutil.Eventually(t, 2*time.Second, "both slots taken", func() bool { return h.s.pubConns.Load() == 2 })

	out := rawHTTP(t, h.httpAddr, "GET / HTTP/1.1\r\nHost: "+hostFor(h, "cap")+"\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(out)), nil)
	if err != nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("over the connection cap: %v %v\n%.120q", resp, err, out)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("503 without Retry-After")
	}

	// Raw TCP shares the budget and is closed cleanly (no payload).
	tc, err := net.Dial("tcp", h.tcpAddr)
	if err != nil {
		t.Fatal(err)
	}
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	if b, err := io.ReadAll(tc); err != nil || len(b) != 0 {
		t.Fatalf("TCP connection over the cap: %q %v, want a clean empty close", b, err)
	}
	tc.Close()
	if h.s.pubConns.Load() != 2 {
		t.Fatalf("rejected connections leaked budget: %d", h.s.pubConns.Load())
	}

	// Freeing a slot lets traffic through again.
	idle[0].Close()
	testutil.Eventually(t, 3*time.Second, "slot released", func() bool { return h.s.pubConns.Load() == 1 })
	if out := rawHTTP(t, h.httpAddr, "GET / HTTP/1.1\r\nHost: "+hostFor(h, "cap")+"\r\nConnection: close\r\n\r\n"); !strings.HasPrefix(out, "HTTP/1.1 200 ") {
		t.Fatalf("after freeing a slot: %.80q", out)
	}
	idle[1].Close()
	idle = nil
	testutil.Eventually(t, 3*time.Second, "all slots released", func() bool { return h.s.pubConns.Load() == 0 })
}

func TestRelayMaxStreamsPerTunnel(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t, func(s *server) { s.maxStreams = 1 })
	be, release, _ := hangingBackend(t)
	startTunnel(t, h, "one", modeHTTP, be.Listener.Addr().String())
	startTunnel(t, h, "other", modeHTTP, backend(t, "other").Listener.Addr().String())

	first, err := net.Dial("tcp", h.httpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	fmt.Fprintf(first, "GET /slow HTTP/1.1\r\nHost: %s\r\n\r\n", hostFor(h, "one"))
	tn, _ := h.s.reg.get("one")
	testutil.Eventually(t, 2*time.Second, "first request holds the only stream", func() bool { return tn.active.Load() == 1 })

	out := rawHTTP(t, h.httpAddr, "GET / HTTP/1.1\r\nHost: "+hostFor(h, "one")+"\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(out)), nil)
	if err != nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("second concurrent request: %v %v\n%.120q", resp, err, out)
	}
	if tn.active.Load() != 1 {
		t.Fatalf("refused request leaked a stream slot: active=%d", tn.active.Load())
	}
	// The limit is per tunnel: another tunnel is unaffected.
	if out := rawHTTP(t, h.httpAddr, "GET / HTTP/1.1\r\nHost: "+hostFor(h, "other")+"\r\nConnection: close\r\n\r\n"); !strings.HasPrefix(out, "HTTP/1.1 200 ") {
		t.Fatalf("a different tunnel was limited: %.80q", out)
	}

	release <- struct{}{} // let the hung request finish
	_ = first.SetReadDeadline(time.Now().Add(5 * time.Second))
	if r, err := http.ReadResponse(bufio.NewReader(first), nil); err != nil || r.StatusCode != 200 {
		t.Fatalf("held request: %v %v", r, err)
	}
	// A keep-alive connection keeps its stream until it is closed (or idles out).
	first.Close()
	testutil.Eventually(t, 3*time.Second, "stream released", func() bool { return tn.active.Load() == 0 })
	if out := rawHTTP(t, h.httpAddr, "GET /fast HTTP/1.1\r\nHost: "+hostFor(h, "one")+"\r\nConnection: close\r\n\r\n"); !strings.HasPrefix(out, "HTTP/1.1 200 ") {
		t.Fatalf("after the slot freed up: %.80q", out)
	}
}

func TestRelayMaxStreamsRawTCP(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t, func(s *server) { s.maxStreams = 1 })
	startTunnel(t, h, "db", modeTCP, testutil.TCPEchoServer(t))
	first, err := net.Dial("tcp", h.tcpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	_ = first.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = first.Write([]byte("hold"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(first, buf); err != nil {
		t.Fatal(err)
	}

	second, err := net.Dial("tcp", h.tcpAddr)
	if err != nil {
		t.Fatal(err)
	}
	_ = second.SetDeadline(time.Now().Add(5 * time.Second))
	if b, err := io.ReadAll(second); err != nil || len(b) != 0 {
		t.Fatalf("second TCP stream over the limit: %q %v, want clean close", b, err)
	}
	second.Close()

	first.Close()
	tn, _ := h.s.reg.get("db")
	testutil.Eventually(t, 3*time.Second, "stream released", func() bool { return tn.active.Load() == 0 })
	third, err := net.Dial("tcp", h.tcpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer third.Close()
	_ = third.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = third.Write([]byte("back"))
	if _, err := io.ReadFull(third, buf); err != nil || string(buf) != "back" {
		t.Fatalf("after the slot freed up: %q %v", buf, err)
	}
}

// ======================================================= deadlines (H2)

func TestRelayIdleKeepAliveConnectionIsClosed(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t, func(s *server) { s.idleTimeout = 300 * time.Millisecond })
	startTunnel(t, h, "idle", modeHTTP, backend(t, "idle").Listener.Addr().String())

	conn, err := net.Dial("tcp", h.httpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(conn)
	fmt.Fprintf(conn, "GET /a HTTP/1.1\r\nHost: %s\r\n\r\n", hostFor(h, "idle"))
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("first response: %v %v", resp, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)

	// A second request inside the idle window reuses the connection.
	time.Sleep(100 * time.Millisecond)
	fmt.Fprintf(conn, "GET /b HTTP/1.1\r\nHost: %s\r\n\r\n", hostFor(h, "idle"))
	resp, err = http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("keep-alive reuse inside the idle window: %v %v", resp, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)

	// Then nothing: the relay must hang up by itself.
	start := time.Now()
	if n, err := br.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Fatalf("expected the idle connection to be closed, got %d bytes / %v", n, err)
	} else if isTimeout(err) {
		t.Fatal("idle keep-alive connection was never closed (no idle deadline)")
	}
	if d := time.Since(start); d < 150*time.Millisecond || d > 3*time.Second {
		t.Fatalf("idle connection closed after %v, want ~300ms", d)
	}
}

func TestRelayIdleDeadlineSparesDownloadsUploadsAndWebSockets(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t, func(s *server) { s.idleTimeout = 300 * time.Millisecond; s.respTimeout = 300 * time.Millisecond })
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/download": // 12 chunks over 1.2s: the client sends nothing meanwhile
			fl := w.(http.Flusher)
			for i := 0; i < 12; i++ {
				fmt.Fprintf(w, "part%02d;", i)
				fl.Flush()
				time.Sleep(100 * time.Millisecond)
			}
		case "/upload":
			b, _ := io.ReadAll(r.Body)
			fmt.Fprintf(w, "got %d bytes", len(b))
		}
	}))
	defer be.Close()
	startTunnel(t, h, "big", modeHTTP, be.Listener.Addr().String())
	host := hostFor(h, "big")

	t.Run("download longer than the idle timeout", func(t *testing.T) {
		conn, _ := net.Dial("tcp", h.httpAddr)
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(conn, "GET /download HTTP/1.1\r\nHost: %s\r\n\r\n", host)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(resp.Body)
		if err != nil || !strings.HasSuffix(string(b), "part11;") || strings.Count(string(b), "part") != 12 {
			t.Fatalf("download cut short: %d bytes, err=%v, %q", len(b), err, b)
		}
	})
	t.Run("upload that trickles for longer than the idle timeout", func(t *testing.T) {
		conn, _ := net.Dial("tcp", h.httpAddr)
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		const parts = 8
		fmt.Fprintf(conn, "POST /upload HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n", host, parts*1000)
		for i := 0; i < parts; i++ {
			if _, err := conn.Write(bytes.Repeat([]byte{'u'}, 1000)); err != nil {
				t.Fatalf("upload cut after %d parts: %v", i, err)
			}
			time.Sleep(100 * time.Millisecond) // 800ms total > idle 300ms
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := io.ReadAll(resp.Body); string(b) != fmt.Sprintf("got %d bytes", parts*1000) {
			t.Fatalf("upload answered %q", b)
		}
	})
}

// ===================================================== -exit-on-stdin-eof

func TestWatchStdinFiresOnEOFOnly(t *testing.T) {
	pr, pw := io.Pipe()
	fired := make(chan struct{})
	watchStdin(pr, func() { close(fired) })
	_, _ = pw.Write([]byte("data on stdin is ignored\n"))
	select {
	case <-fired:
		t.Fatal("shutdown triggered by data on stdin")
	case <-time.After(150 * time.Millisecond):
	}
	pw.Close()
	select {
	case <-fired:
	case <-time.After(2 * time.Second):
		t.Fatal("EOF on stdin did not trigger shutdown")
	}

	// A broken pipe counts as the parent being gone too.
	pr2, pw2 := io.Pipe()
	fired2 := make(chan struct{})
	watchStdin(pr2, func() { close(fired2) })
	pw2.CloseWithError(io.ErrClosedPipe)
	select {
	case <-fired2:
	case <-time.After(2 * time.Second):
		t.Fatal("read error on stdin did not trigger shutdown")
	}
}

// ------------------------------------------------- real relay process tests

func buildRelayBinary(t *testing.T) string {
	t.Helper()
	goTool, err := exec.LookPath("go")
	if err != nil && os.Getenv("GOROOT") != "" {
		goTool, err = exec.LookPath(filepath.Join(os.Getenv("GOROOT"), "bin", "go"))
	}
	if err != nil {
		t.Skipf("go toolchain not found: %v", err)
	}
	name := "relay"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	bin := filepath.Join(t.TempDir(), name)
	if out, err := exec.Command(goTool, "build", "-o", bin, "snaptunnel/cmd/relay").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

type relayProcess struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	lines  chan string
	exited chan struct{}
	waitEr error
	mu     sync.Mutex
	all    []string
}

func startRelayBinary(t *testing.T, bin string, env []string, args ...string) *relayProcess {
	t.Helper()
	p := &relayProcess{lines: make(chan string, 256), exited: make(chan struct{})}
	p.cmd = exec.Command(bin, args...)
	p.cmd.Env = append(os.Environ(), env...)
	var err error
	if p.stdin, err = p.cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	pr, pw, _ := os.Pipe()
	p.cmd.Stdout, p.cmd.Stderr = pw, pw
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pw.Close()
	go func() {
		sc := bufio.NewScanner(pr)
		for sc.Scan() {
			p.mu.Lock()
			p.all = append(p.all, sc.Text())
			p.mu.Unlock()
			select {
			case p.lines <- sc.Text():
			default:
			}
		}
		p.waitEr = p.cmd.Wait()
		close(p.exited)
	}()
	t.Cleanup(func() {
		_ = p.stdin.Close()
		select {
		case <-p.exited:
		case <-time.After(3 * time.Second):
			_ = p.cmd.Process.Kill()
			<-p.exited
		}
		if t.Failed() {
			t.Logf("relay output:\n%s", strings.Join(p.output(), "\n"))
		}
	})
	return p
}

func (p *relayProcess) output() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.all...)
}

func (p *relayProcess) waitLine(t *testing.T, prefix string, d time.Duration) string {
	t.Helper()
	timeout := time.After(d)
	for {
		select {
		case l := <-p.lines:
			if strings.HasPrefix(l, prefix) {
				return l
			}
		case <-p.exited:
			t.Fatalf("relay exited while waiting for %q (err=%v)", prefix, p.waitEr)
		case <-timeout:
			t.Fatalf("no line with prefix %q within %v", prefix, d)
		}
	}
}

var readyRE = regexp.MustCompile(`^READY control=(\S+) http=(\S+) tcp=(\S+) fp=([0-9a-f]{64})$`)

func localArgs(extra ...string) []string {
	return append([]string{"-tunnel-addr", "127.0.0.1:0", "-http-addr", "127.0.0.1:0", "-tcp-addr", "127.0.0.1:0"}, extra...)
}

func TestRelayBinaryReadyLineAndTokenSources(t *testing.T) {
	bin := buildRelayBinary(t)
	tokenRE := regexp.MustCompile(`auth token : (\S+)`)

	tokenOf := func(t *testing.T, p *relayProcess) string {
		t.Helper()
		line := p.waitLine(t, "  auth token", 5*time.Second)
		m := tokenRE.FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("no token in %q", line)
		}
		return m[1]
	}

	t.Run("auto-generated token and READY line", func(t *testing.T) {
		p := startRelayBinary(t, bin, []string{"MYTUNNEL_TOKEN="}, localArgs()...)
		ready := p.waitLine(t, "READY", 10*time.Second)
		m := readyRE.FindStringSubmatch(ready)
		if m == nil {
			t.Fatalf("READY line not parseable: %q", ready)
		}
		tok := tokenOf(t, p)
		if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(tok) {
			t.Fatalf("generated token %q is not 32 hex chars", tok)
		}
		if strings.Contains(ready, tok) {
			t.Fatal("the token leaked into the READY line")
		}
		p.waitLine(t, "  snaptunnel -relay", 5*time.Second) // banner is printed after READY
		out := strings.Join(p.output(), "\n")
		if n := strings.Count(out, "READY "); n != 1 {
			t.Fatalf("%d READY lines, want exactly 1", n)
		}
		if !strings.Contains(out, "snaptunnel -relay") || !strings.Contains(out, "-cert-fp "+m[4]) || !strings.Contains(out, "-token "+tok) {
			t.Fatalf("no usable example command in the banner:\n%s", out)
		}

		// The advertised credentials really work against the advertised address.
		conn, err := tls.Dial("tcp", m[1], &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if sum := sha256.Sum256(conn.ConnectionState().PeerCertificates[0].Raw); hex.EncodeToString(sum[:]) != m[4] {
			t.Fatal("READY fingerprint does not match the served certificate")
		}
		_, _ = fmt.Fprintf(conn, `{"subdomain":"proc","mode":"http","token":%q}`+"\n", tok)
		line, err := readLine(conn, 4096)
		if err != nil || !strings.Contains(string(line), `"ok":true`) {
			t.Fatalf("registration with the printed token: %q %v", line, err)
		}
	})

	t.Run("two runs generate different tokens", func(t *testing.T) {
		a := startRelayBinary(t, bin, []string{"MYTUNNEL_TOKEN="}, localArgs()...)
		b := startRelayBinary(t, bin, []string{"MYTUNNEL_TOKEN="}, localArgs()...)
		if ta, tb := tokenOf(t, a), tokenOf(t, b); ta == tb {
			t.Fatalf("both runs generated %s", ta)
		}
	})

	t.Run("env var is the fallback", func(t *testing.T) {
		p := startRelayBinary(t, bin, []string{"MYTUNNEL_TOKEN=from-the-environment"}, localArgs()...)
		if got := tokenOf(t, p); got != "from-the-environment" {
			t.Fatalf("token %q", got)
		}
	})

	t.Run("flag wins over env", func(t *testing.T) {
		p := startRelayBinary(t, bin, []string{"MYTUNNEL_TOKEN=from-the-environment"}, localArgs("-token", "from-the-flag")...)
		if got := tokenOf(t, p); got != "from-the-flag" {
			t.Fatalf("token %q", got)
		}
	})

	t.Run("persistent certificate keeps its fingerprint across restarts", func(t *testing.T) {
		certFile, keyFile, der := writeCertPair(t)
		want := sha256.Sum256(der)
		for i := 0; i < 2; i++ {
			p := startRelayBinary(t, bin, nil, localArgs("-token", "x", "-cert-file", certFile, "-key-file", keyFile)...)
			m := readyRE.FindStringSubmatch(p.waitLine(t, "READY", 10*time.Second))
			if m == nil || m[4] != hex.EncodeToString(want[:]) {
				t.Fatalf("run %d: READY %v, want fp %x", i, m, want)
			}
		}
	})

	t.Run("bad certificate flags fail fast", func(t *testing.T) {
		certFile, _, _ := writeCertPair(t)
		p := startRelayBinary(t, bin, nil, localArgs("-token", "x", "-cert-file", certFile)...)
		select {
		case <-p.exited:
			if p.cmd.ProcessState.ExitCode() == 0 {
				t.Fatal("exit code 0 for a half-configured certificate")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("relay kept running with -cert-file but no -key-file")
		}
	})

	t.Run("-allow-unauthenticated", func(t *testing.T) {
		p := startRelayBinary(t, bin, []string{"MYTUNNEL_TOKEN="}, localArgs("-allow-unauthenticated")...)
		m := readyRE.FindStringSubmatch(p.waitLine(t, "READY", 10*time.Second))
		conn, err := tls.Dial("tcp", m[1], &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, `{"subdomain":"open","mode":"http"}`+"\n")
		if line, err := readLine(conn, 4096); err != nil || !strings.Contains(string(line), `"ok":true`) {
			t.Fatalf("%q %v", line, err)
		}
	})
}

func TestRelayBinaryExitOnStdinEOF(t *testing.T) {
	bin := buildRelayBinary(t)

	t.Run("flag set: closing stdin shuts the relay down cleanly", func(t *testing.T) {
		p := startRelayBinary(t, bin, nil, localArgs("-token", "t", "-exit-on-stdin-eof")...)
		m := readyRE.FindStringSubmatch(p.waitLine(t, "READY", 10*time.Second))
		time.Sleep(300 * time.Millisecond)
		select {
		case <-p.exited:
			t.Fatal("relay exited before stdin was closed")
		default:
		}
		start := time.Now()
		p.stdin.Close()
		select {
		case <-p.exited:
		case <-time.After(8 * time.Second):
			t.Fatal("relay still running after stdin EOF")
		}
		if code := p.cmd.ProcessState.ExitCode(); code != 0 {
			t.Fatalf("exit code %d, want a clean 0 (output: %v)", code, p.output())
		}
		if d := time.Since(start); d > 6*time.Second {
			t.Fatalf("shutdown took %v", d)
		}
		out := strings.Join(p.output(), "\n")
		if !strings.Contains(out, "shutdown complete") {
			t.Fatalf("no graceful shutdown in the log:\n%s", out)
		}
		if c, err := net.DialTimeout("tcp", m[1], 500*time.Millisecond); err == nil {
			c.Close()
			t.Fatal("control port still accepting after exit")
		}
	})

	t.Run("flag not set: stdin EOF is ignored", func(t *testing.T) {
		p := startRelayBinary(t, bin, nil, localArgs("-token", "t")...)
		p.waitLine(t, "READY", 10*time.Second)
		p.stdin.Close()
		select {
		case <-p.exited:
			t.Fatal("relay exited on stdin EOF without -exit-on-stdin-eof")
		case <-time.After(700 * time.Millisecond):
		}
	})

	t.Run("open tunnels are torn down with the relay", func(t *testing.T) {
		p := startRelayBinary(t, bin, nil, localArgs("-token", "t", "-exit-on-stdin-eof")...)
		m := readyRE.FindStringSubmatch(p.waitLine(t, "READY", 10*time.Second))
		conn, err := tls.Dial("tcp", m[1], &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, `{"subdomain":"x","mode":"http","token":"t"}`+"\n")
		if line, _ := readLine(conn, 4096); !strings.Contains(string(line), `"ok":true`) {
			t.Fatalf("registration: %q", line)
		}
		p.stdin.Close()
		_ = conn.SetReadDeadline(time.Now().Add(8 * time.Second))
		if _, err := io.ReadAll(conn); err != nil && !isClosedErr(err) {
			t.Fatalf("tunnel connection not closed at shutdown: %v", err)
		}
		select {
		case <-p.exited:
		case <-time.After(8 * time.Second):
			t.Fatal("relay did not exit")
		}
	})
}
