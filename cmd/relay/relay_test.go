package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"snaptunnel/internal/testutil"
	"snaptunnel/protocol"
)

var relayLeakPatterns = []string{
	"protocol.(*Session)", "protocol.(*Stream)",
	"main.(*server)", "main.bridge", "main.copyBuf",
}

// ------------------------------------------------------------- relay harness

// testToken is the registration token every harness relay requires.
const testToken = "0123456789abcdef0123456789abcdef"

type relayHarness struct {
	s          *server
	tunnelAddr string
	httpAddr   string
	tcpAddr    string
	fp         string // SHA-256 fingerprint of the relay's certificate
}

// startRelay starts an authenticated relay with no limits; configure tweaks
// the server before it starts serving.
func startRelay(t *testing.T, configure ...func(*server)) *relayHarness {
	t.Helper()
	listen := func() net.Listener {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return ln
	}
	rawTunnel, httpLn, tcpLn := listen(), listen(), listen()
	cert, err := selfSignedCert()
	if err != nil {
		t.Fatal(err)
	}
	tunnelLn := tls.NewListener(rawTunnel, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	s := &server{
		log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		reg:      newRegistry(),
		httpPort: portOf(httpLn),
		tcpPort:  portOf(tcpLn),
		conns:    make(map[net.Conn]struct{}),
		token:    testToken,
	}
	for _, f := range configure {
		f(s)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.wg.Add(3)
	go s.serve(ctx, "tunnel", tunnelLn, s.handleTunnel)
	go s.serve(ctx, "http", httpLn, s.handleHTTP)
	go s.serve(ctx, "tcp", tcpLn, s.handleTCP)
	t.Cleanup(func() {
		cancel()
		tunnelLn.Close()
		httpLn.Close()
		tcpLn.Close()
		s.closeAll()
		done := make(chan struct{})
		go func() { s.wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("relay did not shut down within 5s")
		}
	})
	return &relayHarness{s: s, tunnelAddr: rawTunnel.Addr().String(), httpAddr: httpLn.Addr().String(), tcpAddr: tcpLn.Addr().String(),
		fp: certFingerprint(cert)}
}

// ----------------------------------------------------- minimal tunnel client

// tunnelClient mimics snaptunnel.exe at the protocol level: it registers and
// forwards every relay-opened stream to `target` with TCP half-close semantics.
type tunnelClient struct {
	sess *protocol.Session
	resp registerResponse
	wg   sync.WaitGroup
}

func register(t *testing.T, addr, sub, mode string) (*tls.Conn, registerResponse) {
	t.Helper()
	return registerWith(t, addr, registerRequest{Subdomain: sub, Mode: mode, Token: testToken})
}

func registerWith(t *testing.T, addr string, req registerRequest) (*tls.Conn, registerResponse) {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	if v := conn.ConnectionState().Version; v != tls.VersionTLS13 {
		t.Fatalf("tunnel leg negotiated TLS version %#x, want 1.3", v)
	}
	b, _ := json.Marshal(req)
	if _, err := conn.Write(append(b, '\n')); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := readLine(conn, 4096)
	if err != nil {
		conn.Close()
		t.Fatalf("read registration reply: %v", err)
	}
	_ = conn.SetReadDeadline(time.Time{})
	var resp registerResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		t.Fatalf("reply %q: %v", line, err)
	}
	return conn, resp
}

func startTunnel(t *testing.T, h *relayHarness, sub, mode, target string) *tunnelClient {
	t.Helper()
	return startTunnelWith(t, h, registerRequest{Subdomain: sub, Mode: mode, Token: testToken}, target)
}

func startTunnelWith(t *testing.T, h *relayHarness, rq registerRequest, target string) *tunnelClient {
	t.Helper()
	sub := rq.Subdomain
	conn, resp := registerWith(t, h.tunnelAddr, rq)
	if !resp.OK {
		conn.Close()
		t.Fatalf("registration of %q refused: %s", sub, resp.Error)
	}
	tc := &tunnelClient{resp: resp, sess: protocol.NewSession(conn, protocol.Config{PingInterval: time.Second})}
	tc.wg.Add(1)
	go func() {
		defer tc.wg.Done()
		for {
			st, err := tc.sess.Accept()
			if err != nil {
				return
			}
			tc.wg.Add(1)
			go func() {
				defer tc.wg.Done()
				defer st.Close()
				local, err := net.Dial("tcp", target)
				if err != nil {
					return // closing the stream makes the relay answer 502
				}
				defer local.Close()
				done := make(chan struct{})
				go func() {
					_, _ = io.Copy(local, st)
					if st.PeerClosed() {
						local.Close()
					} else {
						_ = local.(*net.TCPConn).CloseWrite()
					}
					close(done)
				}()
				_, _ = io.Copy(st, local)
				_ = st.CloseWrite()
				<-done
			}()
		}
	}()
	// Registration completes before the session is published; wait for it.
	testutil.Eventually(t, 2*time.Second, "tunnel "+sub+" active", func() bool {
		tn, ok := h.s.reg.get(sub)
		return ok && tn.session() != nil
	})
	t.Cleanup(tc.close)
	return tc
}

func (tc *tunnelClient) close() {
	tc.sess.Close()
	tc.wg.Wait()
}

// ------------------------------------------------------------- HTTP helpers

func backend(t *testing.T, name string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Backend", name)
		fmt.Fprintf(w, "%s|%s|%s|%s|%s", name, r.Method, r.URL.RequestURI(), r.Host, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func hostFor(h *relayHarness, sub string) string {
	_, port, _ := net.SplitHostPort(h.httpAddr)
	return sub + ".127.0.0.1.nip.io:" + port
}

func newClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{Proxy: nil, DisableCompression: true},
		Timeout:   10 * time.Second,
	}
}

func doReq(t *testing.T, c *http.Client, h *relayHarness, method, host, path, body string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+h.httpAddr+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s (Host %s): %v", method, path, host, err)
	}
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, string(b)
}

// rawHTTP sends raw bytes to the HTTP edge and returns everything the relay
// sends back until it closes the connection.
func rawHTTP(t *testing.T, addr, raw string) string {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, raw); err != nil {
		t.Fatal(err)
	}
	_ = c.(*net.TCPConn).CloseWrite()
	b, _ := io.ReadAll(c)
	return string(b)
}

// ======================================================================= tests

func TestRelayHTTPProxyEndToEnd(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t)
	be := backend(t, "demo")
	tc := startTunnel(t, h, "demo", modeHTTP, be.Listener.Addr().String())
	if tc.resp.HTTPPort != h.s.httpPort || tc.resp.TCPPort != h.s.tcpPort || tc.resp.Subdomain != "demo" || tc.resp.Mode != modeHTTP {
		t.Fatalf("registration reply %+v", tc.resp)
	}

	c := newClient()
	defer c.CloseIdleConnections()
	resp, body := doReq(t, c, h, "GET", hostFor(h, "demo"), "/hello?x=1&y=two", "")
	if resp.StatusCode != 200 || resp.Header.Get("X-Backend") != "demo" {
		t.Fatalf("status %d headers %v", resp.StatusCode, resp.Header)
	}
	if want := "demo|GET|/hello?x=1&y=two|" + hostFor(h, "demo") + "|"; body != want {
		t.Fatalf("body %q, want %q (Host header must be preserved)", body, want)
	}
	resp, body = doReq(t, c, h, "POST", hostFor(h, "demo"), "/submit", strings.Repeat("p", 300_000))
	if resp.StatusCode != 200 || body != "demo|POST|/submit|"+hostFor(h, "demo")+"|"+strings.Repeat("p", 300_000) {
		t.Fatalf("POST status %d body len %d", resp.StatusCode, len(body))
	}
}

func TestRelayConcurrentRequests(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t)
	be := backend(t, "busy")
	startTunnel(t, h, "busy", modeHTTP, be.Listener.Addr().String())
	c := newClient()
	defer c.CloseIdleConnections()
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req, _ := http.NewRequest("GET", fmt.Sprintf("http://%s/r/%d", h.httpAddr, i), nil)
			req.Host = hostFor(h, "busy")
			resp, err := c.Do(req)
			if err != nil {
				errs <- err.Error()
				return
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if !strings.Contains(string(b), fmt.Sprintf("|/r/%d|", i)) {
				errs <- fmt.Sprintf("request %d got %q", i, b)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}

func TestRelayHostHeaderRouting(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t)
	startTunnel(t, h, "alpha", modeHTTP, backend(t, "alpha").Listener.Addr().String())
	startTunnel(t, h, "beta", modeHTTP, backend(t, "beta").Listener.Addr().String())
	_, port, _ := net.SplitHostPort(h.httpAddr)

	cases := map[string]string{
		"alpha.127.0.0.1.nip.io:" + port: "alpha",
		"beta.127.0.0.1.nip.io:" + port:  "beta",
		"ALPHA.Example.COM":              "alpha", // case-insensitive
		"beta.example.com.":              "beta",  // trailing dot (FQDN)
		"alpha":                          "alpha", // single label
		"beta.10.0.0.1.nip.io":           "beta",
	}
	for host, want := range cases {
		c := newClient() // fresh connection per host
		resp, body := doReq(t, c, h, "GET", host, "/", "")
		c.CloseIdleConnections()
		if resp.StatusCode != 200 || !strings.HasPrefix(body, want+"|") {
			t.Errorf("Host %q routed to %q (status %d), want %q", host, body, resp.StatusCode, want)
		}
	}
}

// A single keep-alive connection that carries requests for different Hosts
// (reverse proxies, connection-coalescing clients, curl --next ...) must route
// EACH request by its own Host header. Sending beta's request to alpha's
// laptop would leak traffic between tunnels.
func TestRelayKeepAliveConnectionWithMixedHosts(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t)
	startTunnel(t, h, "alpha", modeHTTP, backend(t, "alpha").Listener.Addr().String())
	startTunnel(t, h, "beta", modeHTTP, backend(t, "beta").Listener.Addr().String())

	tr := &http.Transport{Proxy: nil, MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1}
	c := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	defer tr.CloseIdleConnections()

	order := []string{"alpha", "beta", "beta", "alpha", "beta", "alpha", "alpha"}
	for i, sub := range order {
		method, body := "GET", ""
		if i%2 == 1 {
			method, body = "POST", strings.Repeat(sub, 1000) // bodies must be framed exactly
		}
		req, _ := http.NewRequest(method, "http://"+h.httpAddr+"/req"+strconv.Itoa(i), strings.NewReader(body))
		req.Host = hostFor(h, sub)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("request %d (%s): %v", i, sub, err)
		}
		got, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		want := fmt.Sprintf("%s|%s|/req%d|%s|%s", sub, method, i, hostFor(h, sub), body)
		if string(got) != want {
			t.Fatalf("request %d for %q answered by the wrong tunnel:\n got %.80q\nwant %.80q", i, sub, got, want)
		}
	}
}

func TestRelayPipelinedRequestsAcrossTunnels(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t)
	startTunnel(t, h, "alpha", modeHTTP, backend(t, "alpha").Listener.Addr().String())
	startTunnel(t, h, "beta", modeHTTP, backend(t, "beta").Listener.Addr().String())

	raw := "" +
		"GET /1 HTTP/1.1\r\nHost: alpha.x\r\n\r\n" +
		"POST /2 HTTP/1.1\r\nHost: alpha.x\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: t\r\n\r\n" +
		"POST /3 HTTP/1.1\r\nHost: beta.x\r\nContent-Length: 4\r\n\r\nbody" +
		"GET /4 HTTP/1.1\r\nHost: alpha.x\r\nConnection: close\r\n\r\n"
	out := rawHTTP(t, h.httpAddr, raw)
	br := bufio.NewReader(strings.NewReader(out))
	want := []string{
		"alpha|GET|/1|alpha.x|",
		"alpha|POST|/2|alpha.x|hello world",
		"beta|POST|/3|beta.x|body",
		"alpha|GET|/4|alpha.x|",
	}
	for i, w := range want {
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("response %d: %v\nfull output:\n%s", i, err, out)
		}
		b, _ := io.ReadAll(resp.Body)
		if string(b) != w {
			t.Fatalf("response %d = %q, want %q", i, b, w)
		}
	}
}

func TestRelayDuplicateSubdomainRejected(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t)
	tc := startTunnel(t, h, "taken", modeHTTP, testutil.ClosedPort(t))

	for _, variant := range []string{"taken", "TAKEN", "  taken  "} {
		conn, resp := register(t, h.tunnelAddr, variant, modeTCP)
		conn.Close()
		if resp.OK || !strings.Contains(resp.Error, "already in use") {
			t.Fatalf("duplicate %q accepted or wrong error: %+v", variant, resp)
		}
	}
	if h.s.reg.count() != 1 {
		t.Fatalf("registry has %d tunnels, want 1", h.s.reg.count())
	}
	// Once the owner disconnects, the name becomes free again.
	tc.close()
	testutil.Eventually(t, 3*time.Second, "name released", func() bool { _, ok := h.s.reg.get("taken"); return !ok })
	tc2 := startTunnel(t, h, "taken", modeHTTP, testutil.ClosedPort(t))
	tc2.close()
}

func TestRelayConcurrentRegistrationRace(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t)
	const n = 20
	var wg sync.WaitGroup
	var mu sync.Mutex
	var winners int
	var conns []net.Conn
	var sessions []*protocol.Session
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Distinct clients (distinct ids) whose winner is a LIVE tunnel: a
			// loser's PING probe is answered, so it must be refused, not
			// treated as a ghost to evict.
			conn, resp := registerWith(t, h.tunnelAddr, registerRequest{
				Subdomain: "race", Mode: modeHTTP, Token: testToken, ClientID: fmt.Sprintf("client-%d", i)})
			mu.Lock()
			defer mu.Unlock()
			conns = append(conns, conn)
			if resp.OK {
				winners++
				sessions = append(sessions, protocol.NewSession(conn, protocol.Config{}))
			}
		}()
	}
	wg.Wait()
	for _, sess := range sessions {
		sess.Close()
	}
	for _, c := range conns {
		c.Close()
	}
	if winners != 1 {
		t.Fatalf("%d clients registered the same subdomain, want exactly 1", winners)
	}
}

func TestRelayRegistrationValidation(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t)
	cases := []struct{ sub, mode, wantErr string }{
		{"-bad", "http", "invalid subdomain"},
		{"bad-", "http", "invalid subdomain"},
		{"under_score", "http", "invalid subdomain"},
		{"", "http", "invalid subdomain"},
		{strings.Repeat("a", 33), "http", "invalid subdomain"},
		{"ok", "udp", "mode must be"},
	}
	for _, c := range cases {
		conn, resp := register(t, h.tunnelAddr, c.sub, c.mode)
		conn.Close()
		if resp.OK || !strings.Contains(resp.Error, c.wantErr) {
			t.Errorf("register(%q,%q) = %+v, want error containing %q", c.sub, c.mode, resp, c.wantErr)
		}
	}
	// Boundary: 32 chars is fine; empty mode defaults to http.
	tc := startTunnel(t, h, strings.Repeat("a", 32), "", testutil.ClosedPort(t))
	if tc.resp.Mode != modeHTTP {
		t.Fatalf("default mode = %q", tc.resp.Mode)
	}

	// Malformed JSON.
	conn, err := tls.Dial("tcp", h.tunnelAddr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("{not json\n"))
	line, _ := readLine(conn, 4096)
	if !strings.Contains(string(line), "malformed registration") {
		t.Fatalf("malformed JSON reply %q", line)
	}

	// Plain TCP (no TLS) and over-long lines must be dropped without panics.
	pc, _ := net.Dial("tcp", h.tunnelAddr)
	_, _ = pc.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.ReadAll(pc)
	pc.Close()
	lc, _ := tls.Dial("tcp", h.tunnelAddr, &tls.Config{InsecureSkipVerify: true})
	_, _ = lc.Write(bytes.Repeat([]byte("x"), 5000))
	_ = lc.SetReadDeadline(time.Now().Add(3 * time.Second))
	if b, _ := io.ReadAll(lc); len(b) != 0 {
		t.Fatalf("over-long registration line got a reply: %q", b)
	}
	lc.Close()
}

func TestRelayOfflineAndBadHosts502(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t)
	startTunnel(t, h, "tcponly", modeTCP, testutil.TCPEchoServer(t))
	c := newClient()
	defer c.CloseIdleConnections()
	cases := map[string]string{
		hostFor(h, "ghost"):   "is offline",
		hostFor(h, "tcponly"): "is offline", // TCP tunnels are not reachable over the HTTP edge
		"127.0.0.1:8080":      "No tunnel name",
		"[::1]:8080":          "No tunnel name",
	}
	for host, want := range cases {
		resp, body := doReq(t, c, h, "GET", host, "/", "")
		if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, want) {
			t.Errorf("Host %q: status %d, body lacks %q", host, resp.StatusCode, want)
		}
		if resp.Header.Get("Content-Type") != "text/html; charset=utf-8" || !resp.Close {
			t.Errorf("Host %q: error page headers %v close=%v", host, resp.Header, resp.Close)
		}
	}
	// The subdomain is HTML-escaped in the error page.
	out := rawHTTP(t, h.httpAddr, "GET / HTTP/1.1\r\nHost: <script>x.example\r\n\r\n")
	if strings.Contains(out, "<script>") {
		t.Fatal("unescaped Host reflected in the error page (XSS)")
	}
}

func TestRelayLocalServiceDown502(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t)
	startTunnel(t, h, "down", modeHTTP, testutil.ClosedPort(t))
	c := newClient()
	defer c.CloseIdleConnections()
	resp, body := doReq(t, c, h, "GET", hostFor(h, "down"), "/", "")
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "did not respond") {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
}

func TestRelayMalformedRequests(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t)
	huge := "GET / HTTP/1.1\r\nHost: a\r\nX-Big: " + strings.Repeat("b", maxHeadBytes) + "\r\n\r\n"
	if out := rawHTTP(t, h.httpAddr, huge); !strings.HasPrefix(out, "HTTP/1.1 431 ") {
		t.Fatalf("oversized head: %.60q", out)
	}
	if out := rawHTTP(t, h.httpAddr, "NOT HTTP AT ALL\r\n\r\n"); !strings.HasPrefix(out, "HTTP/1.1 400 ") {
		t.Fatalf("garbage request: %.60q", out)
	}
	if out := rawHTTP(t, h.httpAddr, "GET / HTTP/1.1\r\nHost: a"); !strings.HasPrefix(out, "HTTP/1.1 400 ") {
		t.Fatalf("truncated head: %.60q", out)
	}
	if out := rawHTTP(t, h.httpAddr, ""); out != "" {
		t.Fatalf("empty connection got %q", out)
	}
}

func TestRelayChunkedStreamingResponse(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t)
	release := make(chan struct{})
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fl := w.(http.Flusher)
		io.WriteString(w, "first-chunk;")
		fl.Flush()
		select { // the relay must deliver chunk 1 BEFORE the handler finishes
		case <-release:
		case <-time.After(5 * time.Second):
		}
		for i := 0; i < 50; i++ {
			fmt.Fprintf(w, "chunk-%d;", i)
			fl.Flush()
		}
	}))
	defer be.Close()
	startTunnel(t, h, "stream", modeHTTP, be.Listener.Addr().String())

	c := newClient()
	defer c.CloseIdleConnections()
	req, _ := http.NewRequest("GET", "http://"+h.httpAddr+"/", nil)
	req.Host = hostFor(h, "stream")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if len(resp.TransferEncoding) != 1 || resp.TransferEncoding[0] != "chunked" {
		t.Fatalf("TransferEncoding = %v, want [chunked]", resp.TransferEncoding)
	}
	first := make([]byte, len("first-chunk;"))
	got := make(chan error, 1)
	go func() { _, err := io.ReadFull(resp.Body, first); got <- err }()
	select {
	case err := <-got:
		if err != nil || string(first) != "first-chunk;" {
			t.Fatalf("first chunk %q %v", first, err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("first chunk was buffered by the tunnel instead of streamed")
	}
	close(release)
	rest, err := io.ReadAll(resp.Body)
	if err != nil || !strings.HasSuffix(string(rest), "chunk-49;") {
		t.Fatalf("rest %q %v", rest, err)
	}
}

func TestRelayWebSocketUpgradeEcho(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t)
	be := httptest.NewServer(testutil.WSEchoHandler())
	defer be.Close()
	startTunnel(t, h, "ws", modeHTTP, be.Listener.Addr().String())

	conn, err := net.Dial("tcp", h.httpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	br, resp, err := testutil.WSDial(conn, hostFor(h, "ws"), "/socket")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
		t.Fatalf("101 headers %v", resp.Header)
	}
	for _, msg := range []string{"hello", strings.Repeat("x", 70_000), "über ✓"} {
		if err := testutil.WSWriteFrame(conn, 0x1, []byte(msg), true); err != nil {
			t.Fatal(err)
		}
		op, payload, err := testutil.WSReadFrame(br)
		if err != nil || op != 0x1 || string(payload) != msg {
			t.Fatalf("echo op=%d len=%d err=%v", op, len(payload), err)
		}
	}
	_ = testutil.WSWriteFrame(conn, 0x8, []byte{0x03, 0xE8}, true)
	if op, _, err := testutil.WSReadFrame(br); err != nil || op != 0x8 {
		t.Fatalf("close echo op=%d err=%v", op, err)
	}
}

func TestRelayRawTCPTunnel(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t)

	// No TCP tunnel yet: a polite message, then close.
	c0, _ := net.Dial("tcp", h.tcpAddr)
	_ = c0.SetDeadline(time.Now().Add(5 * time.Second))
	msg, _ := io.ReadAll(c0)
	c0.Close()
	if !strings.Contains(string(msg), "no active TCP tunnel") {
		t.Fatalf("got %q", msg)
	}

	startTunnel(t, h, "db", modeTCP, testutil.TCPEchoServer(t))
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, err := net.Dial("tcp", h.tcpAddr)
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			// Binary, non-HTTP payload: Layer 4 must be byte-transparent.
			payload := bytes.Repeat([]byte{0x00, 0xFF, byte(i), '\r', '\n'}, 50_000)
			go func() {
				_, _ = c.Write(payload)
				_ = c.(*net.TCPConn).CloseWrite() // half-close must propagate
			}()
			got, err := io.ReadAll(c)
			if err != nil || !bytes.Equal(got, payload) {
				t.Errorf("conn %d: echoed %d/%d bytes err=%v", i, len(got), len(payload), err)
			}
		}(i)
	}
	wg.Wait()
	tn, _ := h.s.reg.get("db")
	if tn.conns.Load() != 8 {
		t.Fatalf("conns counter = %d", tn.conns.Load())
	}
	testutil.Eventually(t, 2*time.Second, "active counter back to 0", func() bool { return tn.active.Load() == 0 })
}

func TestRelayTCPLocalServiceDown(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t)
	startTunnel(t, h, "nodb", modeTCP, testutil.ClosedPort(t))
	c, _ := net.Dial("tcp", h.tcpAddr)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if b, err := io.ReadAll(c); len(b) != 0 || err != nil {
		t.Fatalf("expected a clean close, got %q %v", b, err)
	}
}

func TestRelayTunnelDeathClosesPublicConnections(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t)
	hang := make(chan struct{})
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		select {
		case <-hang:
		case <-r.Context().Done():
		}
	}))
	defer be.Close()
	defer close(hang)
	tc := startTunnel(t, h, "dies", modeHTTP, be.Listener.Addr().String())

	conn, _ := net.Dial("tcp", h.httpAddr)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", hostFor(h, "dies"))
	br := bufio.NewReader(conn)
	if line, _ := br.ReadString('\n'); !strings.HasPrefix(line, "HTTP/1.1 200") {
		t.Fatalf("status line %q", line)
	}
	tc.sess.Close() // laptop vanishes mid-response
	_, err := io.Copy(io.Discard, br)
	if err != nil {
		t.Fatalf("public connection not closed cleanly: %v", err)
	}
	testutil.Eventually(t, 3*time.Second, "tunnel unregistered", func() bool { return h.s.reg.count() == 0 })
}

func TestRelayShutdownClosesEverything(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t)
	startTunnel(t, h, "x", modeTCP, testutil.TCPEchoServer(t))
	idle, _ := net.Dial("tcp", h.httpAddr) // idle public connection
	defer idle.Close()
	tcp, _ := net.Dial("tcp", h.tcpAddr) // open raw TCP session
	defer tcp.Close()
	_, _ = tcp.Write([]byte("hi"))
	buf := make([]byte, 2)
	_ = tcp.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(tcp, buf); err != nil {
		t.Fatal(err)
	}
	// t.Cleanup (startRelay) shuts down; CheckNoLeaks verifies every relay
	// goroutine has exited afterwards.
}

// ---------------------------------------------------------------- unit tests

func TestSubdomainFromHost(t *testing.T) {
	cases := map[string]string{
		"demo.1.2.3.4.nip.io:8080": "demo",
		"Demo.Example.com":         "demo",
		"demo.example.com.":        "demo",
		"demo":                     "demo",
		"demo:8080":                "demo",
		" demo.x ":                 "demo",
		"127.0.0.1":                "",
		"127.0.0.1:8080":           "",
		"[::1]:8080":               "",
		"::1":                      "",
		"":                         "",
		".leading.dot":             "", // empty leftmost label is not a tunnel name
	}
	for in, want := range cases {
		if got := subdomainFromHost(in); got != want {
			t.Errorf("subdomainFromHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestReadLine(t *testing.T) {
	if l, err := readLine(strings.NewReader("abc\r\nrest"), 10); err != nil || string(l) != "abc" {
		t.Fatalf("%q %v", l, err)
	}
	if _, err := readLine(strings.NewReader("abcdefghijkl\n"), 5); err == nil {
		t.Fatal("over-long line accepted")
	}
	if _, err := readLine(strings.NewReader("no newline"), 50); err != io.EOF {
		t.Fatalf("err = %v, want EOF", err)
	}
}

func TestRegistryFirstTCPPrefersOldest(t *testing.T) {
	r := newRegistry()
	mk := func(name, mode string, age time.Duration) *tunnel {
		tn := &tunnel{name: name, mode: mode, since: time.Now().Add(-age)}
		tn.sess.Store(&protocol.Session{})
		_ = r.add(tn)
		return tn
	}
	mk("h", modeHTTP, time.Hour)
	mk("young", modeTCP, time.Minute)
	old := mk("old", modeTCP, 10*time.Minute)
	pending := &tunnel{name: "pending", mode: modeTCP, since: time.Now().Add(-time.Hour)} // no session yet
	_ = r.add(pending)
	if got := r.firstTCP(); got != old {
		t.Fatalf("firstTCP = %v, want %q", got, "old")
	}
	r.remove(&tunnel{name: "old"}) // a stale pointer must not remove the live entry
	if _, ok := r.get("old"); !ok {
		t.Fatal("remove deleted a tunnel it does not own")
	}
	r.remove(old)
	if r.firstTCP().name != "young" {
		t.Fatal("firstTCP did not fall back to the next oldest")
	}
}

func TestSelfSignedCert(t *testing.T) {
	cert, err := selfSignedCert()
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.Certificate) != 1 || cert.PrivateKey == nil {
		t.Fatal("incomplete certificate")
	}
}

// The relay answers "ok" to the client a moment before it publishes the
// session. Traffic arriving in that window must wait for the registration to
// finish rather than get a spurious "tunnel offline" 502.
func TestRelayTrafficDuringRegistrationWindow(t *testing.T) {
	testutil.CheckNoLeaks(t, relayLeakPatterns...)
	h := startRelay(t)
	httpBE := backend(t, "late")
	tcpBE := testutil.TCPEchoServer(t)

	// publish wires a pending tunnel to a protocol-level fake client after delay.
	publish := func(tn *tunnel, target string, delay time.Duration) {
		time.Sleep(delay)
		a, b := net.Pipe()
		relaySide := protocol.NewSession(a, protocol.Config{Server: true, DisallowInbound: true})
		clientSide := protocol.NewSession(b, protocol.Config{})
		t.Cleanup(func() { relaySide.Close(); clientSide.Close() })
		go func() {
			for {
				st, err := clientSide.Accept()
				if err != nil {
					return
				}
				go func() {
					defer st.Close()
					local, err := net.Dial("tcp", target)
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
		tn.sess.Store(relaySide)
		tn.markReady()
	}

	t.Run("http", func(t *testing.T) {
		tn := newTunnel("late", modeHTTP, "test")
		if err := h.s.reg.add(tn); err != nil {
			t.Fatal(err)
		}
		defer h.s.reg.remove(tn)
		go publish(tn, httpBE.Listener.Addr().String(), 150*time.Millisecond)
		c := newClient()
		defer c.CloseIdleConnections()
		resp, body := doReq(t, c, h, "GET", hostFor(h, "late"), "/early", "")
		if resp.StatusCode != 200 || !strings.HasPrefix(body, "late|GET|/early|") {
			t.Fatalf("request in registration window: %d %.80q", resp.StatusCode, body)
		}
	})
	t.Run("tcp", func(t *testing.T) {
		tn := newTunnel("latetcp", modeTCP, "test")
		if err := h.s.reg.add(tn); err != nil {
			t.Fatal(err)
		}
		defer h.s.reg.remove(tn)
		go publish(tn, tcpBE, 150*time.Millisecond)
		c, err := net.Dial("tcp", h.tcpAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = c.Write([]byte("early bird"))
		_ = c.(*net.TCPConn).CloseWrite()
		if got, _ := io.ReadAll(c); string(got) != "early bird" {
			t.Fatalf("tcp in registration window got %q", got)
		}
	})
	t.Run("abandoned registration fails fast", func(t *testing.T) {
		tn := newTunnel("gave-up", modeHTTP, "test")
		_ = h.s.reg.add(tn)
		go func() { time.Sleep(50 * time.Millisecond); tn.markReady(); h.s.reg.remove(tn) }()
		start := time.Now()
		c := newClient()
		defer c.CloseIdleConnections()
		resp, _ := doReq(t, c, h, "GET", hostFor(h, "gave-up"), "/", "")
		if resp.StatusCode != 502 || time.Since(start) > registrationGrace {
			t.Fatalf("status %d after %v", resp.StatusCode, time.Since(start))
		}
	})
}
