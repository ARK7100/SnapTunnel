package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"snaptunnel/internal/testutil"
	"snaptunnel/protocol"
)

// testToken is the auth token every relay started by these tests requires.
const testToken = "feedfacefeedfacefeedfacefeedface"

var clientLeakPatterns = []string{
	"protocol.(*Session)", "protocol.(*Stream)",
	"main.(*Manager)", "main.(*Inspector)", "main.(*observer)",
	"main.bridge", "main.copyTap",
}

var quietLog = slog.New(slog.NewTextHandler(io.Discard, nil))

// =============================================================== fixtures

var (
	relayBinOnce sync.Once
	relayBinPath string
	relayBinErr  error
	relayBinDir  string
)

func TestMain(m *testing.M) {
	firstAttemptDelay = 50 * time.Millisecond // keep conflict-retry tests quick
	// No test may ever read or write the real <UserConfigDir>/{snaptunnel,mytunnel}/saved-relay.json.
	cfgDir, err := os.MkdirTemp("", "snaptunnel-cfg-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	savedRelayPathOverride = filepath.Join(cfgDir, configDirName, savedRelayFile)
	// Client binaries started by tests inherit this, so they never touch the real log file either.
	_ = os.Setenv(logEnv, filepath.Join(cfgDir, logFileName))
	code := m.Run()
	_ = os.RemoveAll(cfgDir)
	if relayBinDir != "" {
		_ = os.RemoveAll(relayBinDir)
	}
	os.Exit(code)
}

// relayBinary compiles the real cmd/relay once per test run, so the
// end-to-end tests exercise both production binaries talking over TLS.
func relayBinary(t *testing.T) string {
	t.Helper()
	relayBinOnce.Do(func() {
		goTool, err := exec.LookPath("go")
		if err != nil && os.Getenv("GOROOT") != "" {
			goTool, err = exec.LookPath(filepath.Join(os.Getenv("GOROOT"), "bin", "go"))
		}
		if err != nil {
			relayBinErr = fmt.Errorf("go toolchain not found: %w", err)
			return
		}
		relayBinDir, relayBinErr = os.MkdirTemp("", "snaptunnel-relay-*")
		if relayBinErr != nil {
			return
		}
		name := "relay"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		relayBinPath = filepath.Join(relayBinDir, name)
		cmd := exec.Command(goTool, "build", "-o", relayBinPath, "snaptunnel/cmd/relay")
		out, err := cmd.CombinedOutput()
		if err != nil {
			relayBinErr = fmt.Errorf("building relay: %v\n%s", err, out)
		}
	})
	if relayBinErr != nil {
		t.Fatalf("%v", relayBinErr)
	}
	return relayBinPath
}

type relayProc struct {
	cmd                           *exec.Cmd
	tunnelAddr, httpAddr, tcpAddr string
	fp                            string // SHA-256 of the relay's certificate (from READY)
	exited                        chan struct{}
	logMu                         sync.Mutex
	logs                          bytes.Buffer
}

func freePort(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// startRelayProc runs relay.exe on loopback. tunnelAddr may be "" for a
// random port.
func startRelayProc(t *testing.T, tunnelAddr string, extraArgs ...string) *relayProc {
	t.Helper()
	rp, err := tryStartRelayProc(t, tunnelAddr, extraArgs...)
	if err != nil {
		t.Fatal(err)
	}
	return rp
}

// startRelayProcRetry retries while the OS still holds a just-released port
// (Windows can keep a listening port busy for a moment after a kill).
func startRelayProcRetry(t *testing.T, tunnelAddr string, extraArgs ...string) *relayProc {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		rp, err := tryStartRelayProc(t, tunnelAddr, extraArgs...)
		if err == nil {
			return rp
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func tryStartRelayProc(t *testing.T, tunnelAddr string, extraArgs ...string) (*relayProc, error) {
	t.Helper()
	if tunnelAddr == "" {
		tunnelAddr = "127.0.0.1:0"
	}
	rp := &relayProc{exited: make(chan struct{})}
	args := append([]string{
		"-tunnel-addr", tunnelAddr, "-http-addr", "127.0.0.1:0", "-tcp-addr", "127.0.0.1:0",
		"-token", testToken, "-log-json", "-log-level", "debug"}, extraArgs...)
	rp.cmd = exec.Command(relayBinary(t), args...)
	stdout, err := rp.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	rp.cmd.Stderr = rp.cmd.Stdout
	if err := rp.cmd.Start(); err != nil {
		return nil, err
	}
	ready := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		sent := false
		for sc.Scan() {
			rp.logMu.Lock()
			rp.logs.Write(sc.Bytes())
			rp.logs.WriteByte('\n')
			rp.logMu.Unlock()
			if f, ok := parseReady(sc.Text()); ok && !sent {
				rp.tunnelAddr, rp.httpAddr, rp.tcpAddr, rp.fp = f["control"], f["http"], f["tcp"], f["fp"]
				sent = true
				ready <- nil
			}
		}
		if !sent {
			ready <- fmt.Errorf("relay exited before it was ready")
		}
	}()
	go func() { _ = rp.cmd.Wait(); close(rp.exited) }()
	select {
	case err := <-ready:
		if err != nil {
			rp.kill()
			return nil, fmt.Errorf("%v\n%s", err, rp.logText())
		}
	case <-time.After(15 * time.Second):
		rp.kill()
		return nil, fmt.Errorf("relay did not start\n%s", rp.logText())
	}
	t.Cleanup(func() {
		rp.kill()
		if t.Failed() {
			t.Logf("relay log:\n%s", rp.logText())
		}
	})
	return rp, nil
}

func (rp *relayProc) kill() {
	_ = rp.cmd.Process.Kill()
	<-rp.exited
}

func (rp *relayProc) logText() string {
	rp.logMu.Lock()
	defer rp.logMu.Unlock()
	return rp.logs.String()
}

// registerRaw talks the relay's registration protocol directly (used to hold
// or probe a subdomain independently of the Manager under test).
func registerRaw(t *testing.T, tunnelAddr, sub, mode string) (net.Conn, registerResponse) {
	t.Helper()
	c, err := tls.Dial("tcp", tunnelAddr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(registerRequest{Subdomain: sub, Mode: mode, Token: testToken, ClientID: "raw-holder"})
	_, _ = c.Write(append(b, '\n'))
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := readLine(c, 4096)
	if err != nil {
		t.Fatal(err)
	}
	var r registerResponse
	_ = json.Unmarshal([]byte(line), &r)
	return c, r
}

type clientHarness struct {
	m    *Manager
	base string // http://127.0.0.1:port of the UI server
	ui   *httptest.Server
}

func startClient(t *testing.T) *clientHarness {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	m := NewManager(ctx, quietLog)
	ui := httptest.NewUnstartedServer(nil)
	ui.Config.Handler = newUIHandler(m, ui.Listener.Addr().String())
	ui.Start()
	t.Cleanup(func() {
		m.Stop()
		cancel() // ends SSE streams
		ui.CloseClientConnections()
		ui.Close()
	})
	return &clientHarness{m: m, base: ui.URL, ui: ui}
}

func (h *clientHarness) api(t *testing.T, method, path string, body any) (int, []byte) {
	t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		j, _ := json.Marshal(b)
		rd = bytes.NewReader(j)
	}
	req, _ := http.NewRequest(method, h.base+path, rd)
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func (h *clientHarness) start(t *testing.T, rp *relayProc, sub, mode string, localPort int) Status {
	t.Helper()
	code, body := h.api(t, "POST", "/api/tunnel/start", map[string]any{
		"localPort": strconv.Itoa(localPort), // the UI may send a string
		"subdomain": sub, "relayAddr": "tls://" + rp.tunnelAddr + "/", "mode": mode,
		"token": testToken, "certFP": rp.fp,
	})
	if code != 200 {
		t.Fatalf("start %s: %d %s", sub, code, body)
	}
	var st Status
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatal(err)
	}
	return st
}

func (h *clientHarness) status(t *testing.T) Status {
	t.Helper()
	code, body := h.api(t, "GET", "/api/status", nil)
	if code != 200 {
		t.Fatalf("status: %d %s", code, body)
	}
	var st Status
	_ = json.Unmarshal(body, &st)
	return st
}

// ------------------------------------------------------------------- SSE

type sseStream struct {
	events chan Entry
	raw    chan string
}

func subscribe(t *testing.T, base, lastID string) *sseStream {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "GET", base+"/api/events", nil)
	if lastID != "" {
		req.Header.Set("Last-Event-ID", lastID)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("Content-Type %q", ct)
	}
	s := &sseStream{events: make(chan Entry, 512), raw: make(chan string, 4096)}
	ready := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(s.events)
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 1<<20), 8<<20)
		first := true
		for sc.Scan() {
			line := sc.Text()
			select {
			case s.raw <- line:
			default:
			}
			if first {
				first = false
				close(ready) // subscription is registered before the first byte
			}
			if strings.HasPrefix(line, "data: ") {
				var e Entry
				if err := json.Unmarshal([]byte(line[6:]), &e); err == nil {
					s.events <- e
				}
			}
		}
	}()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("SSE stream produced no data")
	}
	t.Cleanup(func() { cancel(); resp.Body.Close(); <-done })
	return s
}

func (s *sseStream) next(t *testing.T, what string, pred func(Entry) bool) Entry {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		select {
		case e, ok := <-s.events:
			if !ok {
				t.Fatalf("SSE stream ended while waiting for %s", what)
			}
			if pred(e) {
				return e
			}
		case <-timeout:
			t.Fatalf("no SSE event for %s", what)
		}
	}
}

// ------------------------------------------------------------ public side

// publicGet sends a request to the relay's HTTP edge exactly as a browser
// resolving the nip.io public URL would (DNS is bypassed; Host is kept).
func publicDo(t *testing.T, publicURL, method, path, body string) (*http.Response, string) {
	t.Helper()
	u, err := url.Parse(publicURL)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(method, "http://127.0.0.1:"+u.Port()+path, strings.NewReader(body))
	req.Host = u.Host
	c := &http.Client{Transport: &http.Transport{Proxy: nil, DisableCompression: true}, Timeout: 10 * time.Second}
	defer c.CloseIdleConnections()
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("public %s %s: %v", method, path, err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func echoBackend(t *testing.T) (*httptest.Server, int) {
	t.Helper()
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Backend", "local")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "%s|%s|%s|%s", r.Method, r.URL.RequestURI(), r.Host, b)
	}))
	t.Cleanup(be.Close)
	return be, be.Listener.Addr().(*net.TCPAddr).Port
}

// ======================================================== end-to-end tests

func TestE2EHTTPTunnelInspectorAndReplay(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	rp := startRelayProc(t, "")
	_, port := echoBackend(t)
	h := startClient(t)
	events := subscribe(t, h.base, "")

	st := h.start(t, rp, "demo", "", port)
	_, httpPort, _ := net.SplitHostPort(rp.httpAddr)
	if !st.Connected || st.State != "connected" || st.Mode != "http" || st.Subdomain != "demo" ||
		st.LocalPort != port || st.PublicURL != "http://demo.127.0.0.1.nip.io:"+httpPort {
		t.Fatalf("start status %+v", st)
	}

	resp, body := publicDo(t, st.PublicURL, "POST", "/api/items?x=1", `{"name":"widget"}`)
	wantHost := "demo.127.0.0.1.nip.io:" + httpPort
	if resp.StatusCode != 200 || body != `POST|/api/items?x=1|`+wantHost+`|{"name":"widget"}` {
		t.Fatalf("public response %d %q", resp.StatusCode, body)
	}

	e := events.next(t, "captured POST", func(e Entry) bool { return e.Method == "POST" && !e.Replay })
	if e.Path != "/api/items" || e.Query != "x=1" || e.URL != "/api/items?x=1" || e.Status != 200 ||
		e.StatusText != "OK" || e.Host != wantHost || e.RequestBody != `{"name":"widget"}` ||
		e.RequestBodySize != 17 || e.ResponseBody != body || e.ResponseHeaders.Get("X-Backend") != "local" ||
		e.RemoteAddr == "" || e.LatencyMs < e.TTFBMs || e.ID <= 0 || e.Proto != "HTTP/1.1" {
		t.Fatalf("inspector entry %+v", e)
	}

	stat := h.status(t)
	if stat.RxBytes == 0 || stat.TxBytes == 0 || !stat.Connected || stat.UptimeSeconds <= 0 {
		t.Fatalf("status counters %+v", stat)
	}

	// 1-click replay with edits (method, query, header, Host, body).
	code, rb := h.api(t, "POST", "/api/replay", map[string]any{
		"method": "put", "path": e.Path, "query": "x=2",
		"headers": map[string]any{"X-Edited": "yes", "Host": "custom.host", "Content-Length": "999", "X-Multi": []string{"a", "b"}},
		"body":    "edited",
	})
	if code != 200 {
		t.Fatalf("replay %d %s", code, rb)
	}
	var re Entry
	_ = json.Unmarshal(rb, &re)
	if !re.Replay || re.Status != 200 || re.Method != "PUT" || re.ResponseBody != "PUT|/api/items?x=2|custom.host|edited" ||
		re.RequestHeaders.Get("X-Edited") != "yes" || len(re.RequestHeaders.Values("X-Multi")) != 2 || re.RemoteAddr != "replay" {
		t.Fatalf("replay entry %+v", re)
	}
	events.next(t, "replay pushed over SSE", func(e Entry) bool { return e.Replay && e.ID == re.ID })

	// Stop releases the tunnel and the public URL goes offline.
	code, sb := h.api(t, "POST", "/api/tunnel/stop", nil)
	var stopped Status
	_ = json.Unmarshal(sb, &stopped)
	if code != 200 || stopped.State != "stopped" || stopped.Connected || stopped.PublicURL != "" {
		t.Fatalf("stop: %d %+v", code, stopped)
	}
	testutil.Eventually(t, 5*time.Second, "relay frees the name", func() bool {
		resp, body := publicDo(t, st.PublicURL, "GET", "/", "")
		return resp.StatusCode == 502 && strings.Contains(body, "offline")
	})
}

func TestE2EChunkedGzipAndKeepAlive(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	rp := startRelayProc(t, "")
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gz" {
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			io.WriteString(zw, `{"compressed":true}`)
			zw.Close()
			return
		}
		for i := 0; i < 20; i++ {
			fmt.Fprintf(w, "part-%d;", i)
			w.(http.Flusher).Flush()
		}
	}))
	defer be.Close()
	h := startClient(t)
	events := subscribe(t, h.base, "")
	st := h.start(t, rp, "chunky", "http", be.Listener.Addr().(*net.TCPAddr).Port)

	resp, body := publicDo(t, st.PublicURL, "GET", "/stream", "")
	if len(resp.TransferEncoding) == 0 || resp.TransferEncoding[0] != "chunked" || !strings.HasSuffix(body, "part-19;") {
		t.Fatalf("chunked: TE=%v body=%q", resp.TransferEncoding, body)
	}
	e := events.next(t, "chunked entry", func(e Entry) bool { return e.Path == "/stream" })
	if e.ResponseHeaders.Get("Transfer-Encoding") != "chunked" || e.ResponseBody != body {
		t.Fatalf("chunked entry %+v", e)
	}

	_, gz := publicDo(t, st.PublicURL, "GET", "/gz", "")
	if !strings.HasPrefix(gz, "\x1f\x8b") {
		t.Fatal("tunnel must forward the compressed bytes untouched")
	}
	e = events.next(t, "gzip entry", func(e Entry) bool { return e.Path == "/gz" })
	if e.ResponseBodyDecodedFrom != "gzip" || e.ResponseBody != `{"compressed":true}` || e.ResponseBodyBinary {
		t.Fatalf("gzip entry decoded=%q body=%q", e.ResponseBodyDecodedFrom, e.ResponseBody)
	}

	// Several requests on one keep-alive public connection are each captured.
	u, _ := url.Parse(st.PublicURL)
	tr := &http.Transport{Proxy: nil, MaxConnsPerHost: 1}
	c := &http.Client{Transport: tr}
	defer tr.CloseIdleConnections()
	for i := 0; i < 3; i++ {
		req, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%s/ka/%d", u.Port(), i), nil)
		req.Host = u.Host
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, r.Body)
		r.Body.Close()
	}
	for i := 0; i < 3; i++ {
		events.next(t, "keep-alive entry", func(e Entry) bool { return e.Path == fmt.Sprintf("/ka/%d", i) })
	}
}

func TestE2EWebSocketUpgrade(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	rp := startRelayProc(t, "")
	be := httptest.NewServer(testutil.WSEchoHandler())
	defer be.Close()
	h := startClient(t)
	events := subscribe(t, h.base, "")
	st := h.start(t, rp, "sock", "http", be.Listener.Addr().(*net.TCPAddr).Port)

	u, _ := url.Parse(st.PublicURL)
	conn, err := net.Dial("tcp", "127.0.0.1:"+u.Port())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	br, _, err := testutil.WSDial(conn, u.Host, "/chat")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		msg := fmt.Sprintf("message %d %s", i, strings.Repeat("~", i*500))
		_ = testutil.WSWriteFrame(conn, 0x1, []byte(msg), true)
		op, p, err := testutil.WSReadFrame(br)
		if err != nil || op != 0x1 || string(p) != msg {
			t.Fatalf("frame %d: op=%d err=%v", i, op, err)
		}
	}
	e := events.next(t, "upgrade entry", func(e Entry) bool { return e.Path == "/chat" })
	if !e.Upgraded || e.Status != 101 || e.Error != "" {
		t.Fatalf("upgrade entry %+v", e)
	}
	_ = testutil.WSWriteFrame(conn, 0x8, nil, true)
	if op, _, err := testutil.WSReadFrame(br); err != nil || op != 0x8 {
		t.Fatalf("close: op=%d err=%v", op, err)
	}
}

func TestE2ERawTCPTunnel(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	rp := startRelayProc(t, "")
	echo := testutil.TCPEchoServer(t)
	_, p, _ := net.SplitHostPort(echo)
	port, _ := strconv.Atoi(p)
	h := startClient(t)
	st := h.start(t, rp, "db", "tcp", port)
	_, tcpPort, _ := net.SplitHostPort(rp.tcpAddr)
	if st.PublicURL != "tcp://127.0.0.1:"+tcpPort {
		t.Fatalf("publicUrl %q", st.PublicURL)
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, err := net.Dial("tcp", rp.tcpAddr)
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			payload := bytes.Repeat([]byte{byte(i), 0, 0xFF, '\n'}, 100_000)
			go func() { _, _ = c.Write(payload); _ = c.(*net.TCPConn).CloseWrite() }()
			got, err := io.ReadAll(c)
			if err != nil || !bytes.Equal(got, payload) {
				t.Errorf("conn %d: %d/%d bytes, err=%v", i, len(got), len(payload), err)
			}
		}(i)
	}
	wg.Wait()
	testutil.Eventually(t, 3*time.Second, "streams drained", func() bool { return h.status(t).ActiveStreams == 0 })
}

func TestE2EDuplicateSubdomainRejected(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	rp := startRelayProc(t, "")
	holder, r := registerRaw(t, rp.tunnelAddr, "dup", "http")
	defer holder.Close()
	if !r.OK {
		t.Fatalf("holder registration failed: %+v", r)
	}
	// A live holder (answers PINGs), otherwise the relay would evict it as a ghost.
	holderSess := protocol.NewSession(holder, protocol.Config{})
	defer holderSess.Close()
	h := startClient(t)
	code, body := h.api(t, "POST", "/api/tunnel/start", map[string]any{
		"localPort": 3000, "subdomain": "DUP", "relayAddr": rp.tunnelAddr,
		"token": testToken, "certFP": rp.fp,
	})
	var out struct {
		Error  string `json:"error"`
		Status Status `json:"status"`
	}
	_ = json.Unmarshal(body, &out)
	if code != http.StatusConflict || !strings.Contains(out.Error, "already in use") ||
		out.Status.State != "stopped" || !strings.Contains(out.Status.LastError, "already in use") {
		t.Fatalf("duplicate start: %d %s", code, body)
	}
}

func TestE2ERelayUnreachable(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	h := startClient(t)
	code, body := h.api(t, "POST", "/api/tunnel/start", map[string]any{
		"localPort": 3000, "subdomain": "x", "relayAddr": testutil.ClosedPort(t),
		"token": testToken, "certFP": strings.Repeat("ab", 32),
	})
	if code != http.StatusBadGateway || !strings.Contains(string(body), "cannot reach relay") {
		t.Fatalf("%d %s", code, body)
	}
	if st := h.status(t); st.State != "stopped" {
		t.Fatalf("state %q", st.State)
	}
}

func TestE2ELocalServiceDown(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	rp := startRelayProc(t, "")
	_, p, _ := net.SplitHostPort(testutil.ClosedPort(t))
	port, _ := strconv.Atoi(p)
	h := startClient(t)
	events := subscribe(t, h.base, "")
	st := h.start(t, rp, "offline-app", "http", port)

	resp, body := publicDo(t, st.PublicURL, "GET", "/missing", "")
	if resp.StatusCode != 502 || !strings.Contains(body, "did not respond") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	e := events.next(t, "502 entry", func(e Entry) bool { return e.Path == "/missing" })
	if e.Status != 502 || !strings.Contains(e.Error, "local service unreachable") {
		t.Fatalf("entry %+v", e)
	}
}

// writeTestCert writes a fresh self-signed ECDSA certificate/key pair (PEM) and
// returns the file paths plus the certificate's SHA-256 fingerprint.
func writeTestCert(t *testing.T) (certFile, keyFile, fp string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "snaptunnel-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return certFile, keyFile, hex.EncodeToString(sum[:])
}

func TestE2EAutoReconnect(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	tunnelAddr := freePort(t)
	// A restarted relay with a fresh in-memory certificate would (correctly)
	// fail the client's pin, so a relay that is meant to survive restarts
	// serves a persistent certificate.
	certFile, keyFile, wantFP := writeTestCert(t)
	rp := startRelayProc(t, tunnelAddr, "-cert-file", certFile, "-key-file", keyFile)
	if rp.fp != wantFP {
		t.Fatalf("relay fingerprint %s, want %s", rp.fp, wantFP)
	}
	_, port := echoBackend(t)
	h := startClient(t)
	h.start(t, rp, "phoenix", "http", port)

	rp.kill() // relay crashes
	testutil.Eventually(t, 5*time.Second, "client notices", func() bool { return h.status(t).State == "reconnecting" })
	rp2 := startRelayProcRetry(t, tunnelAddr, "-cert-file", certFile, "-key-file", keyFile)
	testutil.Eventually(t, 15*time.Second, "client reconnects", func() bool { return h.status(t).Connected })
	st := h.status(t)
	if st.Reconnects != 1 || st.LastError != "" {
		t.Fatalf("after reconnect %+v", st)
	}
	_, httpPort, _ := net.SplitHostPort(rp2.httpAddr)
	if !strings.HasSuffix(st.PublicURL, ":"+httpPort) {
		t.Fatalf("public URL not refreshed: %s", st.PublicURL)
	}
	resp, body := publicDo(t, st.PublicURL, "GET", "/back", "")
	if resp.StatusCode != 200 || !strings.HasPrefix(body, "GET|/back|") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
}

// Two overlapping Start calls (double-click, two browser tabs) must not leave
// an engine running that no Stop can reach: it would keep its subdomain
// registered and its TLS connection open forever.
func TestManagerConcurrentStartDoesNotOrphanTunnels(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	rp := startRelayProc(t, "")
	_, port := echoBackend(t)
	m := NewManager(context.Background(), quietLog)
	_, host, _ := normalizeRelayAddr(rp.tunnelAddr)
	for i := 0; i < 20; i++ {
		var names []string
		for j := 0; j < 6; j++ {
			names = append(names, fmt.Sprintf("n%d-%d", i, j))
		}
		var wg sync.WaitGroup
		gate := make(chan struct{})
		for _, n := range names {
			wg.Add(1)
			go func(n string) {
				defer wg.Done()
				<-gate // maximise overlap
				_ = m.Start(tunnelConfig{LocalPort: port, Subdomain: n, RelayAddr: rp.tunnelAddr, RelayHost: host, Mode: "http",
					Token: testToken, CertFP: rp.fp})
			}(n)
		}
		close(gate)
		wg.Wait()
		m.Stop()
		if st := m.Status(); st.State != "stopped" {
			t.Fatalf("iteration %d: state %q after Stop", i, st.State)
		}
		for _, n := range names {
			testutil.Eventually(t, 3*time.Second, "subdomain "+n+" released", func() bool {
				c, rr := registerRaw(t, rp.tunnelAddr, n, "http")
				c.Close()
				return rr.OK
			})
		}
	}
}

func TestStopDuringStartAndRestart(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	rp := startRelayProc(t, "")
	_, port := echoBackend(t)
	h := startClient(t)
	for i := 0; i < 5; i++ {
		h.start(t, rp, "same", "http", port) // Start implies Stop of the previous run
	}
	if st := h.status(t); !st.Connected || st.Subdomain != "same" {
		t.Fatalf("%+v", st)
	}
}

// ============================================================ unit tests

func TestStatusAndEntryJSONSchemaIsStable(t *testing.T) {
	// The web UI (and any scripts) depend on these exact keys.
	keys := func(v any) string {
		b, _ := json.Marshal(v)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		var ks []string
		for k := range m {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		return strings.Join(ks, ",")
	}
	st := Status{Mode: "http", Subdomain: "s", RelayAddr: "r", LocalPort: 1, LastError: "e"}
	if got, want := keys(st), "activeStreams,connected,lastError,localPort,mode,pingSeq,publicUrl,reconnects,relayAddr,rttMs,rxBytes,state,subdomain,txBytes,uptime,uptimeSeconds"; got != want {
		t.Fatalf("Status keys changed:\n got %s\nwant %s", got, want)
	}
	e := Entry{RemoteAddr: "r", StatusText: "OK", ResponseBodyDecodedFrom: "gzip", Upgraded: true, Error: "e"}
	want := "error,host,id,latencyMs,method,path,proto,query,remoteAddr,replay,requestBody,requestBodyBinary," +
		"requestBodySize,requestBodyTruncated,requestHeaders,responseBody,responseBodyBinary,responseBodyDecodedFrom," +
		"responseBodySize,responseBodyTruncated,responseHeaders,status,statusText,time,ttfbMs,upgraded,url"
	if got := keys(e); got != want {
		t.Fatalf("Entry keys changed:\n got %s\nwant %s", got, want)
	}
}

func TestUIRoutesAndValidation(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	h := startClient(t)
	cases := []struct {
		method, path string
		body         any
		code         int
		contains     string
	}{
		{"GET", "/", nil, 200, "<"},
		{"GET", "/index.html", nil, 200, "<"},
		{"POST", "/", nil, 405, ""},
		{"GET", "/nope", nil, 404, ""},
		{"GET", "/api/tunnel/start", nil, 405, "use POST"},
		{"GET", "/api/tunnel/stop", nil, 405, "use POST"},
		{"POST", "/api/status", nil, 405, "use GET"},
		{"GET", "/api/replay", nil, 405, "use POST"},
		{"POST", "/api/tunnel/start", "{bad json", 400, "invalid JSON"},
		{"POST", "/api/tunnel/start", map[string]any{"localPort": 0, "subdomain": "a", "relayAddr": "x"}, 400, "localPort"},
		{"POST", "/api/tunnel/start", map[string]any{"localPort": 70000, "subdomain": "a", "relayAddr": "x"}, 400, "localPort"},
		{"POST", "/api/tunnel/start", map[string]any{"localPort": "abc", "subdomain": "a", "relayAddr": "x"}, 400, "not a number"},
		{"POST", "/api/tunnel/start", map[string]any{"localPort": 3000, "subdomain": "-a", "relayAddr": "x"}, 400, "subdomain"},
		{"POST", "/api/tunnel/start", map[string]any{"localPort": 3000, "subdomain": "a", "relayAddr": "x", "mode": "udp"}, 400, "mode"},
		{"POST", "/api/tunnel/start", map[string]any{"localPort": 3000, "subdomain": "a", "relayAddr": ""}, 400, "relayAddr"},
		{"POST", "/api/tunnel/start", map[string]any{"localPort": 3000, "subdomain": "a", "relayAddr": "h:99999"}, 400, "port"},
		{"POST", "/api/tunnel/stop", nil, 200, `"state":"stopped"`},
		{"HEAD", "/api/status", nil, 200, ""},
	}
	for _, c := range cases {
		code, body := h.api(t, c.method, c.path, c.body)
		if code != c.code || !strings.Contains(string(body), c.contains) {
			t.Errorf("%s %s: %d %.120q, want %d containing %q", c.method, c.path, code, body, c.code, c.contains)
		}
	}
}

func TestGuardBlocksRebindingAndCSRF(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	g := guard("127.0.0.1:4040", ok)
	cases := []struct {
		host   string
		hdr    map[string]string
		status int
	}{
		{"127.0.0.1:4040", nil, 204},
		{"localhost:4040", nil, 204},
		{"LOCALHOST:4040", nil, 204},
		{"[::1]:4040", nil, 204},
		{"evil.com", nil, 403},
		{"127.0.0.1:4041", nil, 403},
		{"attacker.127.0.0.1.nip.io:4040", nil, 403},
		{"127.0.0.1:4040", map[string]string{"Origin": "http://127.0.0.1:4040"}, 204},
		{"127.0.0.1:4040", map[string]string{"Origin": "http://evil.com"}, 403},
		{"127.0.0.1:4040", map[string]string{"Origin": "%%%"}, 403},
		{"127.0.0.1:4040", map[string]string{"Sec-Fetch-Site": "cross-site"}, 403},
		{"127.0.0.1:4040", map[string]string{"Sec-Fetch-Site": "same-site"}, 403},
		{"127.0.0.1:4040", map[string]string{"Sec-Fetch-Site": "same-origin"}, 204},
		{"127.0.0.1:4040", map[string]string{"Sec-Fetch-Site": "none"}, 204},
	}
	for _, c := range cases {
		r := httptest.NewRequest("POST", "/api/tunnel/start", nil)
		r.Host = c.host
		for k, v := range c.hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != c.status {
			t.Errorf("host=%s hdr=%v: %d, want %d", c.host, c.hdr, w.Code, c.status)
		}
	}
}

func TestFlexIntAndHeaderMap(t *testing.T) {
	for in, want := range map[string]int{`3000`: 3000, `"3000"`: 3000, `" 42 "`: 42, `null`: 0, `""`: 0} {
		var f flexInt
		if err := json.Unmarshal([]byte(in), &f); err != nil || int(f) != want {
			t.Errorf("flexInt(%s) = %d, %v", in, f, err)
		}
	}
	var f flexInt
	if err := json.Unmarshal([]byte(`"x1"`), &f); err == nil {
		t.Error("flexInt accepted garbage")
	}
	var hm HeaderMap
	if err := json.Unmarshal([]byte(`{"A":"1","B":["2","3"]}`), &hm); err != nil || hm["A"][0] != "1" || len(hm["B"]) != 2 {
		t.Fatalf("%v %v", hm, err)
	}
	if err := json.Unmarshal([]byte(`{"A":5}`), &hm); err == nil {
		t.Fatal("numeric header accepted")
	}
}

func TestNormalizeRelayAddrAndPublicURL(t *testing.T) {
	cases := []struct{ in, hostport, host string }{
		{"1.2.3.4", "1.2.3.4:9000", "1.2.3.4"},
		{"1.2.3.4:9100", "1.2.3.4:9100", "1.2.3.4"},
		{" tls://relay.example.com/path ", "relay.example.com:9000", "relay.example.com"},
		{"[2001:db8::1]:9000", "[2001:db8::1]:9000", "2001:db8::1"},
		{"2001:db8::1", "[2001:db8::1]:9000", "2001:db8::1"},
	}
	for _, c := range cases {
		hp, h, err := normalizeRelayAddr(c.in)
		if err != nil || hp != c.hostport || h != c.host {
			t.Errorf("normalizeRelayAddr(%q) = %q %q %v", c.in, hp, h, err)
		}
	}
	for _, bad := range []string{"", "tls://", ":9000", "h:0", "h:abc"} {
		if _, _, err := normalizeRelayAddr(bad); err == nil {
			t.Errorf("normalizeRelayAddr(%q) accepted", bad)
		}
	}
	urls := map[string]string{
		publicURL("http", "demo", "1.2.3.4", 8080, 8081):     "http://demo.1.2.3.4.nip.io:8080",
		publicURL("http", "demo", "1.2.3.4", 80, 0):          "http://demo.1.2.3.4.nip.io",
		publicURL("http", "demo", "relay.example.com", 0, 0): "http://demo.relay.example.com:8080",
		publicURL("http", "demo", "2001:db8::1", 8080, 0):    "http://demo.2001-db8--1.nip.io:8080",
		publicURL("tcp", "demo", "1.2.3.4", 8080, 0):         "tcp://1.2.3.4:8081",
		publicURL("tcp", "demo", "2001:db8::1", 8080, 18081): "tcp://[2001:db8::1]:18081",
	}
	for got, want := range urls {
		if got != want {
			t.Errorf("publicURL = %q, want %q", got, want)
		}
	}
}

func TestInspectorRingBuffer(t *testing.T) {
	in := NewInspector(context.Background(), quietLog, func() int { return 0 })
	for i := 0; i < ringSize+50; i++ {
		in.record(&Entry{Method: "GET", Path: "/" + strconv.Itoa(i)})
	}
	in.mu.Lock()
	all := in.snapshotLocked(0)
	tail := in.snapshotLocked(int64(ringSize + 40))
	none := in.snapshotLocked(int64(ringSize + 50))
	in.mu.Unlock()
	if len(all) != ringSize || all[0].ID != 51 || all[ringSize-1].ID != ringSize+50 {
		t.Fatalf("ring: len=%d first=%d last=%d", len(all), all[0].ID, all[len(all)-1].ID)
	}
	for i := 1; i < len(all); i++ {
		if all[i].ID != all[i-1].ID+1 {
			t.Fatalf("ring not in order at %d", i)
		}
	}
	if len(tail) != 10 || len(none) != 0 {
		t.Fatalf("snapshot(after): %d / %d", len(tail), len(none))
	}
}

func TestServeEventsHistoryLiveAndResume(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	ctx, cancel := context.WithCancel(context.Background())
	in := NewInspector(ctx, quietLog, func() int { return 0 })
	for i := 1; i <= 3; i++ {
		in.record(&Entry{Method: "GET", Path: fmt.Sprintf("/h%d", i)})
	}
	srv := httptest.NewServer(http.HandlerFunc(in.ServeEvents))
	defer srv.Close()
	defer cancel()

	s := subscribe(t, srv.URL, "1") // resume after id 1
	if line := <-s.raw; line != "retry: 2000" {
		t.Fatalf("first line %q", line)
	}
	if e := s.next(t, "h2", func(Entry) bool { return true }); e.ID != 2 {
		t.Fatalf("resume delivered id %d first, want 2", e.ID)
	}
	s.next(t, "h3", func(e Entry) bool { return e.ID == 3 })
	in.record(&Entry{Method: "POST", Path: "/live"})
	if e := s.next(t, "live", func(Entry) bool { return true }); e.Path != "/live" || e.ID != 4 {
		t.Fatalf("live event %+v", e)
	}
	// ?lastEventId= works too (EventSource polyfills).
	resp, err := http.Get(srv.URL + "/?lastEventId=3")
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(resp.Body)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(line, "id: ") {
			if line != "id: 4\n" {
				t.Fatalf("resume via query got %q", line)
			}
			break
		}
	}
	resp.Body.Close()
}

func TestSlowSSESubscriberIsDroppedNotBlocking(t *testing.T) {
	in := NewInspector(context.Background(), quietLog, func() int { return 0 })
	slow := &subscriber{ch: make(chan []byte, 2)}
	in.subs[slow] = struct{}{}
	done := make(chan struct{})
	go func() {
		for i := 0; i < 10; i++ {
			in.record(&Entry{})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("record blocked on a slow subscriber")
	}
	if _, still := in.subs[slow]; still {
		t.Fatal("slow subscriber not dropped")
	}
	n := 0
	for range slow.ch { // closed after its buffered messages
		n++
	}
	if n != 2 {
		t.Fatalf("buffered %d messages", n)
	}
}

func TestServeReplayErrorsAndEdgeCases(t *testing.T) {
	port := 0
	in := NewInspector(context.Background(), quietLog, func() int { return port })
	srv := httptest.NewServer(http.HandlerFunc(in.ServeReplay))
	defer srv.Close()
	post := func(body string) (int, Entry, string) {
		resp, err := http.Post(srv.URL, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		var e Entry
		_ = json.Unmarshal(b, &e)
		return resp.StatusCode, e, string(b)
	}

	if code, _, b := post(`{"path":"/"}`); code != 400 || !strings.Contains(b, "no active tunnel") {
		t.Fatalf("no port: %d %s", code, b)
	}
	if code, _, _ := post(`{"method":"GE T","localPort":80}`); code != 400 {
		t.Fatal("invalid method accepted")
	}
	if code, _, _ := post(`{"path":"/a b","localPort":80}`); code != 400 {
		t.Fatal("whitespace path accepted")
	}
	if code, _, _ := post(`{"path":"/","localPort":99999}`); code != 400 {
		t.Fatal("out-of-range port accepted")
	}
	if code, _, _ := post(`not json`); code != 400 {
		t.Fatal("bad JSON accepted")
	}

	// Unreachable local service: recorded as a 502 replay entry.
	_, p, _ := net.SplitHostPort(testutil.ClosedPort(t))
	code, e, _ := post(`{"path":"/x","localPort":"` + p + `"}`)
	if code != 502 || e.Status != 502 || !e.Replay || !strings.Contains(e.Error, "unreachable") {
		t.Fatalf("unreachable: %d %+v", code, e)
	}

	// Redirects are reported, not followed; default method GET; path gets "/".
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redir" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		fmt.Fprintf(w, "%s %s cl=%d", r.Method, r.URL.RequestURI(), r.ContentLength)
	}))
	defer be.Close()
	port = be.Listener.Addr().(*net.TCPAddr).Port // falls back to the tunnel's port
	if _, e, _ := post(`{"path":"redir"}`); e.Status != 302 || e.ResponseHeaders.Get("Location") != "/elsewhere" {
		t.Fatalf("redirect: %+v", e)
	}
	if _, e, _ := post(`{"method":"post","path":"/q?a=1","query":"ignored=1","body":"12345"}`); e.ResponseBody != "POST /q?a=1 cl=5" || e.RequestBodySize != 5 {
		t.Fatalf("body/query: %q", e.ResponseBody)
	}
}

func TestObserverParsesPipelinedTraffic(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	in := NewInspector(context.Background(), quietLog, func() int { return 0 })
	o := in.newObserver("203.0.113.9:1234")
	_, _ = o.reqTap.Write([]byte("GET /a HTTP/1.1\r\nHost: h\r\n\r\n" +
		"POST /b HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n" +
		"GET /c HTTP/1.1\r\nHost: h\r\n\r\n"))
	_, _ = o.respTap.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi" +
		"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n"))
	o.reqTap.Close()
	o.respTap.Close()
	o.finish()

	in.mu.Lock()
	got := in.snapshotLocked(0)
	in.mu.Unlock()
	if len(got) != 3 {
		t.Fatalf("%d entries", len(got))
	}
	if got[0].Path != "/a" || got[0].Status != 200 || got[0].ResponseBody != "hi" || got[0].RemoteAddr != "203.0.113.9:1234" {
		t.Fatalf("entry a %+v", got[0])
	}
	if got[1].Path != "/b" || got[1].Status != 201 || got[1].RequestBody != "abc" {
		t.Fatalf("entry b (100-continue must be skipped) %+v", got[1])
	}
	if got[2].Path != "/c" || got[2].Status != 0 || !strings.Contains(got[2].Error, "before a response") {
		t.Fatalf("entry c (no response) %+v", got[2])
	}
}

func TestTapCapBufAndPreview(t *testing.T) {
	tp := newTap()
	_, _ = tp.Write([]byte("hello"))
	tp.Close()
	_, _ = tp.Write([]byte("ignored after close"))
	if b, err := io.ReadAll(tp); err != nil || string(b) != "hello" {
		t.Fatalf("tap: %q %v", b, err)
	}
	big := newTap()
	_, _ = big.Write(make([]byte, tapBacklogLimit+1)) // observer too slow -> dies, never blocks
	if _, err := big.Read(make([]byte, 1)); err != errTapDead {
		t.Fatalf("overflowed tap: %v", err)
	}
	d := newTap()
	d.Discard()
	if _, err := d.Read(make([]byte, 1)); err != errTapDead {
		t.Fatal("discarded tap still readable")
	}

	cb := &capBuf{limit: 4}
	_, _ = cb.Write([]byte("abcdef"))
	b, total, trunc := cb.snapshot()
	if string(b) != "abcd" || total != 6 || !trunc {
		t.Fatalf("capBuf %q %d %v", b, total, trunc)
	}

	if s, bin := preview([]byte("plain ✓"), false); bin || s != "plain ✓" {
		t.Fatal("text misdetected")
	}
	if _, bin := preview([]byte{'a', 0, 'b'}, false); !bin {
		t.Fatal("NUL byte not flagged binary")
	}
	if s, bin := preview(bytes.Repeat([]byte{0xff}, 10_000), false); !bin || len([]rune(s)) > binaryPreview {
		t.Fatal("binary preview not capped")
	}
	cut := []byte("abc✓")[:5] // truncated in the middle of a rune
	if s, bin := preview(cut, true); bin || s != "abc" {
		t.Fatalf("truncated rune: %q %v", s, bin)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte("zipped"))
	zw.Close()
	if s, bin, from := decodedPreview(gz.Bytes(), false, " GZIP "); s != "zipped" || bin || from != "gzip" {
		t.Fatalf("gzip preview %q %v %q", s, bin, from)
	}
	if _, _, from := decodedPreview([]byte("not gzip"), false, "gzip"); from != "" {
		t.Fatal("invalid gzip claimed decoded")
	}
}
