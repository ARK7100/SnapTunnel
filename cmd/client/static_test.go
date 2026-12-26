package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"snaptunnel/internal/testutil"
)

var staticLeakPatterns = append(append([]string{}, clientLeakPatterns...), "main.startStaticServer")

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// makeSite builds
//
//	<tmp>/outside.txt        (must never be served)
//	<tmp>/site/index.html, a.txt, sub/inner-name.txt (no index), docs/index.html,
//	           .hidden, .git/config, .well-known/ok.txt, escape -> ../outside.txt (symlink, if possible)
func makeSite(t *testing.T) (site string, symlinked bool) {
	t.Helper()
	tmp := t.TempDir()
	site = filepath.Join(tmp, "site")
	writeFile(t, filepath.Join(tmp, "outside.txt"), "TOP-SECRET")
	writeFile(t, filepath.Join(site, "index.html"), "<h1>home</h1>")
	writeFile(t, filepath.Join(site, "a.txt"), "plain a")
	writeFile(t, filepath.Join(site, "sub", "inner-name.txt"), "inner")
	writeFile(t, filepath.Join(site, "docs", "index.html"), "<h1>docs</h1>")
	writeFile(t, filepath.Join(site, ".hidden"), "dot")
	writeFile(t, filepath.Join(site, ".git", "config"), "gitcfg")
	writeFile(t, filepath.Join(site, ".well-known", "ok.txt"), "wk")
	symlinked = os.Symlink(filepath.Join(tmp, "outside.txt"), filepath.Join(site, "escape")) == nil
	return site, symlinked
}

type noRedirect struct{ *http.Client }

func newClient() noRedirect {
	return noRedirect{&http.Client{
		Transport:     &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       5 * time.Second,
	}}
}

func (c noRedirect) get(t *testing.T, base, path string) (*http.Response, string) {
	t.Helper()
	return c.do(t, http.MethodGet, base, path)
}

func (c noRedirect) do(t *testing.T, method, base, path string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, base+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func serveHandler(t *testing.T, mode, path string) (*httptest.Server, string) {
	t.Helper()
	h, abs, err := newStaticHandler(mode, path)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv, abs
}

func TestStaticFolderServesIndexAndFiles(t *testing.T) {
	site, _ := makeSite(t)
	srv, _ := serveHandler(t, targetFolder, site)
	c := newClient()

	resp, body := c.get(t, srv.URL, "/")
	if resp.StatusCode != 200 || body != "<h1>home</h1>" || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("/ -> %d %q %q", resp.StatusCode, body, resp.Header.Get("Content-Type"))
	}
	// An explicit /index.html is served directly (http.ServeFile alone would 301 it to "./").
	if resp, body = c.get(t, srv.URL, "/index.html"); resp.StatusCode != 200 || body != "<h1>home</h1>" {
		t.Fatalf("/index.html -> %d %q", resp.StatusCode, body)
	}
	resp, body = c.get(t, srv.URL, "/a.txt")
	if resp.StatusCode != 200 || body != "plain a" || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("/a.txt -> %d %q %q", resp.StatusCode, body, resp.Header.Get("Content-Type"))
	}
	if resp, body = c.get(t, srv.URL, "/docs/"); resp.StatusCode != 200 || body != "<h1>docs</h1>" {
		t.Fatalf("/docs/ -> %d %q", resp.StatusCode, body)
	}
	// A directory with an index but no trailing slash redirects, keeping the query.
	resp, _ = c.get(t, srv.URL, "/docs?x=1")
	if resp.StatusCode != http.StatusMovedPermanently || resp.Header.Get("Location") != "/docs/?x=1" {
		t.Fatalf("/docs -> %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp, _ = c.get(t, srv.URL, "/missing.txt"); resp.StatusCode != 404 {
		t.Fatalf("missing -> %d", resp.StatusCode)
	}
	if resp, _ = c.get(t, srv.URL, "/a.txt/"); resp.StatusCode != 404 {
		t.Fatalf("file with trailing slash -> %d", resp.StatusCode)
	}
	if resp, _ = c.do(t, http.MethodHead, srv.URL, "/a.txt"); resp.StatusCode != 200 || resp.Header.Get("Content-Length") != "7" {
		t.Fatalf("HEAD -> %d %v", resp.StatusCode, resp.Header)
	}
	if resp, _ = c.do(t, http.MethodPost, srv.URL, "/a.txt"); resp.StatusCode != 405 || resp.Header.Get("Allow") == "" {
		t.Fatalf("POST -> %d", resp.StatusCode)
	}
	// Range requests work (http.ServeFile semantics).
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/a.txt", nil)
	req.Header.Set("Range", "bytes=0-4")
	rr, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rb, _ := io.ReadAll(rr.Body)
	rr.Body.Close()
	if rr.StatusCode != 206 || string(rb) != "plain" {
		t.Fatalf("range -> %d %q", rr.StatusCode, rb)
	}
}

func TestStaticFolderNeverListsDirectories(t *testing.T) {
	site, _ := makeSite(t)
	srv, _ := serveHandler(t, targetFolder, site)
	c := newClient()
	for _, p := range []string{"/sub", "/sub/", "/sub/?x=1"} {
		resp, body := c.get(t, srv.URL, p)
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s -> %d, want 403", p, resp.StatusCode)
		}
		if strings.Contains(body, "inner-name") || !strings.Contains(body, "Directory listing is disabled") ||
			!strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
			t.Errorf("%s leaked or lacks the clean page: %q", p, body)
		}
	}

	// A folder without index.html at its root answers 403 for "/" and names nothing.
	bare := t.TempDir()
	writeFile(t, filepath.Join(bare, "Desktop-private-notes.txt"), "x")
	srv2, _ := serveHandler(t, targetFolder, bare)
	resp, body := c.get(t, srv2.URL, "/")
	if resp.StatusCode != http.StatusForbidden || strings.Contains(body, "Desktop-private-notes") {
		t.Fatalf("bare root -> %d %q", resp.StatusCode, body)
	}
}

func TestStaticFolderBlocksTraversalHiddenFilesAndSymlinkEscape(t *testing.T) {
	site, symlinked := makeSite(t)
	srv, _ := serveHandler(t, targetFolder, site)
	c := newClient()

	for _, p := range []string{
		"/../outside.txt", "/sub/../../outside.txt", "/%2e%2e/outside.txt", "/%2E%2E/outside.txt",
		"/..%2foutside.txt", "/sub/..%2f..%2foutside.txt", "/..%5coutside.txt", "/sub/..\\..\\outside.txt",
		"/./../outside.txt", "/%00", "/a.txt%00.png", "/....//outside.txt",
	} {
		// net/http would clean most of these away on the client side; send them raw.
		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(conn, "GET "+p+" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
		raw, _ := io.ReadAll(conn)
		conn.Close()
		if strings.Contains(string(raw), "TOP-SECRET") || strings.HasPrefix(string(raw), "HTTP/1.1 200") {
			t.Errorf("GET %s leaked: %q", p, truncate(string(raw), 200))
		}
	}

	// Calling the handler directly with traversal in URL.Path (what a decoded
	// %2e%2e or a custom front end would produce).
	h, _, _ := newStaticHandler(targetFolder, site)
	for _, p := range []string{"/../outside.txt", "/sub/../../outside.txt", "/..", "/sub/..", `/..\outside.txt`, "/a\x00b"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.URL.Path = p
		h.ServeHTTP(rec, req)
		if rec.Code == 200 || strings.Contains(rec.Body.String(), "TOP-SECRET") {
			t.Errorf("handler path %q -> %d %q", p, rec.Code, rec.Body.String())
		}
	}

	// Dot-files / dot-folders stay private; /.well-known is allowed.
	for _, p := range []string{"/.hidden", "/.git/config", "/.git/", "/sub/.hidden"} {
		if resp, body := c.get(t, srv.URL, p); resp.StatusCode != 404 || strings.Contains(body, "gitcfg") || strings.Contains(body, "dot") {
			t.Errorf("%s -> %d %q", p, resp.StatusCode, body)
		}
	}
	if resp, body := c.get(t, srv.URL, "/.well-known/ok.txt"); resp.StatusCode != 200 || body != "wk" {
		t.Errorf("/.well-known -> %d %q", resp.StatusCode, body)
	}

	if !symlinked {
		t.Log("symlinks unavailable here; symlink-escape check skipped")
		return
	}
	if resp, body := c.get(t, srv.URL, "/escape"); resp.StatusCode != http.StatusForbidden || strings.Contains(body, "TOP-SECRET") {
		t.Errorf("symlink out of the folder -> %d %q", resp.StatusCode, body)
	}
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func TestStaticSingleFileServesOnlyThatFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "report.json")
	writeFile(t, file, `{"ok":true}`)
	writeFile(t, filepath.Join(dir, "neighbour.txt"), "NEIGHBOUR")
	srv, abs := serveHandler(t, targetFile, file)
	if abs != file {
		t.Fatalf("abs %q", abs)
	}
	c := newClient()
	for _, p := range []string{"/", "/report.json"} {
		resp, body := c.get(t, srv.URL, p)
		if resp.StatusCode != 200 || body != `{"ok":true}` || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
			t.Errorf("%s -> %d %q %q", p, resp.StatusCode, body, resp.Header.Get("Content-Type"))
		}
	}
	for _, p := range []string{"/neighbour.txt", "/other", "/report.json/", "/report.json/x", "/REPORT.JSON", "/../neighbour.txt", "/%2e%2e/neighbour.txt", "/report.jsonx", "/sub/report.json"} {
		if resp, body := c.get(t, srv.URL, p); resp.StatusCode != 404 || strings.Contains(body, "NEIGHBOUR") || strings.Contains(body, `"ok"`) {
			t.Errorf("%s -> %d %q, want 404", p, resp.StatusCode, body)
		}
	}
	if resp, _ := c.do(t, http.MethodDelete, srv.URL, "/"); resp.StatusCode != 405 {
		t.Errorf("DELETE -> %d", resp.StatusCode)
	}

	// A file called index.html must not bounce between "/index.html" and "./".
	idx := filepath.Join(dir, "index.html")
	writeFile(t, idx, "<p>solo index</p>")
	srv2, _ := serveHandler(t, targetFile, idx)
	for _, p := range []string{"/", "/index.html"} {
		if resp, body := c.get(t, srv2.URL, p); resp.StatusCode != 200 || body != "<p>solo index</p>" {
			t.Errorf("%s -> %d %q", p, resp.StatusCode, body)
		}
	}

	// Sniffed type for an extension-less file, and removal while sharing.
	bin := filepath.Join(dir, "noext")
	writeFile(t, bin, "<!doctype html><title>x</title>")
	srv3, _ := serveHandler(t, targetFile, bin)
	if resp, _ := c.get(t, srv3.URL, "/"); !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		t.Errorf("sniffed type %q", resp.Header.Get("Content-Type"))
	}
	_ = os.Remove(bin)
	if resp, _ := c.get(t, srv3.URL, "/"); resp.StatusCode != 404 {
		t.Errorf("removed file -> %d", resp.StatusCode)
	}
}

func TestNewStaticHandlerValidation(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "f.txt")
	writeFile(t, file, "x")
	for name, c := range map[string]struct{ mode, path, want string }{
		"empty":           {targetFolder, "  ", "empty"},
		"missing folder":  {targetFolder, filepath.Join(dir, "nope"), "does not exist"},
		"file as folder":  {targetFolder, file, "not a folder"},
		"folder as file":  {targetFile, dir, "not a file"},
		"unknown mode":    {"zip", dir, "targetMode"},
		"missing file":    {targetFile, filepath.Join(dir, "nope.txt"), "does not exist"},
		"port is not one": {targetPort, dir, "targetMode"},
	} {
		_, _, err := newStaticHandler(c.mode, c.path)
		var ce *configError
		if err == nil || !errors.As(err, &ce) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want a configError containing %q", name, err, c.want)
		}
	}
	// Relative paths become absolute.
	chdir(t, dir)
	if _, abs, err := newStaticHandler(targetFile, "f.txt"); err != nil || !filepath.IsAbs(abs) {
		t.Errorf("relative file -> %q %v", abs, err)
	}
}

func TestStaticServerBindsLoopbackAndClosesCleanly(t *testing.T) {
	testutil.CheckNoLeaks(t, staticLeakPatterns...)
	site, _ := makeSite(t)
	ss, err := startStaticServer(targetFolder, site, quietLog)
	if err != nil {
		t.Fatal(err)
	}
	addr := ss.ln.Addr().(*net.TCPAddr)
	if !addr.IP.IsLoopback() || addr.Port == 0 || ss.port != addr.Port {
		t.Fatalf("listens on %v (port field %d); want an ephemeral loopback port", addr, ss.port)
	}
	if resp, err := http.Get("http://" + addr.String() + "/a.txt"); err != nil || resp.StatusCode != 200 {
		t.Fatalf("served? %v %v", resp, err)
	}
	ss.Close()
	ss.Close() // idempotent
	var nilSS *staticServer
	nilSS.Close()
	if c, err := net.DialTimeout("tcp", addr.String(), time.Second); err == nil {
		c.Close()
		t.Fatal("still accepting connections after Close")
	}
	if _, err := startStaticServer(targetFolder, filepath.Join(site, "nope"), quietLog); err == nil {
		t.Fatal("started for a missing folder")
	}
}

func portClosed(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err == nil {
		c.Close()
		return false
	}
	return true
}

// Folder and file targets run through the same tunnel, inspector and replay
// pipeline as a local port; Stop, switching target and a failed first
// connection all shut the built-in server down.
func TestE2EStaticTargetsThroughTunnelAndLifecycle(t *testing.T) {
	testutil.CheckNoLeaks(t, staticLeakPatterns...)
	site, _ := makeSite(t)
	solo := filepath.Join(t.TempDir(), "solo.txt")
	writeFile(t, solo, "just me")
	rp := startRelayProc(t, "")
	_, backendPort := echoBackend(t)
	h := startClient(t)
	events := subscribe(t, h.base, "")

	start := func(body map[string]any) (int, Status, []byte) {
		t.Helper()
		body["relayAddr"], body["token"], body["certFP"] = rp.tunnelAddr, testToken, rp.fp
		if _, ok := body["subdomain"]; !ok {
			body["subdomain"] = "static"
		}
		code, raw := h.api(t, "POST", "/api/tunnel/start", body)
		var st Status
		_ = json.Unmarshal(raw, &st)
		return code, st, raw
	}

	// --- folder
	code, st, raw := start(map[string]any{"targetMode": "folder", "targetPath": site})
	if code != 200 || !st.Connected || st.TargetMode != "folder" || st.TargetPath != site || st.LocalPort == 0 {
		t.Fatalf("folder start: %d %s", code, raw)
	}
	folderAddr := "127.0.0.1:" + strconv.Itoa(st.LocalPort)
	resp, body := publicDo(t, st.PublicURL, "GET", "/", "")
	if resp.StatusCode != 200 || body != "<h1>home</h1>" {
		t.Fatalf("public / -> %d %q", resp.StatusCode, body)
	}
	if resp, body = publicDo(t, st.PublicURL, "GET", "/sub/", ""); resp.StatusCode != 403 || strings.Contains(body, "inner-name") {
		t.Fatalf("public /sub/ -> %d %q", resp.StatusCode, body)
	}
	e := events.next(t, "captured static request", func(e Entry) bool { return e.Path == "/" && !e.Replay })
	if e.Status != 200 || e.ResponseBody != "<h1>home</h1>" {
		t.Fatalf("inspector entry %+v", e)
	}
	// /api/replay goes to the built-in server (localPort is the effective port).
	code, rb := h.api(t, "POST", "/api/replay", map[string]any{"method": "GET", "path": "/a.txt"})
	var re Entry
	_ = json.Unmarshal(rb, &re)
	if code != 200 || re.Status != 200 || re.ResponseBody != "plain a" {
		t.Fatalf("replay %d %s", code, rb)
	}
	if s := h.status(t); s.TargetMode != "folder" || s.TargetPath != site || s.LocalPort != st.LocalPort {
		t.Fatalf("status %+v", s)
	}

	// --- switching to a single file closes the folder server and opens a new one
	code, st2, raw := start(map[string]any{"targetMode": "file", "targetPath": solo})
	if code != 200 || st2.TargetMode != "file" || st2.TargetPath != solo {
		t.Fatalf("file start: %d %s", code, raw)
	}
	testutil.Eventually(t, 3*time.Second, "folder server closed on switch", func() bool { return portClosed(folderAddr) })
	fileAddr := "127.0.0.1:" + strconv.Itoa(st2.LocalPort)
	if resp, body = publicDo(t, st2.PublicURL, "GET", "/solo.txt", ""); resp.StatusCode != 200 || body != "just me" {
		t.Fatalf("public /solo.txt -> %d %q", resp.StatusCode, body)
	}
	if resp, _ = publicDo(t, st2.PublicURL, "GET", "/a.txt", ""); resp.StatusCode != 404 {
		t.Fatalf("other path -> %d", resp.StatusCode)
	}

	// --- back to a plain port: no built-in server remains; localPort is the user's
	code, st3, raw := start(map[string]any{"localPort": backendPort})
	if code != 200 || st3.TargetMode != "port" || st3.TargetPath != "" || st3.LocalPort != backendPort {
		t.Fatalf("port start: %d %s", code, raw)
	}
	testutil.Eventually(t, 3*time.Second, "file server closed on switch", func() bool { return portClosed(fileAddr) })

	// --- Stop closes it too
	code, st4, raw := start(map[string]any{"targetMode": "folder", "targetPath": site})
	if code != 200 {
		t.Fatalf("%d %s", code, raw)
	}
	addr4 := "127.0.0.1:" + strconv.Itoa(st4.LocalPort)
	h.api(t, "POST", "/api/tunnel/stop", nil)
	testutil.Eventually(t, 3*time.Second, "server closed on Stop", func() bool { return portClosed(addr4) })

	// --- validation errors are 400 and leave nothing running
	for name, body := range map[string]map[string]any{
		"empty path":      {"targetMode": "folder", "targetPath": ""},
		"missing folder":  {"targetMode": "folder", "targetPath": filepath.Join(site, "nope")},
		"file for folder": {"targetMode": "folder", "targetPath": filepath.Join(site, "a.txt")},
		"folder for file": {"targetMode": "file", "targetPath": site},
		"bad mode":        {"targetMode": "ftp", "targetPath": site},
		"tcp + folder":    {"targetMode": "folder", "targetPath": site, "mode": "tcp"},
	} {
		if code, _, raw := start(body); code != 400 {
			t.Errorf("%s: %d %s, want 400", name, code, raw)
		}
	}
}

func TestStaticServerClosedWhenFirstConnectionFails(t *testing.T) {
	testutil.CheckNoLeaks(t, staticLeakPatterns...)
	site, _ := makeSite(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := NewManager(ctx, quietLog)
	closed := testutil.ClosedPort(t)
	err := m.Start(tunnelConfig{
		Subdomain: "x", Mode: "http", RelayAddr: closed, RelayHost: "127.0.0.1", Token: "t", CertFP: strings.Repeat("ab", 32),
		TargetMode: targetFolder, TargetPath: site,
	})
	if err == nil {
		t.Fatal("connected to a closed port?")
	}
	m.opMu.Lock()
	leftover := m.static
	m.opMu.Unlock()
	if leftover != nil {
		t.Fatalf("file server left running after a failed start (port %d)", leftover.port)
	}
	m.Stop()
}

// ---------------------------------------------------------------- /api/browse

func TestBrowseEndpoint(t *testing.T) {
	old := browseDialog
	defer func() { browseDialog = old }()
	dir := t.TempDir()
	file := filepath.Join(dir, "pick.txt")
	writeFile(t, file, "x")
	h := startClient(t)

	var gotKind string
	answers := map[string]browseResult{
		"ok-folder":  {Status: "ok", Path: dir},
		"ok-file":    {Status: "ok", Path: file},
		"cancelled":  {Status: "cancelled"},
		"unsupp":     {Status: "unsupported", Message: "no dialog; type the path instead"},
		"relative":   {Status: "ok", Path: "pick.txt"},
		"missing":    {Status: "ok", Path: filepath.Join(dir, "gone")},
		"file-as-fo": {Status: "ok", Path: file},
		"dir-as-fi":  {Status: "ok", Path: dir},
	}
	var cur string
	browseDialog = func(_ context.Context, kind string) browseResult { gotKind = kind; return answers[cur] }
	call := func(name, kind string) browseResult {
		t.Helper()
		cur = name
		code, raw := h.api(t, "GET", "/api/browse?kind="+kind, nil)
		if code != 200 {
			t.Fatalf("%s: %d %s", name, code, raw)
		}
		var r browseResult
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := call("ok-folder", "folder"); r.Status != "ok" || r.Path != dir || gotKind != "folder" {
		t.Errorf("%+v kind=%s", r, gotKind)
	}
	if r := call("ok-file", "file"); r.Status != "ok" || r.Path != file || gotKind != "file" {
		t.Errorf("%+v kind=%s", r, gotKind)
	}
	if r := call("cancelled", "file"); r.Status != "cancelled" || r.Path != "" {
		t.Errorf("%+v", r)
	}
	if r := call("unsupp", "folder"); r.Status != "unsupported" || !strings.Contains(r.Message, "type the path") {
		t.Errorf("%+v", r)
	}
	for name, kind := range map[string]string{"relative": "file", "missing": "file", "file-as-fo": "folder", "dir-as-fi": "file"} {
		if r := call(name, kind); r.Status != "error" || r.Path != "" {
			t.Errorf("%s: a bad dialog result must be turned into an error: %+v", name, r)
		}
	}
	for _, bad := range []string{"", "?kind=", "?kind=drive", "?kind=folder%27%3Bcalc"} {
		code, _ := h.api(t, "GET", "/api/browse"+bad, nil)
		if code != 400 {
			t.Errorf("/api/browse%s -> %d, want 400", bad, code)
		}
	}
	if code, _ := h.api(t, "POST", "/api/browse?kind=file", nil); code != 405 {
		t.Errorf("POST -> %d", code)
	}
}

func TestBrowseRefusesSecondConcurrentDialog(t *testing.T) {
	old := browseDialog
	defer func() { browseDialog = old }()
	release, entered := make(chan struct{}), make(chan struct{})
	browseDialog = func(ctx context.Context, kind string) browseResult {
		close(entered)
		<-release
		return browseResult{Status: "cancelled"}
	}
	h := startClient(t)
	done := make(chan int)
	go func() { code, _ := h.api(t, "GET", "/api/browse?kind=file", nil); done <- code }()
	<-entered
	if code, _ := h.api(t, "GET", "/api/browse?kind=file", nil); code != http.StatusConflict {
		t.Errorf("second dialog -> %d, want 409", code)
	}
	close(release)
	if code := <-done; code != 200 {
		t.Errorf("first dialog -> %d", code)
	}
}

// Headless machines are not an error: the UI is told to keep the path box.
func TestNativeBrowseHeadlessIsUnsupportedNotAnError(t *testing.T) {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		t.Skip("headless fallback is the Linux/BSD path")
	}
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	for _, kind := range []string{"folder", "file"} {
		r := nativeBrowse(context.Background(), kind)
		if r.Status != "unsupported" || !strings.Contains(r.Message, "type the path") {
			t.Errorf("%s: %+v", kind, r)
		}
	}
	// With a display but no zenity on PATH it must still not fail.
	t.Setenv("DISPLAY", ":99")
	t.Setenv("PATH", t.TempDir())
	if r := nativeBrowse(context.Background(), "file"); r.Status != "unsupported" {
		t.Errorf("no zenity: %+v", r)
	}
}

func TestErrorPageEscapesDetail(t *testing.T) {
	rec := httptest.NewRecorder()
	writeStaticError(rec, 404, `<script>alert(1)</script>`)
	if strings.Contains(rec.Body.String(), "<script>") || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("%q %v", rec.Body.String(), rec.Header())
	}
}
