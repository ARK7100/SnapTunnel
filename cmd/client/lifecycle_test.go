package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestShutdownEndpoint(t *testing.T) {
	m := NewManager(context.Background(), quietLog)
	quit := make(chan struct{})
	m.quit = func() { close(quit) }
	h := newUIHandler(m, "127.0.0.1:4040")

	do := func(method string, hdr map[string]string) int {
		req := httptest.NewRequest(method, "http://127.0.0.1:4040/api/shutdown", nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	if code := do(http.MethodGet, nil); code != http.StatusMethodNotAllowed {
		t.Fatalf("GET: %d", code)
	}
	if code := do(http.MethodPost, map[string]string{"Origin": "https://evil.example"}); code != http.StatusForbidden {
		t.Fatalf("cross-origin POST: %d", code)
	}
	if code := do(http.MethodPost, map[string]string{"Sec-Fetch-Site": "cross-site"}); code != http.StatusForbidden {
		t.Fatalf("cross-site POST: %d", code)
	}
	select {
	case <-quit:
		t.Fatal("a rejected request quit the program")
	case <-time.After(250 * time.Millisecond):
	}
	if code := do(http.MethodPost, map[string]string{"Origin": "http://127.0.0.1:4040"}); code != http.StatusOK {
		t.Fatalf("same-origin POST: %d", code)
	}
	select {
	case <-quit:
	case <-time.After(2 * time.Second):
		t.Fatal("quit was not called")
	}
}

func TestShutdownUnavailableWithoutQuit(t *testing.T) {
	m := NewManager(context.Background(), quietLog)
	rec := httptest.NewRecorder()
	newUIHandler(m, "127.0.0.1:4040").ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4040/api/shutdown", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("code %d", rec.Code)
	}
}

func TestUIPresence(t *testing.T) {
	var p uiPresence
	if _, ok := p.idle(time.Now()); ok {
		t.Fatal("idle before any tab connected: auto-exit must not arm in headless use")
	}
	block := make(chan struct{})
	entered := make(chan struct{})
	h := p.track(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/events" {
			close(entered)
			<-block
		}
	}))
	done := make(chan struct{})
	go func() {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/events", nil))
		close(done)
	}()
	<-entered
	if _, ok := p.idle(time.Now().Add(time.Hour)); ok {
		t.Fatal("idle while an events stream is open")
	}
	close(block)
	<-done
	d, ok := p.idle(time.Now().Add(30 * time.Second))
	if !ok || d < 29*time.Second {
		t.Fatalf("after the tab closed: idle=%v ok=%v", d, ok)
	}
	// Static assets do not count as presence; API calls do.
	var q uiPresence
	q.track(http.NotFoundHandler()).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	if q.seen.Load() {
		t.Fatal("loading the page alone armed auto-exit")
	}
}

func TestWatchIdleKeepsRunningTunnel(t *testing.T) {
	m := NewManager(context.Background(), quietLog)
	m.ui.touch()
	m.ui.lastSeen.Store(time.Now().Add(-time.Hour).UnixNano())
	m.mu.Lock()
	m.state = "connected"
	m.mu.Unlock()
	if !m.tunnelActive() {
		t.Fatal("tunnelActive false while connected")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	quit := make(chan struct{})
	go watchIdle(ctx, m, quietLog, func() { close(quit) })
	select {
	case <-quit:
		t.Fatal("auto-exit cut a running tunnel")
	case <-time.After(uiIdleCheck + 500*time.Millisecond):
	}
	m.mu.Lock()
	m.state = "stopped"
	m.mu.Unlock()
	select {
	case <-quit:
	case <-time.After(uiIdleCheck * 3):
		t.Fatal("did not exit once the tunnel stopped and no tab was open")
	}
}

func TestLoopbackUIHost(t *testing.T) {
	for in, want := range map[string]string{
		"127.0.0.1:4040": "127.0.0.1:4040",
		":4040":          "127.0.0.1:4040",
		"0.0.0.0:4040":   "127.0.0.1:4040",
		"[::1]:4040":     "[::1]:4040",
	} {
		if got := loopbackUIHost(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
	if !strings.HasPrefix(logFileName, "snaptunnel") {
		t.Fatal("unexpected log file name")
	}
}

// A saved relay in the fallback folder (…/mytunnel/) loads when the main one is
// absent, and Forget removes it too.
func TestSavedRelayFallbackFolder(t *testing.T) {
	cfg := t.TempDir()
	t.Setenv("AppData", cfg)         // Windows
	t.Setenv("XDG_CONFIG_HOME", cfg) // Linux / BSD
	t.Setenv("HOME", cfg)            // macOS: $HOME/Library/Application Support
	t.Setenv(savedRelayEnv, "")
	old := savedRelayPathOverride
	savedRelayPathOverride = ""
	t.Cleanup(func() { savedRelayPathOverride = old })

	dir, err := os.UserConfigDir()
	if err != nil {
		t.Skip(err)
	}
	alt := filepath.Join(dir, altDirName, savedRelayFile)
	if err := os.MkdirAll(filepath.Dir(alt), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(alt, []byte(`{"relayAddr":"relay.example.com:9000","token":"t"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := loadSavedRelay()
	if err != nil || s == nil || s.RelayAddr != "relay.example.com:9000" {
		t.Fatalf("fallback file not loaded: %+v %v", s, err)
	}
	if p, _ := savedRelayPath(); filepath.Base(filepath.Dir(p)) != configDirName {
		t.Fatalf("new saves go to %s", p)
	}
	if err := deleteSavedRelay(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(alt); !os.IsNotExist(err) {
		t.Fatalf("Forget left the fallback file: %v", err)
	}
}
