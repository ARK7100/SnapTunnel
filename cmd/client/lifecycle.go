package main

// App lifecycle for a windowless desktop program: the Quit button
// (POST /api/shutdown), auto-exit once every Control Panel tab is gone, and
// "already running" detection so a second launch just reopens the panel.

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

const (
	// uiIdleExit is how long the app waits, with no Control Panel tab
	// connected and no tunnel running, before it exits. Long enough to survive
	// a page reload or a browser restoring its session.
	uiIdleExit = 20 * time.Second
	// uiIdleCheck is how often the idle watcher looks.
	uiIdleCheck = 2 * time.Second
)

// uiPresence tracks whether a Control Panel tab is open. An open tab keeps the
// /api/events stream connected (browsers keep it open in background tabs,
// where timers are throttled), and polls /api/status while visible.
type uiPresence struct {
	streams  atomic.Int32 // open /api/events streams
	lastSeen atomic.Int64 // UnixNano of the last API request or stream close
	seen     atomic.Bool  // a tab has connected at least once
}

func (p *uiPresence) touch() {
	p.lastSeen.Store(time.Now().UnixNano())
	p.seen.Store(true)
}

// track wraps the UI router: every request counts as presence, and an events
// stream counts for as long as it stays open.
func (p *uiPresence) track(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		p.touch()
		if r.URL.Path == "/api/events" {
			p.streams.Add(1)
			defer func() { p.streams.Add(-1); p.touch() }()
		}
		next.ServeHTTP(w, r)
	})
}

// idle reports how long no tab has been connected. ok is false while a tab
// is connected, or if no tab ever connected (headless / -no-browser use).
func (p *uiPresence) idle(now time.Time) (d time.Duration, ok bool) {
	if !p.seen.Load() || p.streams.Load() > 0 {
		return 0, false
	}
	return now.Sub(time.Unix(0, p.lastSeen.Load())), true
}

// tunnelActive reports whether a tunnel is running or trying to connect.
func (m *Manager) tunnelActive() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state != "stopped"
}

// handleShutdown is the Quit button: POST /api/shutdown stops any tunnel and
// exits the program. It sits behind guard like every other API call, so only
// the Control Panel itself (same origin) or a local process can call it.
func (m *Manager) handleShutdown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		jsonError(w, http.StatusMethodNotAllowed, "use POST")
		return
	}
	if m.quit == nil {
		jsonError(w, http.StatusServiceUnavailable, "shutdown is not available")
		return
	}
	wasRunning := m.tunnelActive()
	m.log.Info("quit requested from the Control Panel", "tunnel_was_running", wasRunning)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "wasRunning": wasRunning})
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	quit := m.quit
	time.AfterFunc(150*time.Millisecond, quit) // let the reply reach the browser first
}

// watchIdle exits the program (through quit) once no Control Panel tab has
// been connected for uiIdleExit and no tunnel is running. A live tunnel is
// never cut because a tab was closed: the page warns before closing, and the
// tunnel keeps serving until Stop or Quit.
func watchIdle(ctx context.Context, mgr *Manager, log *slog.Logger, quit func()) {
	t := time.NewTicker(uiIdleCheck)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if d, ok := mgr.ui.idle(now); ok && d >= uiIdleExit && !mgr.tunnelActive() {
				log.Info("Control Panel closed and no tunnel running: exiting", "idle", d.Round(time.Second))
				quit()
				return
			}
		}
	}
}

// existingInstance reports whether uiURL already serves a Snap Tunnel Control
// Panel (a second launch then just reopens it instead of failing silently).
func existingInstance(uiURL string) bool {
	c := &http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get(uiURL + "/api/status")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var st struct {
		State *string `json:"state"`
	}
	return resp.StatusCode == http.StatusOK && json.NewDecoder(resp.Body).Decode(&st) == nil && st.State != nil
}

// loopbackUIHost turns the -ui listen address into a host:port a local
// browser can open (":4040" and "0.0.0.0:4040" become "127.0.0.1:4040").
func loopbackUIHost(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}
