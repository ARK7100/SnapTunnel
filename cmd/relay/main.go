// Command relay is the public side of Snap Tunnel (relay.exe).
//
//	:9000  TLS 1.3 control + tunnel edge  (Snap Tunnel clients connect here)
//	:8080  Layer 7 HTTP edge              (Host-header subdomain routing)
//	:8081  Layer 4 raw TCP edge           (forwarded into the active TCP tunnel)
//
// Tunnel registration is authenticated with a shared token (-token /
// MYTUNNEL_TOKEN, auto-generated when absent) and clients pin the relay's TLS
// certificate by its SHA-256 fingerprint, which is printed on startup.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"log/slog"
	"math"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"snaptunnel/internal/pairlink"
	"snaptunnel/protocol"
)

const (
	modeHTTP = "http"
	modeTCP  = "tcp"

	handshakeTimeout = 10 * time.Second
	// headTimeout bounds reading one request head (and the first byte of a new
	// connection). It is never applied to bodies or responses.
	headTimeout  = 15 * time.Second
	maxHeadBytes = 32 << 10
	// defaultIdleTimeout is how long a keep-alive public connection may sit
	// with no bytes moving in either direction before it is closed.
	defaultIdleTimeout = 60 * time.Second
	// The client PINGs every 5s; if nothing at all arrives for 45s the
	// tunnel is a half-open ghost and is reaped so the name becomes free.
	tunnelIdleTimeout = 45 * time.Second
	// ghostProbeTimeout is how long an existing tunnel gets to answer a PING
	// before a different client may take over its subdomain.
	ghostProbeTimeout = 2 * time.Second
)

var subdomainRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)

// ------------------------------------------------------------------ wire types

type registerRequest struct {
	Subdomain string `json:"subdomain"`
	Mode      string `json:"mode"`
	Token     string `json:"token,omitempty"`
	// ClientID identifies one Snap Tunnel run; it stays the same across that
	// run's automatic reconnects, which lets the relay tell "my own stale
	// session" from "somebody else's live tunnel".
	ClientID string `json:"clientId,omitempty"`
}

type registerResponse struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	// Code is an HTTP-style status for refusals: 401 bad/missing token,
	// 409 subdomain held by a live tunnel of another client.
	Code      int    `json:"code,omitempty"`
	Subdomain string `json:"subdomain,omitempty"`
	Mode      string `json:"mode,omitempty"`
	HTTPPort  int    `json:"httpPort,omitempty"`
	TCPPort   int    `json:"tcpPort,omitempty"`
	// PublicDomain / PublicScheme are set only when the operator passed
	// -public-domain: connected clients inherit the real (HTTPS) public URL
	// "<scheme>://<subdomain>.<domain>" instead of building a nip.io one.
	PublicDomain string `json:"publicDomain,omitempty"`
	PublicScheme string `json:"publicScheme,omitempty"`
}

// -------------------------------------------------------------------- registry

type tunnel struct {
	name     string
	mode     string
	remote   string
	clientID string   // registering client's run id ("" = unknown)
	conn     net.Conn // control connection; closed to evict the tunnel
	since    time.Time
	sess     atomic.Pointer[protocol.Session]
	conns    atomic.Int64
	active   atomic.Int64

	// ready is closed once registration has finished (session published or
	// registration abandoned). The client is told "ok" a moment BEFORE the
	// session is published, so a request racing that window waits on ready
	// instead of getting a false "tunnel offline".
	ready     chan struct{}
	readyOnce sync.Once
}

func newTunnel(name, mode, remote string) *tunnel {
	return &tunnel{name: name, mode: mode, remote: remote, since: time.Now(), ready: make(chan struct{})}
}

func (t *tunnel) session() *protocol.Session { return t.sess.Load() }

// evict tears the tunnel down from the outside (takeover of its subdomain).
// It also works while registration is still completing, because closing the
// control connection makes the registering goroutine's session fail at once.
func (t *tunnel) evict() {
	if s := t.session(); s != nil {
		s.Close()
	}
	if t.conn != nil {
		_ = t.conn.Close()
	}
}

func (t *tunnel) markReady() { t.readyOnce.Do(func() { close(t.ready) }) }

func (t *tunnel) pending() bool {
	if t.ready == nil {
		return false
	}
	select {
	case <-t.ready:
		return false
	default:
		return true
	}
}

// awaitSession returns the tunnel's session, waiting up to d for a
// registration that is still completing.
func (t *tunnel) awaitSession(d time.Duration) *protocol.Session {
	if s := t.session(); s != nil || t.ready == nil {
		return s
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-t.ready:
	case <-timer.C:
	}
	return t.session()
}

const registrationGrace = 2 * time.Second

type registry struct {
	mu sync.RWMutex
	m  map[string]*tunnel
}

func newRegistry() *registry { return &registry{m: make(map[string]*tunnel)} }

var errDuplicate = errors.New("subdomain already in use")

// add atomically checks for a duplicate and inserts.
func (r *registry) add(t *tunnel) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.m[t.name]; ok {
		return errDuplicate
	}
	r.m[t.name] = t
	return nil
}

// replace swaps nu in for old, only if old is still the registered tunnel for
// the name (so two takeovers cannot both win).
func (r *registry) replace(old, nu *tunnel) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.m[nu.name] != old {
		return false
	}
	r.m[nu.name] = nu
	return true
}

// remove deletes t only if it is still the registered tunnel for its name.
func (r *registry) remove(t *tunnel) {
	r.mu.Lock()
	if r.m[t.name] == t {
		delete(r.m, t.name)
	}
	r.mu.Unlock()
}

func (r *registry) get(name string) (*tunnel, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.m[name]
	return t, ok
}

// firstTCP returns the longest-registered active TCP-mode tunnel.
func (r *registry) firstTCP() *tunnel {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var best *tunnel
	for _, t := range r.m {
		if t.mode != modeTCP || t.session() == nil {
			continue
		}
		if best == nil || t.since.Before(best.since) {
			best = t
		}
	}
	return best
}

// pendingTCP returns the longest-registered TCP-mode tunnel whose
// registration is still completing (used only when no TCP tunnel is active).
func (r *registry) pendingTCP() *tunnel {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var best *tunnel
	for _, t := range r.m {
		if t.mode != modeTCP || !t.pending() {
			continue
		}
		if best == nil || t.since.Before(best.since) {
			best = t
		}
	}
	return best
}

func (r *registry) count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.m)
}

// ---------------------------------------------------------------------- server

type server struct {
	log      *slog.Logger
	reg      *registry
	httpPort int
	tcpPort  int

	// Authentication. Registration needs token unless token is empty AND
	// allowUnauth is set (the explicit -allow-unauthenticated escape hatch); a
	// server with neither refuses every registration.
	token       string
	allowUnauth bool

	// Limits and timeouts; zero values mean "unlimited" / "off" (the flags
	// supply the production defaults).
	maxConns    int           // concurrent public HTTP+TCP connections
	maxStreams  int           // concurrent streams per tunnel
	respTimeout time.Duration // wait for the first response bytes (HTTP) before 504
	idleTimeout time.Duration // keep-alive idle limit (0 = defaultIdleTimeout)
	probeWait   time.Duration // ghost probe timeout (0 = ghostProbeTimeout)
	limiter     *rateLimiter  // per-IP request limiter (nil = off)

	// publicDomain/publicScheme describe the operator's real public URL (see
	// registerResponse); trustProxy makes the rate limiter key on the client IP
	// a trusted reverse proxy forwarded (see rateLimitKey).
	publicDomain string
	publicScheme string
	trustProxy   bool

	// Optional HTTP Basic auth on the public HTTP edge.
	basicUser, basicPass string
	basicAuth            bool

	pubConns atomic.Int64

	wg sync.WaitGroup

	connMu   sync.Mutex
	conns    map[net.Conn]struct{}
	shutting bool
}

// secureEqual compares two secrets in constant time. Both sides are hashed
// first so the comparison also does not leak the secret's length.
func secureEqual(a, b string) bool {
	ha, hb := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

// authorize validates the registration token.
func (s *server) authorize(tok string) error {
	switch {
	case s.token != "":
		if tok == "" {
			return errors.New("unauthorized: auth token required (use -token or MYTUNNEL_TOKEN)")
		}
		if !secureEqual(tok, s.token) {
			return errors.New("unauthorized: invalid auth token")
		}
	case !s.allowUnauth:
		return errors.New("unauthorized: relay has no auth token configured")
	}
	return nil
}

func (s *server) idle() time.Duration {
	if s.idleTimeout > 0 {
		return s.idleTimeout
	}
	return defaultIdleTimeout
}

func (s *server) probeTimeout() time.Duration {
	if s.probeWait > 0 {
		return s.probeWait
	}
	return ghostProbeTimeout
}

// acquireConn reserves one slot of the public-connection budget.
func (s *server) acquireConn() bool {
	n := s.pubConns.Add(1)
	if s.maxConns > 0 && n > int64(s.maxConns) {
		s.pubConns.Add(-1)
		return false
	}
	return true
}

func (s *server) releaseConn() { s.pubConns.Add(-1) }

// reserveStream reserves one of t's concurrent-stream slots; the caller must
// release it with t.active.Add(-1) when the stream ends (or never opens).
func (s *server) reserveStream(t *tunnel) bool {
	n := t.active.Add(1)
	if s.maxStreams > 0 && n > int64(s.maxStreams) {
		t.active.Add(-1)
		return false
	}
	return true
}

// basicOK reports whether req satisfies the optional Basic auth requirement.
func (s *server) basicOK(req *http.Request) bool {
	if !s.basicAuth {
		return true
	}
	u, p, ok := req.BasicAuth()
	uOK, pOK := secureEqual(u, s.basicUser), secureEqual(p, s.basicPass)
	return ok && uOK && pOK
}

func (s *server) track(c net.Conn) bool {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.shutting {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *server) untrack(c net.Conn) {
	s.connMu.Lock()
	delete(s.conns, c)
	s.connMu.Unlock()
}

func (s *server) closeAll() {
	s.connMu.Lock()
	s.shutting = true
	for c := range s.conns {
		_ = c.Close()
	}
	s.connMu.Unlock()
}

// serve runs an accept loop until ln is closed.
func (s *server) serve(ctx context.Context, name string, ln net.Listener, handle func(context.Context, net.Conn)) {
	defer s.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			s.log.Warn("accept failed", "listener", name, "err", err)
			select { // back off so EMFILE style errors do not spin the CPU
			case <-time.After(50 * time.Millisecond):
			case <-ctx.Done():
				return
			}
			continue
		}
		if !s.track(c) {
			_ = c.Close()
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer s.untrack(c)
			defer c.Close()
			handle(ctx, c)
		}(c)
	}
}

// ------------------------------------------------------------ tunnel (:9000)

func readLine(r io.Reader, limit int) ([]byte, error) {
	var buf []byte
	var b [1]byte
	for len(buf) < limit {
		n, err := r.Read(b[:])
		if n == 1 {
			if b[0] == '\n' {
				return bytes.TrimRight(buf, "\r"), nil
			}
			buf = append(buf, b[0])
		}
		if err != nil {
			return nil, err
		}
	}
	return nil, errors.New("line too long")
}

func writeJSONLine(c net.Conn, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_ = c.SetWriteDeadline(time.Now().Add(handshakeTimeout))
	_, err = c.Write(append(b, '\n'))
	return err
}

// claimName registers t under its subdomain. If the name is taken it decides
// whether the holder is a stale session that may be evicted:
//
//   - same clientID: the holder is this client's own previous connection (it
//     reconnected before the relay noticed the old one died) -> evict at once;
//   - different clientID: PING the holder. No PONG within the probe timeout
//     means a half-open ghost -> evict. A PONG means a live tunnel owned by
//     someone else -> errDuplicate.
func (s *server) claimName(t *tunnel, log *slog.Logger) error {
	for attempt := 0; attempt < 4; attempt++ {
		err := s.reg.add(t)
		if err == nil {
			return nil
		}
		old, ok := s.reg.get(t.name)
		if !ok {
			continue // released in the meantime
		}
		if t.clientID != "" && old.clientID == t.clientID {
			if s.reg.replace(old, t) {
				log.Info("takeover: same client reconnected", "subdomain", t.name)
				old.evict()
				return nil
			}
			continue
		}
		sess := old.awaitSession(registrationGrace)
		if sess != nil {
			if rtt, perr := sess.Ping(s.probeTimeout()); perr == nil {
				log.Info("subdomain held by a live tunnel", "subdomain", t.name, "probe_rtt", rtt.Round(time.Millisecond))
				return errDuplicate
			}
		}
		if s.reg.replace(old, t) {
			log.Warn("takeover: existing tunnel did not answer PING, evicting ghost", "subdomain", t.name)
			old.evict()
			return nil
		}
	}
	return errDuplicate
}

func (s *server) handleTunnel(ctx context.Context, c net.Conn) {
	remote := c.RemoteAddr().String()
	log := s.log.With("remote", remote)

	tc, ok := c.(*tls.Conn)
	if !ok {
		return
	}
	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	err := tc.HandshakeContext(hctx)
	cancel()
	if err != nil {
		log.Debug("tls handshake failed", "err", err)
		return
	}

	_ = tc.SetReadDeadline(time.Now().Add(handshakeTimeout))
	line, err := readLine(tc, 4096)
	if err != nil {
		log.Debug("registration read failed", "err", err)
		return
	}
	var req registerRequest
	if err := json.Unmarshal(line, &req); err != nil {
		_ = writeJSONLine(tc, registerResponse{Error: "malformed registration"})
		log.Warn("malformed registration", "err", err)
		return
	}
	// Authenticate before anything else so an unauthenticated peer learns
	// nothing about which names exist or what is valid.
	if err := s.authorize(req.Token); err != nil {
		_ = writeJSONLine(tc, registerResponse{Error: err.Error(), Code: http.StatusUnauthorized})
		log.Warn("rejected: authentication failed", "reason", err)
		return
	}
	req.Subdomain = strings.ToLower(strings.TrimSpace(req.Subdomain))
	req.Mode = strings.ToLower(strings.TrimSpace(req.Mode))
	req.ClientID = strings.TrimSpace(req.ClientID)
	if len(req.ClientID) > 64 {
		req.ClientID = req.ClientID[:64]
	}
	if req.Mode == "" {
		req.Mode = modeHTTP
	}
	switch {
	case req.Mode != modeHTTP && req.Mode != modeTCP:
		_ = writeJSONLine(tc, registerResponse{Error: `mode must be "http" or "tcp"`})
		log.Warn("rejected: bad mode", "mode", req.Mode)
		return
	case !subdomainRE.MatchString(req.Subdomain):
		_ = writeJSONLine(tc, registerResponse{Error: "invalid subdomain (use 1-32 chars: a-z, 0-9, '-')"})
		log.Warn("rejected: bad subdomain", "subdomain", req.Subdomain)
		return
	}

	t := newTunnel(req.Subdomain, req.Mode, remote)
	t.clientID, t.conn = req.ClientID, tc
	if err := s.claimName(t, log); err != nil {
		_ = writeJSONLine(tc, registerResponse{
			Error: fmt.Sprintf("subdomain %q is already in use", req.Subdomain), Code: http.StatusConflict,
		})
		log.Warn("rejected: duplicate subdomain", "subdomain", req.Subdomain, "mode", req.Mode)
		return
	}
	// From here on the name is reserved; make sure it is released again.
	defer s.reg.remove(t)
	defer t.markReady() // wake waiters if registration is abandoned

	if err := writeJSONLine(tc, registerResponse{
		OK: true, Subdomain: t.name, Mode: t.mode, HTTPPort: s.httpPort, TCPPort: s.tcpPort,
		PublicDomain: s.publicDomain, PublicScheme: s.publicScheme,
	}); err != nil {
		log.Warn("registration reply failed", "err", err)
		return
	}
	_ = tc.SetDeadline(time.Time{})

	sess := protocol.NewSession(tc, protocol.Config{
		Server:          true,
		IdleTimeout:     tunnelIdleTimeout,
		DisallowInbound: true,
	})
	t.sess.Store(sess)
	t.markReady()
	log.Info("tunnel registered", "subdomain", t.name, "mode", t.mode, "active_tunnels", s.reg.count())

	select {
	case <-sess.Done():
	case <-ctx.Done():
		sess.Close()
	}
	rx, tx := sess.Bytes()
	log.Info("tunnel closed",
		"subdomain", t.name, "mode", t.mode,
		"uptime", time.Since(t.since).Round(time.Millisecond),
		"public_conns", t.conns.Load(), "bytes_from_client", rx, "bytes_to_client", tx,
		"reason", sess.Err())
}

// -------------------------------------------------------- shared proxy code

var bufPool = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}

func copyBuf(dst io.Writer, src io.Reader) (written int64, err error) {
	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	buf := *bp
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			w, werr := dst.Write(buf[:n])
			written += int64(w)
			if werr != nil {
				return written, werr
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return written, nil
			}
			return written, rerr
		}
	}
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// bridge shuttles bytes between a public connection and a tunnel stream until
// both directions are finished. up = public->tunnel, down = tunnel->public.
//
// fullCloseOnDownEOF=true (HTTP): once the tunnel side is done the exchange is
// over, so everything is torn down. false (raw TCP): a half-close is
// propagated and the other direction is allowed to finish.
//
// bridge never closes conn, so the caller can still write an error page.
func bridge(conn net.Conn, st *protocol.Stream, fullCloseOnDownEOF bool) (up, down int64) {
	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		n, err := copyBuf(st, conn)
		up = n
		if err == nil {
			_ = st.CloseWrite() // public peer half-closed
		} else {
			_ = st.Close()
		}
	}()

	n, err := copyBuf(conn, st)
	down = n
	if err != nil || fullCloseOnDownEOF || st.PeerClosed() {
		_ = st.Close()
		_ = conn.SetReadDeadline(time.Unix(1, 0)) // unblock the upstream copier
	} else {
		closeWrite(conn)
	}
	<-upDone
	return up, down
}

// -------------------------------------------------------------- HTTP (:8080)

const errorPage = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>%[1]d %[2]s</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;
font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#e6e9ef;
background:radial-gradient(1200px 600px at 20%% -10%%,#2b1d3a 0%%,transparent 60%%),#0f1117}
.card{max-width:560px;width:100%%;background:#171a23;border:1px solid #272b38;border-radius:16px;
padding:36px 32px;box-shadow:0 20px 60px rgba(0,0,0,.45)}
.code{display:inline-block;font:600 13px/1 ui-monospace,Consolas,monospace;letter-spacing:.08em;
color:#ff8a8a;background:rgba(255,92,92,.12);border:1px solid rgba(255,92,92,.3);
padding:6px 10px;border-radius:999px}
h1{margin:18px 0 8px;font-size:26px;letter-spacing:-.01em}
p{margin:0 0 12px;color:#aab1c2}
code{font-family:ui-monospace,Consolas,monospace;background:#0f1117;border:1px solid #272b38;
padding:2px 6px;border-radius:6px;color:#e6e9ef}
ul{margin:14px 0 0;padding-left:20px;color:#aab1c2}
footer{margin-top:26px;font-size:12px;color:#6b7285}
</style></head><body><main class="card">
<span class="code">%[1]d</span>
<h1>%[2]s</h1>
<p>%[3]s</p>
%[4]s
<footer>Snap Tunnel relay</footer>
</main></body></html>`

func writeErrorPage(c net.Conn, status int, title, detail string, hints ...string) {
	writeErrorPageH(c, status, title, detail, nil, hints...)
}

// writeErrorPageH is writeErrorPage plus extra response headers (for example
// WWW-Authenticate or Retry-After).
func writeErrorPageH(c net.Conn, status int, title, detail string, extra http.Header, hints ...string) {
	var ul string
	if len(hints) > 0 {
		var sb strings.Builder
		sb.WriteString("<ul>")
		for _, h := range hints {
			sb.WriteString("<li>" + html.EscapeString(h) + "</li>")
		}
		sb.WriteString("</ul>")
		ul = sb.String()
	}
	body := fmt.Sprintf(errorPage, status, html.EscapeString(title), detail, ul)
	var resp bytes.Buffer
	fmt.Fprintf(&resp, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	resp.WriteString("Content-Type: text/html; charset=utf-8\r\n")
	for k, vs := range extra {
		for _, v := range vs {
			fmt.Fprintf(&resp, "%s: %s\r\n", k, v)
		}
	}
	fmt.Fprintf(&resp, "Content-Length: %d\r\n", len(body))
	resp.WriteString("Cache-Control: no-store\r\nConnection: close\r\n\r\n")
	resp.WriteString(body)
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = c.Write(resp.Bytes())
}

var (
	errHeadTooLarge = errors.New("request head too large")
	errBadChunk     = errors.New("malformed chunked request body")
)

const maxChunkLine = 4096

// readRequestHead reads one HTTP/1.x request head (request line, header
// fields and the terminating empty line) and returns its exact bytes. Empty
// lines before the request line are skipped (RFC 9112 §2.2). The head may be
// at most limit bytes; br's buffer must be larger than limit. On error the
// bytes read so far are returned so the caller can tell an idle close from a
// truncated request.
//
// It only delimits the head; it does not validate message framing. Note that
// http.ReadRequest does NOT reject a head carrying both Transfer-Encoding and
// Content-Length: it silently drops Content-Length from req.Header. Since the
// head is forwarded verbatim, such a request is a request-smuggling vector
// (the relay would frame the body as chunked, the local app by length), so
// handleHTTP refuses it with hasConflictingFraming before forwarding anything.
func readRequestHead(br *bufio.Reader, limit int) ([]byte, error) {
	var head []byte
	for {
		line, err := br.ReadSlice('\n')
		if len(head)+len(line) > limit || err == bufio.ErrBufferFull {
			return append(head, line...), errHeadTooLarge
		}
		if err != nil {
			return append(head, line...), err
		}
		if isBlankLine(line) {
			if len(head) == 0 {
				continue
			}
			return append(head, line...), nil
		}
		head = append(head, line...)
	}
}

// hasConflictingFraming reports whether the raw request head declares both
// Transfer-Encoding and Content-Length (RFC 9112 §6.1: a recipient MAY reject
// such a message, and for a proxy that forwards it verbatim it MUST).
func hasConflictingFraming(head []byte) bool {
	var te, cl bool
	for i, line := range bytes.Split(head, []byte("\n")) {
		if i == 0 || len(line) == 0 || line[0] == ' ' || line[0] == '\t' {
			continue // request line / obs-fold continuation
		}
		name, _, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(string(name))) {
		case "transfer-encoding":
			te = true
		case "content-length":
			cl = true
		}
	}
	return te && cl
}

func isBlankLine(l []byte) bool {
	return (len(l) == 1 && l[0] == '\n') || (len(l) == 2 && l[0] == '\r' && l[1] == '\n')
}

func readCRLFLine(br *bufio.Reader) ([]byte, error) {
	line, err := br.ReadSlice('\n')
	if err == bufio.ErrBufferFull || len(line) > maxChunkLine {
		return nil, errBadChunk
	}
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), line...), nil
}

func parseChunkSize(line []byte) (int64, error) {
	s := strings.TrimRight(string(line), "\r\n")
	if i := strings.IndexByte(s, ';'); i >= 0 { // chunk extensions
		s = s[:i]
	}
	s = strings.TrimRight(s, " \t")
	if s == "" || len(s) > 15 {
		return 0, errBadChunk
	}
	n, err := strconv.ParseUint(s, 16, 63)
	if err != nil {
		return 0, errBadChunk
	}
	return int64(n), nil
}

// copyChunked forwards one chunked body (chunks, last-chunk and trailer
// section) byte for byte, stopping exactly at its end.
func copyChunked(dst io.Writer, br *bufio.Reader) (int64, error) {
	var total int64
	write := func(b []byte) error {
		n, err := dst.Write(b)
		total += int64(n)
		return err
	}
	for {
		line, err := readCRLFLine(br)
		if err != nil {
			return total, err
		}
		size, err := parseChunkSize(line)
		if err != nil {
			return total, err
		}
		if err := write(line); err != nil {
			return total, err
		}
		if size == 0 {
			break
		}
		n, err := io.CopyN(dst, br, size)
		total += n
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return total, err
		}
		crlf, err := readCRLFLine(br)
		if err != nil {
			return total, err
		}
		if !isBlankLine(crlf) {
			return total, errBadChunk
		}
		if err := write(crlf); err != nil {
			return total, err
		}
	}
	for trailer := 0; ; { // trailer fields, then the final empty line
		line, err := readCRLFLine(br)
		if err != nil {
			return total, err
		}
		if trailer += len(line); trailer > maxHeadBytes {
			return total, errHeadTooLarge
		}
		if err := write(line); err != nil {
			return total, err
		}
		if isBlankLine(line) {
			return total, nil
		}
	}
}

// copyRequestBody forwards exactly one request body using the framing its
// head declares (RFC 9112 §6). http.ReadRequest has rejected unsupported or
// malformed framing, and handleHTTP has already refused heads that declare
// both Transfer-Encoding and Content-Length (hasConflictingFraming), which
// http.ReadRequest alone lets through. A request with neither header has no
// body.
func copyRequestBody(dst io.Writer, br *bufio.Reader, req *http.Request) (int64, error) {
	if len(req.TransferEncoding) > 0 {
		return copyChunked(dst, br)
	}
	if req.ContentLength > 0 {
		n, err := io.CopyN(dst, br, req.ContentLength)
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return n, err
	}
	return 0, nil
}

func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// isRawSwitch reports whether the bytes after this request are no longer
// HTTP/1.x requests (WebSocket and other upgrades, CONNECT).
func isRawSwitch(req *http.Request) bool {
	return req.Method == http.MethodConnect ||
		(headerHasToken(req.Header, "Connection", "upgrade") && req.Header.Get("Upgrade") != "")
}

// upstream is one tunnel stream carrying one or more consecutive requests of
// a public connection, plus the goroutine copying responses back.
type upstream struct {
	t    *tunnel
	st   *protocol.Stream
	done chan struct{}

	down int64 // response bytes delivered; valid once done is closed
	err  error // copy error; valid once done is closed

	switching bool // guarded by httpConn.mu: the request side is ending this stream

	rx       atomic.Int64 // response bytes written to the public connection so far
	timedOut atomic.Bool  // the response deadline expired and a 504 was written
	timer    *time.Timer  // response-header timer; owned by the request goroutine
}

// httpConn is the state of one public connection on the HTTP edge.
//
// Requests are framed (head + Content-Length / chunked body) so that EACH
// request is routed by its own Host header: a keep-alive or pipelined
// connection carrying requests for several subdomains is switched between
// tunnels instead of sending everything to whichever tunnel served the first
// request. Bytes are still forwarded verbatim; responses are never parsed.
// When the tunnel changes, the current stream is half-closed and its
// responses are fully delivered before the next tunnel is opened, which keeps
// HTTP/1.1 response ordering intact.
type httpConn struct {
	s      *server
	c      net.Conn
	remote string
	log    *slog.Logger

	up                 *upstream // owned by the request goroutine
	bytesUp, bytesDown int64

	mu    sync.Mutex
	ended bool // a response stream ended on its own: the connection is done

	// wmu serialises writes to c between the response copier and the 504
	// writer, so an error page can never interleave with response bytes.
	wmu sync.Mutex
	// lastActive is the UnixNano time of the last byte moved in either
	// direction; the idle deadline is measured from it.
	lastActive atomic.Int64
}

func (hc *httpConn) touch() { hc.lastActive.Store(time.Now().UnixNano()) }

func (hc *httpConn) sinceActive() time.Duration {
	return time.Since(time.Unix(0, hc.lastActive.Load()))
}

func (hc *httpConn) isEnded() bool {
	hc.mu.Lock()
	defer hc.mu.Unlock()
	return hc.ended
}

var errConnEnded = errors.New("connection ended")

// setReadDeadline arms the public connection's read deadline unless the
// response side has already ended the exchange (copyDown then owns the
// deadline: it uses a past one to unblock the request reader, and must not be
// overwritten).
func (hc *httpConn) setReadDeadline(t time.Time) bool {
	hc.mu.Lock()
	defer hc.mu.Unlock()
	if hc.ended {
		return false
	}
	_ = hc.c.SetReadDeadline(t)
	return true
}

// downWriter is the writer the response copier uses: it serialises with the
// 504 writer, refuses to write once a 504 went out, and records progress.
type downWriter struct {
	hc *httpConn
	u  *upstream
}

var errRespTimeout = errors.New("upstream response timeout")

func (w downWriter) Write(p []byte) (int, error) {
	w.hc.wmu.Lock()
	defer w.hc.wmu.Unlock()
	if w.u.timedOut.Load() {
		return 0, errRespTimeout
	}
	n, err := w.hc.c.Write(p)
	if n > 0 {
		w.u.rx.Add(int64(n))
		w.hc.touch()
	}
	return n, err
}

func (hc *httpConn) copyDown(u *upstream) {
	n, err := copyBuf(downWriter{hc, u}, u.st)
	u.down, u.err = n, err
	hc.mu.Lock()
	if !u.switching {
		// The tunnel side finished on its own (the local app closed the
		// connection, the tunnel died, or the public client went away): the
		// exchange is over, so tear everything down like a closed socket.
		hc.ended = true
		_ = u.st.Close()
		_ = hc.c.SetReadDeadline(time.Unix(1, 0)) // unblock the request reader
	}
	hc.mu.Unlock()
	close(u.done)
}

// armRespTimer starts the "no response yet" clock for the request that was
// just forwarded in full. If no response byte has reached the public
// connection when it fires, the stream is closed and a 504 is written. The
// timer is moot once bytes flow (it compares progress, not elapsed time), and
// it is not used for upgrades (WebSocket and friends are opaque pipes).
func (hc *httpConn) armRespTimer(req *http.Request) {
	u := hc.up
	if u == nil {
		return
	}
	hc.stopRespTimer()
	d := hc.s.respTimeout
	if d <= 0 || isRawSwitch(req) {
		return
	}
	base := u.rx.Load()
	u.timer = time.AfterFunc(d, func() { hc.onRespTimeout(u, base) })
}

func (hc *httpConn) stopRespTimer() {
	if u := hc.up; u != nil && u.timer != nil {
		u.timer.Stop()
		u.timer = nil
	}
}

func (hc *httpConn) onRespTimeout(u *upstream, base int64) {
	hc.wmu.Lock()
	if u.rx.Load() != base || u.timedOut.Load() || hc.isEnded() {
		hc.wmu.Unlock()
		return // the response started (or the exchange ended) in time
	}
	u.timedOut.Store(true)
	writeErrorPage(hc.c, http.StatusGatewayTimeout, "Gateway Timeout",
		fmt.Sprintf("The tunnel <code>%s</code> is connected, but the local service sent no response in time.", html.EscapeString(u.t.name)),
		"The app behind the tunnel may be hung or doing slow work.",
		"The relay's -resp-timeout controls how long it waits (0 disables).")
	hc.wmu.Unlock()
	hc.log.Warn("upstream response timeout", "subdomain", u.t.name, "after", hc.s.respTimeout)
	_ = u.st.Close() // ends copyDown, which then tears the connection down
}

// finishUpstream ends the current tunnel stream. graceful half-closes it (a
// FIN), so every outstanding response is still delivered; otherwise it is
// aborted. It reports whether another response may now be written to the
// public connection.
func (hc *httpConn) finishUpstream(graceful bool) bool {
	u := hc.up
	if u == nil {
		return !hc.isEnded()
	}
	hc.up = nil
	hc.mu.Lock()
	ended := hc.ended
	u.switching = true
	hc.mu.Unlock()

	if graceful && !ended {
		_ = u.st.CloseWrite()
	} else {
		_ = u.st.Close()
	}
	<-u.done
	if u.timer != nil {
		u.timer.Stop()
	}
	_ = u.st.Close()
	u.t.active.Add(-1)
	hc.bytesDown += u.down

	if u.timedOut.Load() {
		return false // a 504 was already written
	}
	if u.down == 0 {
		writeErrorPage(hc.c, http.StatusBadGateway, "Bad Gateway",
			fmt.Sprintf("The tunnel <code>%s</code> is connected, but the local service did not respond.", html.EscapeString(u.t.name)),
			"Is your app running on the port you gave Snap Tunnel?",
			"Check that it listens on 127.0.0.1 and not only on another interface.")
		hc.log.Info("local service unreachable", "subdomain", u.t.name)
		return false
	}
	// A clean EOF means the local side completed its responses.
	return graceful && !ended && u.err == nil
}

// reject answers the current request with an error page after delivering
// every earlier response; the connection is closed afterwards.
func (hc *httpConn) reject(status int, title, detail string, hdr http.Header, hints ...string) {
	if hc.finishUpstream(true) {
		writeErrorPageH(hc.c, status, title, detail, hdr, hints...)
	}
}

// route points hc.up at the tunnel that owns req's Host, switching tunnels
// when needed. It returns false after answering with an error page.
func (hc *httpConn) route(req *http.Request) bool {
	sub := subdomainFromHost(req.Host)
	var t *tunnel
	if sub != "" {
		if tt, ok := hc.s.reg.get(sub); ok && tt.mode == modeHTTP && tt.awaitSession(registrationGrace) != nil {
			t = tt
		}
	}
	if hc.up != nil && hc.up.t == t {
		return true
	}
	// Different (or no) tunnel: earlier responses must be complete first.
	if !hc.finishUpstream(true) {
		return false
	}
	log := hc.log.With("host", req.Host, "subdomain", sub, "method", req.Method)
	switch {
	case sub == "":
		writeErrorPage(hc.c, http.StatusBadGateway, "Bad Gateway",
			"No tunnel name could be derived from the <code>Host</code> header.",
			"Use a URL such as http://<name>.<relay-ip>.nip.io:8080")
		log.Info("no subdomain in Host")
		return false
	case t == nil:
		writeErrorPage(hc.c, http.StatusBadGateway, "Bad Gateway",
			fmt.Sprintf("The tunnel <code>%s</code> is offline.", html.EscapeString(sub)),
			"Start Snap Tunnel on the machine that runs your app and register this subdomain.",
			"If it was running a moment ago, the client may be reconnecting.")
		log.Info("tunnel offline")
		return false
	}
	if !hc.s.reserveStream(t) {
		writeErrorPageH(hc.c, http.StatusServiceUnavailable, "Service Unavailable",
			fmt.Sprintf("The tunnel <code>%s</code> has too many requests in flight.", html.EscapeString(sub)),
			http.Header{"Retry-After": {"1"}},
			"Try again in a moment.")
		log.Warn("stream limit reached", "limit", hc.s.maxStreams)
		return false
	}
	st, err := t.session().OpenStream([]byte(hc.remote))
	if err != nil {
		t.active.Add(-1)
		writeErrorPage(hc.c, http.StatusBadGateway, "Bad Gateway",
			fmt.Sprintf("The tunnel <code>%s</code> is not accepting traffic.", html.EscapeString(sub)))
		log.Warn("open stream failed", "err", err)
		return false
	}
	t.conns.Add(1)
	u := &upstream{t: t, st: st, done: make(chan struct{})}
	hc.up = u
	go hc.copyDown(u)
	return true
}

// nextHead waits for the next request on the connection and reads its head.
//
// The deadlines are deliberately narrow: the first byte of a brand-new
// connection and the head itself get headTimeout, and a keep-alive connection
// may idle for the idle timeout, measured from the last byte moved in EITHER
// direction (so a long download or SSE stream, during which the client sends
// nothing, is not mistaken for idleness). No deadline is left armed while a
// body is forwarded, a response streams or a WebSocket pipe is open.
func (hc *httpConn) nextHead(br *bufio.Reader, first bool) ([]byte, error) {
	idle := hc.s.idle()
	wait := idle
	if first {
		wait = headTimeout
	}
	for {
		if !hc.setReadDeadline(time.Now().Add(wait)) {
			return nil, errConnEnded
		}
		_, err := br.Peek(1)
		if err == nil {
			break
		}
		var ne net.Error
		if !first && hc.up != nil && errors.As(err, &ne) && ne.Timeout() && !hc.isEnded() {
			if left := idle - hc.sinceActive(); left > 0 {
				wait = left // data still flowing: keep waiting for the next request
				continue
			}
		}
		return nil, err
	}
	if !hc.setReadDeadline(time.Now().Add(headTimeout)) {
		return nil, errConnEnded
	}
	head, err := readRequestHead(br, maxHeadBytes)
	if err == nil {
		hc.setReadDeadline(time.Time{})
	}
	hc.touch()
	return head, err
}

func remoteHost(c net.Conn) string {
	if h, _, err := net.SplitHostPort(c.RemoteAddr().String()); err == nil {
		return h
	}
	return c.RemoteAddr().String()
}

func (s *server) handleHTTP(ctx context.Context, c net.Conn) {
	started := time.Now()
	hc := &httpConn{s: s, c: c, remote: c.RemoteAddr().String()}
	hc.log = s.log.With("remote", hc.remote)
	hc.touch()
	if !s.acquireConn() {
		writeErrorPageH(c, http.StatusServiceUnavailable, "Service Unavailable",
			"The relay is at its connection limit.", http.Header{"Retry-After": {"1"}}, "Try again in a moment.")
		hc.log.Warn("connection limit reached", "limit", s.maxConns)
		return
	}
	defer s.releaseConn()
	defer func() {
		hc.finishUpstream(false)
		if hc.bytesDown > 0 {
			hc.log.Info("http connection closed",
				"bytes_up", hc.bytesUp, "bytes_down", hc.bytesDown, "dur", time.Since(started).Round(time.Millisecond))
		}
	}()
	ip := remoteHost(c)
	br := bufio.NewReaderSize(c, maxHeadBytes+4096)

	for first := true; ; first = false {
		head, err := hc.nextHead(br, first)
		if err != nil {
			switch {
			case hc.isEnded():
				// The response side closed the exchange; nothing to answer.
			case len(head) == 0:
				// Idle close / half-close / port scan: deliver what is pending.
				hc.finishUpstream(errors.Is(err, io.EOF))
			case !hc.finishUpstream(true):
			case errors.Is(err, errHeadTooLarge):
				writeErrorPage(c, http.StatusRequestHeaderFieldsTooLarge, "Request Header Too Large",
					"The request headers exceed the relay's limit.")
			default:
				writeErrorPage(c, http.StatusBadRequest, "Bad Request",
					"The relay could not read a complete HTTP request.")
			}
			return
		}
		if hc.isEnded() {
			return
		}
		// The limiter normally keys on the TCP peer. Behind a trusted reverse
		// proxy (-trust-proxy, peer loopback/private) every connection comes
		// from the proxy, so the forwarded client IP is used instead; that needs
		// the headers, hence the early parse. Untrusted peers are never parsed
		// before the limiter.
		var req *http.Request
		key := ip
		if s.trustProxy && isTrustedProxyPeer(ip) {
			if r0, perr := http.ReadRequest(bufio.NewReader(bytes.NewReader(head))); perr == nil {
				req = r0
				key = rateLimitKey(true, ip, r0.Header)
			}
		}
		if !s.limiter.allow(key) {
			hc.reject(http.StatusTooManyRequests, "Too Many Requests",
				"This address is sending requests too quickly.", http.Header{"Retry-After": {"1"}},
				"Slow down and retry shortly.")
			hc.log.Warn("rate limited", "client_ip", key)
			return
		}
		if req == nil {
			var perr error
			if req, perr = http.ReadRequest(bufio.NewReader(bytes.NewReader(head))); perr != nil {
				hc.reject(http.StatusBadRequest, "Bad Request", "The relay could not parse the HTTP request.", nil)
				return
			}
		}
		if hasConflictingFraming(head) {
			hc.reject(http.StatusBadRequest, "Bad Request",
				"The request declares both <code>Transfer-Encoding</code> and <code>Content-Length</code>, which the relay refuses.", nil)
			hc.log.Warn("rejected: Transfer-Encoding with Content-Length")
			return
		}
		if !s.basicOK(req) {
			hc.reject(http.StatusUnauthorized, "Unauthorized", "Authentication is required to reach this tunnel.",
				http.Header{"WWW-Authenticate": {`Basic realm="Snap Tunnel"`}})
			hc.log.Info("rejected: basic auth required")
			return
		}
		if !hc.route(req) {
			return
		}
		if _, err := hc.up.st.Write(head); err != nil {
			hc.log.Warn("forward request head failed", "err", err)
			return
		}
		hc.bytesUp += int64(len(head))

		if isRawSwitch(req) {
			// WebSocket & co: from here on the connection is an opaque pipe.
			hc.stopRespTimer()
			n, err := copyBuf(hc.up.st, br)
			hc.bytesUp += n
			hc.finishUpstream(err == nil)
			return
		}
		n, err := copyRequestBody(hc.up.st, br, req)
		hc.bytesUp += n
		if err != nil {
			if !hc.isEnded() {
				hc.log.Info("request body not forwarded", "err", err)
			}
			return
		}
		hc.touch()
		hc.armRespTimer(req)
	}
}

// subdomainFromHost extracts the leftmost DNS label of a Host header value:
// "demo.1.2.3.4.nip.io:8080" -> "demo". Bare IP addresses yield "".
func subdomainFromHost(host string) string {
	h := strings.TrimSpace(host)
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	h = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSuffix(h, "."), "["), "]")
	h = strings.ToLower(h)
	if h == "" || net.ParseIP(h) != nil {
		return ""
	}
	if i := strings.IndexByte(h, '.'); i >= 0 {
		return h[:i] // "" for a malformed ".example.com"
	}
	return h
}

// -------------------------------------------------------------- TCP (:8081)

func (s *server) handleTCP(ctx context.Context, c net.Conn) {
	started := time.Now()
	remote := c.RemoteAddr().String()
	if !s.acquireConn() {
		s.log.Warn("tcp connection refused: connection limit reached", "remote", remote, "limit", s.maxConns)
		return // closed cleanly by serve
	}
	defer s.releaseConn()
	t := s.reg.firstTCP()
	if t == nil {
		if p := s.reg.pendingTCP(); p != nil && p.awaitSession(registrationGrace) != nil {
			t = p
		}
	}
	if t == nil {
		_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Write([]byte("Snap Tunnel: no active TCP tunnel\r\n"))
		s.log.Info("tcp connection refused: no active tcp tunnel", "remote", remote)
		return
	}
	if !s.reserveStream(t) {
		s.log.Warn("tcp connection refused: stream limit reached", "remote", remote, "subdomain", t.name, "limit", s.maxStreams)
		return
	}
	defer t.active.Add(-1)
	st, err := t.session().OpenStream([]byte(remote))
	if err != nil {
		s.log.Warn("tcp open stream failed", "remote", remote, "subdomain", t.name, "err", err)
		return
	}
	defer st.Close()
	t.conns.Add(1)

	up, down := bridge(c, st, false)
	s.log.Info("tcp connection closed", "remote", remote, "subdomain", t.name,
		"bytes_up", up, "bytes_down", down, "dur", time.Since(started).Round(time.Millisecond))
}

// ---------------------------------------------------------------- rate limit

const (
	limiterSweepEvery = 30 * time.Second
	limiterMinTTL     = 2 * time.Minute
)

type bucket struct {
	tokens float64
	last   time.Time
}

// rateLimiter is a per-key token bucket: `rate` tokens per second with a burst
// of max(10, 2*rate). Idle keys are dropped by sweep (run lazily from allow and
// periodically from run), so the map cannot grow without bound.
type rateLimiter struct {
	mu        sync.Mutex
	rate      float64
	burst     float64
	ttl       time.Duration
	buckets   map[string]*bucket
	lastSweep time.Time
	now       func() time.Time
}

// newRateLimiter returns nil (limiting off) for rate <= 0.
func newRateLimiter(rate float64) *rateLimiter {
	if rate <= 0 {
		return nil
	}
	burst := math.Max(10, 2*rate)
	// A bucket idle for longer than it takes to refill from empty is
	// indistinguishable from a fresh one, so it can be forgotten.
	ttl := time.Duration(2 * burst / rate * float64(time.Second))
	if ttl < limiterMinTTL {
		ttl = limiterMinTTL
	}
	return &rateLimiter{rate: rate, burst: burst, ttl: ttl, buckets: make(map[string]*bucket), now: time.Now}
}

// allow takes one token for key. A nil limiter allows everything.
func (l *rateLimiter) allow(key string) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if now.Sub(l.lastSweep) >= limiterSweepEvery {
		l.sweepLocked(now)
	}
	b := l.buckets[key]
	if b == nil {
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens = math.Min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (l *rateLimiter) sweepLocked(now time.Time) {
	l.lastSweep = now
	for k, b := range l.buckets {
		if now.Sub(b.last) > l.ttl {
			delete(l.buckets, k)
		}
	}
}

func (l *rateLimiter) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

// run evicts stale entries every limiterSweepEvery until ctx is done.
func (l *rateLimiter) run(ctx context.Context) {
	if l == nil {
		return
	}
	t := time.NewTicker(limiterSweepEvery)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			l.mu.Lock()
			l.sweepLocked(l.now())
			l.mu.Unlock()
		case <-ctx.Done():
			return
		}
	}
}

// ------------------------------------------------------------------ TLS cert

// loadCert returns the certificate to serve: the PEM pair at certFile/keyFile
// when given (a persistent identity for a VPS), otherwise a fresh in-memory
// self-signed one.
func loadCert(certFile, keyFile string) (tls.Certificate, error) {
	if certFile == "" && keyFile == "" {
		return selfSignedCert()
	}
	if certFile == "" || keyFile == "" {
		return tls.Certificate{}, errors.New("-cert-file and -key-file must be given together")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("loading certificate: %w", err)
	}
	return cert, nil
}

// certFingerprint is the lowercase-hex SHA-256 of the leaf certificate's DER
// encoding: the value clients pin with -cert-fp.
func certFingerprint(cert tls.Certificate) string {
	if len(cert.Certificate) == 0 {
		return ""
	}
	sum := sha256.Sum256(cert.Certificate[0])
	return hex.EncodeToString(sum[:])
}

// randomToken returns 32 hex characters (128 bits) from crypto/rand.
func randomToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// watchStdin calls onEOF once r reaches EOF (or fails). With -exit-on-stdin-eof
// the launching process holds the write end of the relay's stdin; when that
// process exits for ANY reason (including a crash or a closed console window)
// the pipe closes and the relay shuts itself down instead of lingering.
func watchStdin(r io.Reader, onEOF func()) {
	go func() {
		_, _ = io.Copy(io.Discard, r)
		onEOF()
	}()
}

// selfSignedCert builds an in-memory ECDSA P-256 certificate; nothing is ever
// written to disk.
func selfSignedCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "snaptunnel-relay", Organization: []string{"Snap Tunnel"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// ---------------------------------------------------------------------- main

func portOf(ln net.Listener) int {
	if a, ok := ln.Addr().(*net.TCPAddr); ok {
		return a.Port
	}
	return 0
}

func main() {
	tunnelAddr := flag.String("tunnel-addr", ":9000", "TLS 1.3 control/tunnel listen address")
	httpAddr := flag.String("http-addr", ":8080", "public HTTP edge listen address")
	tcpAddr := flag.String("tcp-addr", ":8081", "public raw TCP edge listen address")
	logLevel := flag.String("log-level", "info", "log level: debug|info|warn|error")
	logJSON := flag.Bool("log-json", false, "emit JSON logs instead of key=value text")

	tokenFlag := flag.String("token", "", "shared auth token clients must present (default: $MYTUNNEL_TOKEN, else a random one is generated)")
	allowUnauth := flag.Bool("allow-unauthenticated", false, "DANGEROUS: accept registrations without a token (only when no token is configured)")
	certFile := flag.String("cert-file", "", "PEM certificate to serve instead of a fresh in-memory self-signed one (with -key-file)")
	keyFile := flag.String("key-file", "", "PEM private key for -cert-file")

	maxConns := flag.Int("max-conns", 256, "max concurrent public HTTP/TCP connections (0 = unlimited)")
	maxStreams := flag.Int("max-streams", 64, "max concurrent streams per tunnel (0 = unlimited)")
	respTimeout := flag.Duration("resp-timeout", 30*time.Second, "HTTP: max wait for the first response bytes before answering 504 (0 = off)")
	idleTimeout := flag.Duration("idle-timeout", defaultIdleTimeout, "HTTP: close a keep-alive connection after this long with no traffic")
	rateLimit := flag.Float64("rate-limit", 100, "public HTTP requests per second allowed per client IP (0 = off)")
	basicAuth := flag.String("basic-auth", "", "require HTTP Basic auth (user:pass) on the public HTTP edge (empty = off)")
	publicDomain := flag.String("public-domain", "", "public base domain served by a reverse proxy, e.g. example.duckdns.org (public URLs become <scheme>://<subdomain>.<domain>)")
	publicScheme := flag.String("public-scheme", "", `scheme of the public URL: http or https (default: https when -public-domain is set, else http)`)
	trustProxy := flag.Bool("trust-proxy", false, "behind a reverse proxy on loopback/private address: take the client IP for -rate-limit from X-Forwarded-For / X-Real-IP")

	exitOnEOF := flag.Bool("exit-on-stdin-eof", false, "shut down cleanly when stdin reaches EOF (set by the process that launches the relay)")
	flag.Parse()

	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(*logLevel)); err != nil {
		fmt.Fprintln(os.Stderr, "invalid -log-level:", err)
		os.Exit(2)
	}
	opts := &slog.HandlerOptions{Level: lvl}
	var h slog.Handler = slog.NewTextHandler(os.Stdout, opts)
	if *logJSON {
		h = slog.NewJSONHandler(os.Stdout, opts)
	}
	log := slog.New(h)

	fail := func(msg string, args ...any) {
		log.Error(msg, args...)
		os.Exit(2)
	}
	if *maxConns < 0 || *maxStreams < 0 || *respTimeout < 0 || *idleTimeout < 0 || *rateLimit < 0 {
		fail("limits and timeouts must not be negative")
	}
	pubDomain, err := pairlink.NormalizeDomain(*publicDomain)
	if err != nil {
		fail("invalid -public-domain", "err", err)
	}
	pubScheme, err := pairlink.NormalizeScheme(*publicScheme)
	if err != nil {
		fail("invalid -public-scheme", "err", err)
	}
	switch {
	case pubDomain == "":
		pubScheme = "http" // only meaningful together with a domain
	case pubScheme == "":
		pubScheme = "https"
	}
	var bUser, bPass string
	if *basicAuth != "" {
		var ok bool
		if bUser, bPass, ok = strings.Cut(*basicAuth, ":"); !ok || bUser == "" {
			fail("invalid -basic-auth: want user:pass")
		}
	}

	token, tokenGenerated := *tokenFlag, false
	if token == "" {
		token = os.Getenv("MYTUNNEL_TOKEN")
	}
	switch {
	case token == "" && *allowUnauth:
		log.Warn("-allow-unauthenticated: ANYONE who can reach the tunnel port may register tunnels")
	case token == "":
		var err error
		if token, err = randomToken(); err != nil {
			fail("token generation failed", "err", err)
		}
		tokenGenerated = true
	}

	sigCtx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()
	ctx, cancel := context.WithCancel(sigCtx)
	defer cancel()
	if *exitOnEOF {
		watchStdin(os.Stdin, func() {
			log.Info("stdin closed: launching process is gone, shutting down")
			cancel()
		})
	}

	cert, err := loadCert(*certFile, *keyFile)
	if err != nil {
		log.Error("certificate setup failed", "err", err)
		os.Exit(1)
	}
	fp := certFingerprint(cert)
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}

	lc := net.ListenConfig{KeepAlive: 15 * time.Second}
	rawTunnel, err := lc.Listen(ctx, "tcp", *tunnelAddr)
	if err != nil {
		log.Error("listen failed", "listener", "tunnel", "addr", *tunnelAddr, "err", err)
		os.Exit(1)
	}
	httpLn, err := lc.Listen(ctx, "tcp", *httpAddr)
	if err != nil {
		_ = rawTunnel.Close()
		log.Error("listen failed", "listener", "http", "addr", *httpAddr, "err", err)
		os.Exit(1)
	}
	tcpLn, err := lc.Listen(ctx, "tcp", *tcpAddr)
	if err != nil {
		_ = rawTunnel.Close()
		_ = httpLn.Close()
		log.Error("listen failed", "listener", "tcp", "addr", *tcpAddr, "err", err)
		os.Exit(1)
	}
	tunnelLn := tls.NewListener(rawTunnel, tlsCfg)

	s := &server{
		log:         log,
		reg:         newRegistry(),
		httpPort:    portOf(httpLn),
		tcpPort:     portOf(tcpLn),
		conns:       make(map[net.Conn]struct{}),
		token:       token,
		allowUnauth: *allowUnauth,
		maxConns:    *maxConns,
		maxStreams:  *maxStreams,
		respTimeout: *respTimeout,
		idleTimeout: *idleTimeout,
		limiter:     newRateLimiter(*rateLimit),
		basicUser:   bUser,
		basicPass:   bPass,
		basicAuth:   *basicAuth != "",

		publicDomain: pubDomain,
		publicScheme: pubScheme,
		trustProxy:   *trustProxy,
	}
	if pubDomain == "" {
		s.publicScheme = "" // nothing to inherit: clients build a nip.io URL
	}

	// The one machine-readable line: the launching process waits for it. The
	// token is deliberately NOT part of it.
	fmt.Fprint(os.Stdout, readyLine(rawTunnel.Addr().String(), httpLn.Addr().String(), tcpLn.Addr().String(), fp))
	fmt.Fprint(os.Stdout, startupBannerPublic(rawTunnel.Addr().String(), token, tokenGenerated, fp, *allowUnauth, s.publicDomain, s.publicScheme))

	log.Info("relay started",
		"tunnel", rawTunnel.Addr().String(), "http", httpLn.Addr().String(), "tcp", tcpLn.Addr().String(),
		"tls", "1.3", "cert_sha256", fp, "auth", token != "",
		"max_conns", *maxConns, "max_streams", *maxStreams, "resp_timeout", *respTimeout,
		"rate_limit", *rateLimit, "basic_auth", *basicAuth != "", "trust_proxy", s.trustProxy)
	log.Info(publicURLPatternLine(s.publicDomain, s.publicScheme, s.httpPort))
	if s.trustProxy && s.limiter != nil {
		log.Info("-trust-proxy: client IPs for -rate-limit come from X-Forwarded-For when the peer is loopback/private; never publish the HTTP edge port directly")
	}

	s.wg.Add(3)
	go s.serve(ctx, "tunnel", tunnelLn, s.handleTunnel)
	go s.serve(ctx, "http", httpLn, s.handleHTTP)
	go s.serve(ctx, "tcp", tcpLn, s.handleTCP)
	go s.limiter.run(ctx)

	<-ctx.Done()
	log.Info("shutting down")
	_ = tunnelLn.Close()
	_ = httpLn.Close()
	_ = tcpLn.Close()
	s.closeAll()

	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
		log.Info("shutdown complete")
	case <-time.After(5 * time.Second):
		log.Warn("shutdown timed out; exiting with connections still open")
	}
}

// readyLine is the single parseable readiness line:
//
//	READY control=<addr> http=<addr> tcp=<addr> fp=<64 hex>
func readyLine(control, httpAddr, tcpAddr, fp string) string {
	return fmt.Sprintf("READY control=%s http=%s tcp=%s fp=%s\n", control, httpAddr, tcpAddr, fp)
}

// publicURLPatternLine is the startup log line describing public URLs.
func publicURLPatternLine(domain, scheme string, httpPort int) string {
	if domain != "" {
		return fmt.Sprintf("public URL pattern: %s://<subdomain>.%s", scheme, domain)
	}
	return fmt.Sprintf("public URL pattern: http://<subdomain>.<this-host-ip>.nip.io:%d", httpPort)
}

// startupBanner is the human-readable block printed after the READY line.
func startupBanner(control, token string, generated bool, fp string, open bool) string {
	return startupBannerPublic(control, token, generated, fp, open, "", "")
}

// startupBannerPublic is startupBanner plus the single mytunnel:// pairing
// link. With a public domain the link's host is that domain; otherwise it is
// this server's address (a <this-server-ip> placeholder when the control
// listener is bound to all interfaces).
func startupBannerPublic(control, token string, generated bool, fp string, open bool, publicDomain, publicScheme string) string {
	var b strings.Builder
	host, port, _ := net.SplitHostPort(control)
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "<this-server-ip>"
	}
	remote := net.JoinHostPort(host, port)
	if strings.HasPrefix(host, "<") {
		remote = host + ":" + port
	}
	b.WriteString("Snap Tunnel relay is ready\n")
	switch {
	case token != "":
		src := "auto-generated for this run"
		if !generated {
			src = "from -token / MYTUNNEL_TOKEN"
		}
		fmt.Fprintf(&b, "  auth token : %s  (%s)\n", token, src)
	case open:
		b.WriteString("  auth token : NONE (-allow-unauthenticated)\n")
	}
	fmt.Fprintf(&b, "  cert sha256: %s\n", fp)
	if token != "" {
		linkHost := host
		if publicDomain != "" {
			linkHost = publicDomain
			if i := strings.LastIndexByte(linkHost, ':'); i >= 0 { // a :port belongs to the public URL, not to the control address
				linkHost = linkHost[:i]
			}
		}
		b.WriteString("Pairing link (paste it into Snap Tunnel, or run: snaptunnel -pair \"<link>\"):\n")
		b.WriteString("  " + pairlink.Build(linkHost, port, token, fp, publicDomain, publicScheme) + "\n")
	}
	b.WriteString("Connect from another machine:\n")
	cmd := fmt.Sprintf("  snaptunnel -relay %s -cert-fp %s", remote, fp)
	if token != "" {
		cmd += " -token " + token
	}
	b.WriteString(cmd + "\n")
	return b.String()
}
