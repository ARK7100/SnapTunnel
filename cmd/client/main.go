// Command client is the local side of Snap Tunnel (snaptunnel.exe).
//
// Launching it serves the Control Panel + Traffic Inspector on
// http://127.0.0.1:4040 and opens it in the default browser. The tunnel itself
// is started from that UI (or the JSON API) and is kept alive by an
// auto-reconnect engine with exponential backoff.
//
// The tunnel leg is authenticated both ways: the client presents a shared
// token, and it only talks to a relay whose TLS certificate matches a pinned
// SHA-256 fingerprint. When the relay address is loopback and nothing is
// listening there, Snap Tunnel launches the sibling relay binary itself (hidden,
// tied to this process through its stdin) and picks up its token and
// fingerprint automatically.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"snaptunnel/internal/pairlink"
	"snaptunnel/protocol"
	"snaptunnel/web"
)

const (
	pongTimeout      = 5 * time.Second
	dialTimeout      = 10 * time.Second
	handshakeTimeout = 10 * time.Second
	backoffMin       = 1 * time.Second
	backoffMax       = 30 * time.Second
	defaultRelayPort = "9000"

	// localDialTimeout bounds every dial to the local service (127.0.0.1).
	localDialTimeout = 5 * time.Second
)

// The very first connection attempt of a Start is retried a couple of times,
// but only for errors that can clear up by themselves (a stale session of our
// own still being reaped by the relay, a flaky handshake); a genuine live
// conflict or a wrong token/fingerprint fails after at most these retries.
var (
	firstAttemptRetries = 2
	firstAttemptDelay   = 2 * time.Second

	// pingInterval is short so the RTT chart gets a fresh sample every 5s
	// (a variable only so tests need not wait that long).
	pingInterval = 5 * time.Second
)

var subdomainRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)

// ------------------------------------------------------------------ helpers

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// flexInt decodes 3000, "3000" or null.
type flexInt int

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(strings.Trim(strings.TrimSpace(string(b)), `"`))
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return fmt.Errorf("%q is not a number", s)
	}
	*f = flexInt(n)
	return nil
}

// Stats are lifetime application-level byte counters (they survive reconnects).
type Stats struct {
	rx atomic.Uint64 // bytes received from the tunnel (public -> local app)
	tx atomic.Uint64 // bytes sent into the tunnel (local app -> public)
}

var bufPool = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}

// copyTap copies src to dst, counting bytes and (optionally) feeding a copy to
// a non-blocking observer AFTER the bytes were delivered, so observation can
// never delay or alter the data path.
func copyTap(dst io.Writer, src io.Reader, tp *tap, ctr *atomic.Uint64) (written int64, err error) {
	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	buf := *bp
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			w, werr := dst.Write(buf[:n])
			written += int64(w)
			ctr.Add(uint64(w))
			if tp != nil {
				_, _ = tp.Write(buf[:w])
			}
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

// bridge connects a tunnel stream to a local TCP connection and returns when
// both directions are finished (or ctx is cancelled). Half-closes propagate
// like TCP's; a full close from the relay tears the local side down too.
// reqTap/respTap (either may be nil) observe tunnel->local / local->tunnel.
func bridge(ctx context.Context, st *protocol.Stream, local net.Conn, stats *Stats, reqTap, respTap *tap) {
	stop := context.AfterFunc(ctx, func() { _ = local.Close(); _ = st.Close() })
	defer stop()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // tunnel -> local
		defer wg.Done()
		_, err := copyTap(local, st, reqTap, &stats.rx)
		if reqTap != nil {
			reqTap.Close()
		}
		if err != nil || st.PeerClosed() {
			_ = local.Close()
			_ = st.Close()
			return
		}
		closeWrite(local) // peer is done sending: signal EOF to the local app
	}()
	go func() { // local -> tunnel
		defer wg.Done()
		_, err := copyTap(st, local, respTap, &stats.tx)
		if respTap != nil {
			respTap.Close()
		}
		if err != nil {
			_ = local.Close()
			_ = st.Close()
			return
		}
		_ = st.CloseWrite()
	}()
	wg.Wait()
	_ = local.Close()
	_ = st.Close()
}

// ---------------------------------------------------------------- handshake

type registerRequest struct {
	Subdomain string `json:"subdomain"`
	Mode      string `json:"mode"`
	Token     string `json:"token,omitempty"`
	ClientID  string `json:"clientId,omitempty"`
}

type registerResponse struct {
	OK       bool   `json:"ok"`
	Error    string `json:"error,omitempty"`
	Code     int    `json:"code,omitempty"`
	HTTPPort int    `json:"httpPort,omitempty"`
	TCPPort  int    `json:"tcpPort,omitempty"`
	// Set when the relay operator configured -public-domain: the real (usually
	// HTTPS) public URL base, inherited by every connected client.
	PublicDomain string `json:"publicDomain,omitempty"`
	PublicScheme string `json:"publicScheme,omitempty"`
}

// rejectedError means the relay answered but refused the registration.
// code is the relay's HTTP-style status (401 bad token, 409 name taken).
type rejectedError struct {
	msg  string
	code int
}

func (e *rejectedError) Error() string { return "relay rejected tunnel: " + e.msg }

// configError is a problem with how the client was asked to connect (no
// certificate fingerprint, malformed fingerprint); nothing was sent anywhere.
type configError struct{ msg string }

func (e *configError) Error() string { return e.msg }

var errNoFingerprint = &configError{"refusing to connect: no relay certificate fingerprint. " +
	"Enter the relay's Cert SHA-256 (printed by the relay on startup, or pass -cert-fp), " +
	"or start Snap Tunnel with -insecure to skip verification (not recommended)"}

// normalizeFingerprint accepts a SHA-256 fingerprint in any common spelling
// ("AB:CD:...", upper/lower case, spaces) and returns 64 lowercase hex chars.
func normalizeFingerprint(s string) (string, error) {
	s = strings.ToLower(strings.NewReplacer(":", "", " ", "", "-", "", "\t", "").Replace(strings.TrimSpace(s)))
	if len(s) != 64 {
		return "", &configError{"certificate fingerprint must be a SHA-256 hash: 64 hex characters (colons allowed)"}
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", &configError{"certificate fingerprint must be hexadecimal"}
	}
	return s, nil
}

// pinnedTLSConfig builds the client TLS configuration. With a fingerprint the
// CA chain is NOT consulted (the relay's certificate is self-signed) but the
// leaf certificate MUST hash to the pinned value, which is what authenticates
// the relay and defeats an active man in the middle. Without a fingerprint a
// connection is only possible when insecure was asked for explicitly.
func pinnedTLSConfig(certFP string, insecure bool) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if certFP == "" {
		if !insecure {
			return nil, errNoFingerprint
		}
		cfg.InsecureSkipVerify = true //nolint:gosec // explicit -insecure opt-out
		return cfg, nil
	}
	want, err := normalizeFingerprint(certFP)
	if err != nil {
		return nil, err
	}
	// InsecureSkipVerify only switches off chain/hostname verification; the
	// callback below is the (mandatory) replacement and runs on every handshake.
	cfg.InsecureSkipVerify = true //nolint:gosec
	cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("relay presented no certificate")
		}
		sum := sha256.Sum256(rawCerts[0])
		got := hex.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			return fmt.Errorf("relay certificate fingerprint mismatch: relay presented %s but %s is pinned "+
				"(wrong relay, a man-in-the-middle, or the relay restarted with a new certificate)", got, want)
		}
		return nil
	}
	return cfg, nil
}

func newClientID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func readLine(r io.Reader, limit int) (string, error) {
	var sb strings.Builder
	var b [1]byte
	for sb.Len() < limit {
		n, err := r.Read(b[:])
		if n == 1 {
			if b[0] == '\n' {
				return strings.TrimRight(sb.String(), "\r"), nil
			}
			sb.WriteByte(b[0])
		}
		if err != nil {
			return "", err
		}
	}
	return "", errors.New("handshake line too long")
}

// normalizeRelayAddr accepts "1.2.3.4", "1.2.3.4:9000", "tls://host", ...
func normalizeRelayAddr(s string) (hostport, host string, err error) {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return "", "", errors.New("relayAddr is required")
	}
	h, p, serr := net.SplitHostPort(s)
	if serr != nil {
		h, p = strings.Trim(s, "[]"), defaultRelayPort
	}
	if h == "" {
		return "", "", errors.New("relayAddr has no host")
	}
	if n, perr := strconv.Atoi(p); perr != nil || n < 1 || n > 65535 {
		return "", "", errors.New("relayAddr has an invalid port")
	}
	return net.JoinHostPort(h, p), h, nil
}

// publicURL builds the address outsiders use to reach the tunnel.
func publicURL(mode, sub, relayHost string, httpPort, tcpPort int) string {
	if httpPort == 0 {
		httpPort = 8080
	}
	if tcpPort == 0 {
		tcpPort = 8081
	}
	if mode == "tcp" {
		return "tcp://" + net.JoinHostPort(relayHost, strconv.Itoa(tcpPort))
	}
	host := sub + "." + relayHost
	if ip := net.ParseIP(relayHost); ip != nil {
		if ip.To4() != nil {
			host = sub + "." + ip.String() + ".nip.io"
		} else {
			host = sub + "." + strings.ReplaceAll(ip.String(), ":", "-") + ".nip.io"
		}
	}
	u := "http://" + host
	if httpPort != 80 {
		u += ":" + strconv.Itoa(httpPort)
	}
	return u
}

// urlInputs are the ingredients of the public URL, in precedence order.
type urlInputs struct {
	Mode, Sub, RelayHost string
	HTTPPort, TCPPort    int
	// LANIP replaces RelayHost as the nip.io host in Local Wi-Fi mode.
	LANIP string
	// Public domain / scheme sources: client override, then pairing link, then
	// the relay's registration response.
	OverrideDomain, OverrideScheme string
	PairDomain, PairScheme         string
	RelayDomain, RelayScheme       string
}

// resolvePublicURL applies the precedence
//
//	client override -> pairing link -> relay registration response -> nip.io
//
// where the nip.io fallback is http://<sub>.<host>.nip.io:<httpPort> with host
// the selected LAN IP in Local Wi-Fi mode and the relay host otherwise. A
// domain-based URL carries no port (it is served by a reverse proxy on the
// scheme's default port unless the domain itself says ":port").
func resolvePublicURL(in urlInputs) string {
	host := in.RelayHost
	if in.LANIP != "" {
		host = in.LANIP
	}
	if in.Mode == "tcp" {
		return publicURL("tcp", in.Sub, host, in.HTTPPort, in.TCPPort)
	}
	var domain, srcScheme string
	switch {
	case in.OverrideDomain != "":
		domain, srcScheme = in.OverrideDomain, in.OverrideScheme
	case in.PairDomain != "":
		domain, srcScheme = in.PairDomain, in.PairScheme
	case in.RelayDomain != "":
		domain, srcScheme = in.RelayDomain, in.RelayScheme
	}
	if domain == "" {
		return publicURL(in.Mode, in.Sub, host, in.HTTPPort, in.TCPPort)
	}
	scheme := in.OverrideScheme // an explicit scheme override applies to whichever domain won
	if scheme == "" {
		scheme = srcScheme
	}
	if scheme == "" {
		scheme = "https"
	}
	return scheme + "://" + in.Sub + "." + domain
}

// parsePairingLink validates a mytunnel:// pairing link. Problems are reported
// as configErrors (HTTP 400 from the API, exit status 2 from -pair).
func parsePairingLink(raw string) (pairlink.Link, error) {
	raw = cleanPairingLink(raw)
	if _, err := normalizeFingerprint(raw); err == nil {
		return pairlink.Link{}, &configError{errBareFingerprint}
	}
	l, err := pairlink.Parse(raw)
	if err != nil {
		return l, &configError{err.Error()}
	}
	return l, nil
}

// errBareFingerprint answers a 64-hex certificate fingerprint pasted where a
// pairing link belongs (the UI's Pairing link box, or -pair).
const errBareFingerprint = "A pairing link starts with mytunnel:// — paste a 64-hex fingerprint into Cert SHA-256 below"

// cleanPairingLink strips what shells and the Windows URI handler wrap around
// a link: surrounding whitespace and quotes (straight or typographic) and the
// trailing slash a browser or registry command may append ("mytunnel://h:9000?...&fp=...").
func cleanPairingLink(raw string) string {
	const junk = " \t\r\n\"'`\u201c\u201d\u2018\u2019"
	s := strings.Trim(raw, junk)
	for {
		t := strings.Trim(strings.TrimRight(s, "/\\"), junk)
		if t == s {
			return s
		}
		s = t
	}
}

// ------------------------------------------------------------------ manager

type tunnelConfig struct {
	LocalPort int
	Subdomain string
	RelayAddr string // host:port
	RelayHost string
	Mode      string

	Token    string // shared secret the relay requires
	CertFP   string // pinned SHA-256 of the relay's certificate (hex, any case, colons ok)
	Insecure bool   // allow connecting with no CertFP (explicit opt-out)
	ClientID string // identifies this run across reconnects; generated by Start when empty

	// What public traffic is forwarded to. "" means targetPort: a service the
	// user already runs on 127.0.0.1:LocalPort. For folder/file targets Start
	// launches the built-in file server and sets LocalPort to its port.
	TargetMode string
	TargetPath string

	// Scope is how widely the managed local relay listens: "local" (This PC)
	// or "lan" (Local Wi-Fi). It is "" for a remote relay, where it is
	// ignored: a remote relay is never launched or reconfigured.
	Scope string
	LANIP string // address phones use in Local Wi-Fi mode

	// ReqToken / ReqFP are the credentials exactly as the caller typed them;
	// when the managed relay is restarted its fresh certificate must replace
	// any fingerprint that was not typed explicitly.
	ReqToken, ReqFP string

	// Public URL inputs (see resolvePublicURL).
	OverrideDomain, OverrideScheme string
	PairDomain, PairScheme         string
}

// lanHost is the address phones use: the LAN IP, only in Local Wi-Fi mode.
func (c tunnelConfig) lanHost() string {
	if c.Scope == "lan" {
		return c.LANIP
	}
	return ""
}

type runState struct {
	cancel context.CancelFunc
	done   chan struct{}
	first  chan error // result of the first connection attempt
}

// Manager owns the tunnel lifecycle: connect, serve, reconnect, stop.
type Manager struct {
	log     *slog.Logger
	insp    *Inspector
	rootCtx context.Context

	stats  Stats
	active atomic.Int64

	// Connection defaults, set once at startup before the UI is served: what a
	// start request falls back to when it carries no token / fingerprint.
	defToken, defCertFP string
	insecure            bool
	defaultRelay        string      // -relay flag: where the UI points by default
	local               *localRelay // relay.exe launched by us, if any (guarded by mu once serving)

	// autoRelay lets a This PC / Local Wi-Fi start launch a relay when none runs yet;
	// relayOut receives the managed relay's console output (nil = discard).
	autoRelay bool
	relayOut  io.Writer

	// quit exits the program (POST /api/shutdown); nil when not available.
	// ui tracks open Control Panel tabs for auto-exit.
	quit func()
	ui   uiPresence

	// -pair / -public-domain / -public-scheme defaults.
	defPair                        *pairlink.Link
	overrideDomain, overrideScheme string

	// relayOverride is true when -relay or -pair was given on the command line;
	// saved is the opt-in remote relay loaded from saved-relay.json (guarded by mu).
	relayOverride bool
	saved         *savedRelay

	// static is the built-in file server of a folder/file target (opMu).
	static *staticServer

	// opMu serialises Start/Stop. Without it two overlapping Start calls
	// (double-click, two tabs) could both stop the old run and then both
	// install a new one: the first would be overwritten in m.run yet keep
	// running with nothing able to cancel it, holding its subdomain and its
	// TLS connection forever.
	opMu sync.Mutex

	mu          sync.Mutex
	run         *runState
	cfg         tunnelConfig
	state       string // stopped | connecting | connected | reconnecting
	sess        *protocol.Session
	publicURL   string
	httpPort    int // relay HTTP edge port, from the registration reply
	connectedAt time.Time
	lastErr     string
	reconnects  int
}

func NewManager(ctx context.Context, log *slog.Logger) *Manager {
	m := &Manager{log: log, rootCtx: ctx, state: "stopped"}
	m.insp = NewInspector(ctx, log, m.localPort)
	return m
}

func (m *Manager) localPort() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg.LocalPort
}

// Start (re)starts the tunnel and waits for the first connection result.
func (m *Manager) Start(cfg tunnelConfig) error {
	if cfg.ClientID == "" {
		// One id per run, reused by every automatic reconnect, so the relay can
		// recognise a reconnect of ours and replace our own stale session.
		cfg.ClientID = newClientID()
	}
	m.opMu.Lock()
	m.stopLocked()
	ss, err := m.prepareLocked(&cfg)
	if err != nil {
		m.opMu.Unlock()
		return err
	}
	ctx, cancel := context.WithCancel(m.rootCtx)
	rs := &runState{cancel: cancel, done: make(chan struct{}), first: make(chan error, 1)}
	m.mu.Lock()
	m.run, m.cfg = rs, cfg
	m.state, m.lastErr, m.reconnects = "connecting", "", 0
	m.publicURL, m.sess = "", nil
	m.mu.Unlock()
	go m.runLoop(ctx, rs, cfg)
	m.opMu.Unlock()

	// Wait outside opMu so Stop (or a newer Start) can cancel this attempt;
	// a superseded attempt reports context.Canceled.
	select {
	case err := <-rs.first:
		if err != nil {
			m.dropStatic(ss) // the first connection failed: nothing is using the file server
		}
		return err
	case <-m.rootCtx.Done():
		m.dropStatic(ss)
		return m.rootCtx.Err()
	}
}

// Stop tears the tunnel down and waits for the engine to exit.
func (m *Manager) Stop() {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.stopLocked()
}

// stopLocked cancels the current run and waits for it; opMu must be held.
func (m *Manager) stopLocked() {
	m.mu.Lock()
	rs := m.run
	m.mu.Unlock()
	if rs != nil {
		rs.cancel()
		select {
		case <-rs.done:
		case <-time.After(5 * time.Second):
			m.log.Warn("tunnel engine did not stop in time")
		}
	}
	m.closeStaticLocked()
}

// closeStaticLocked shuts the built-in file server down; opMu must be held.
func (m *Manager) closeStaticLocked() {
	if m.static != nil {
		m.static.Close()
		m.static = nil
	}
}

// dropStatic closes ss if it is still the active file server.
func (m *Manager) dropStatic(ss *staticServer) {
	if ss == nil {
		return
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if m.static == ss {
		m.static = nil
	}
	ss.Close()
}

func (m *Manager) setState(state, errMsg string) {
	m.mu.Lock()
	m.state = state
	if errMsg != "" {
		m.lastErr = errMsg
	}
	m.mu.Unlock()
}

// connect dials the relay over TLS 1.3 and performs the registration handshake.
func (m *Manager) connect(ctx context.Context, cfg tunnelConfig) (*protocol.Session, registerResponse, error) {
	var resp registerResponse
	dctx, cancel := context.WithTimeout(ctx, dialTimeout+handshakeTimeout)
	defer cancel()

	tlsCfg, err := pinnedTLSConfig(cfg.CertFP, cfg.Insecure)
	if err != nil {
		m.log.Error("not connecting", "err", err)
		return nil, resp, err
	}
	if cfg.CertFP == "" {
		m.log.Warn("-insecure: relay certificate is NOT verified; the tunnel is open to man-in-the-middle attacks")
	}
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: dialTimeout, KeepAlive: 15 * time.Second},
		Config:    tlsCfg,
	}
	conn, err := d.DialContext(dctx, "tcp", cfg.RelayAddr)
	if err != nil {
		return nil, resp, fmt.Errorf("cannot reach relay %s: %w", cfg.RelayAddr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))

	b, _ := json.Marshal(registerRequest{Subdomain: cfg.Subdomain, Mode: cfg.Mode, Token: cfg.Token, ClientID: cfg.ClientID})
	if _, err := conn.Write(append(b, '\n')); err != nil {
		conn.Close()
		return nil, resp, fmt.Errorf("handshake write: %w", err)
	}
	line, err := readLine(conn, 4096)
	if err != nil {
		conn.Close()
		return nil, resp, fmt.Errorf("handshake read: %w", err)
	}
	if err := json.Unmarshal([]byte(line), &resp); err != nil {
		conn.Close()
		return nil, resp, fmt.Errorf("handshake reply: %w", err)
	}
	if !resp.OK {
		conn.Close()
		return nil, resp, &rejectedError{msg: resp.Error, code: resp.Code}
	}
	_ = conn.SetDeadline(time.Time{})

	sess := protocol.NewSession(conn, protocol.Config{
		PingInterval: pingInterval,
		PongTimeout:  pongTimeout,
	})
	return sess, resp, nil
}

// isRetryable reports whether a failed FIRST connection attempt may succeed on
// its own a moment later: the relay said the name is held (409; it may be our
// own stale session or a ghost that is about to be evicted) or the handshake
// was cut short. Refused/unreachable relays, wrong tokens and fingerprint
// mismatches are final.
func isRetryable(err error) bool {
	var rej *rejectedError
	if errors.As(err, &rej) {
		return rej.code == http.StatusConflict
	}
	var cfgErr *configError
	if errors.As(err, &cfgErr) {
		return false
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return false // connection refused, no route, bad certificate, ...
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (m *Manager) runLoop(ctx context.Context, rs *runState, cfg tunnelConfig) {
	defer close(rs.done)
	defer func() {
		m.mu.Lock()
		if m.run == rs {
			m.run, m.sess = nil, nil
			m.state, m.publicURL, m.httpPort = "stopped", "", 0
			m.connectedAt = time.Time{}
		}
		m.mu.Unlock()
	}()

	firstDone := false
	reportFirst := func(err error) {
		if !firstDone {
			firstDone = true
			rs.first <- err
		}
	}
	defer func() { reportFirst(context.Canceled) }()

	backoff := backoffMin
	retries := 0
	for ctx.Err() == nil {
		sess, reply, err := m.connect(ctx, cfg)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			m.log.Warn("connect failed", "err", err)
			if !firstDone && retries < firstAttemptRetries && isRetryable(err) {
				// Possibly our own previous session still being reaped by the
				// relay, or a flaky handshake: try again shortly, a bounded
				// number of times, before reporting the failure.
				retries++
				m.log.Info("retrying first connection", "attempt", retries+1, "of", firstAttemptRetries+1, "in", firstAttemptDelay)
				select {
				case <-time.After(firstAttemptDelay):
				case <-ctx.Done():
					return
				}
				continue
			}
			if !firstDone {
				// Fail fast on the very first attempt so the UI can show the
				// error; settle the state BEFORE reporting so the API reply is
				// consistent.
				m.mu.Lock()
				if m.run == rs {
					m.run, m.sess = nil, nil
					m.state, m.publicURL, m.lastErr = "stopped", "", err.Error()
				}
				m.mu.Unlock()
				reportFirst(err)
				return
			}
			m.setState("reconnecting", err.Error())
			delay := backoff + time.Duration(mrand.Int63n(int64(backoff)/2+1))
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return
			}
			if backoff *= 2; backoff > backoffMax {
				backoff = backoffMax
			}
			continue
		}

		connectedAt := time.Now()
		pubURL := resolvePublicURL(urlInputs{
			Mode: cfg.Mode, Sub: cfg.Subdomain, RelayHost: cfg.RelayHost,
			HTTPPort: reply.HTTPPort, TCPPort: reply.TCPPort, LANIP: cfg.lanHost(),
			OverrideDomain: cfg.OverrideDomain, OverrideScheme: cfg.OverrideScheme,
			PairDomain: cfg.PairDomain, PairScheme: cfg.PairScheme,
			RelayDomain: reply.PublicDomain, RelayScheme: reply.PublicScheme,
		})
		m.mu.Lock()
		m.sess, m.state, m.lastErr = sess, "connected", ""
		m.publicURL, m.connectedAt, m.httpPort = pubURL, connectedAt, reply.HTTPPort
		m.mu.Unlock()
		m.log.Info("tunnel connected", "relay", cfg.RelayAddr, "mode", cfg.Mode, "public_url", pubURL)
		reportFirst(nil)

		m.serve(ctx, sess, cfg)
		if ctx.Err() != nil {
			return
		}
		cause := sess.Err()
		m.log.Warn("tunnel lost, reconnecting", "err", cause)
		m.mu.Lock()
		m.sess, m.state, m.publicURL, m.httpPort = nil, "reconnecting", "", 0
		m.connectedAt = time.Time{}
		m.reconnects++
		if cause != nil {
			m.lastErr = cause.Error()
		}
		m.mu.Unlock()

		if time.Since(connectedAt) > 10*time.Second {
			backoff = backoffMin // it was healthy for a while: start over
		}
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return
		}
	}
}

// serve accepts relay-opened streams until the session ends or ctx is done.
func (m *Manager) serve(ctx context.Context, sess *protocol.Session, cfg tunnelConfig) {
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-sess.Done():
		case <-ctx.Done():
		}
		_ = sess.Close()
		cancel()
	}()

	var wg sync.WaitGroup
	for {
		st, err := sess.Accept()
		if err != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.handleStream(sctx, st, cfg)
		}()
	}
	_ = sess.Close()
	cancel()
	wg.Wait()
}

func (m *Manager) handleStream(ctx context.Context, st *protocol.Stream, cfg tunnelConfig) {
	m.active.Add(1)
	defer m.active.Add(-1)
	defer st.Close()

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.LocalPort))
	if cfg.Mode == "http" {
		m.insp.HandleStream(ctx, st, addr, &m.stats)
		return
	}
	d := net.Dialer{Timeout: localDialTimeout}
	local, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		m.log.Warn("local service unreachable", "addr", addr, "err", err)
		return // closing the stream tells the relay
	}
	bridge(ctx, st, local, &m.stats, nil, nil)
}

// Status is the JSON returned by GET /api/status.
type Status struct {
	State         string  `json:"state"` // stopped | connecting | connected | reconnecting
	Connected     bool    `json:"connected"`
	PublicURL     string  `json:"publicUrl"`
	Mode          string  `json:"mode,omitempty"`
	Subdomain     string  `json:"subdomain,omitempty"`
	RelayAddr     string  `json:"relayAddr,omitempty"`
	LocalPort     int     `json:"localPort,omitempty"`
	UptimeSeconds float64 `json:"uptimeSeconds"`
	Uptime        string  `json:"uptime"`
	RTTMs         float64 `json:"rttMs"`
	// PingSeq increments on every fresh RTT sample; the UI plots RTT only when
	// it changes instead of re-plotting the same value on each poll.
	PingSeq       uint64 `json:"pingSeq"`
	ActiveStreams int64  `json:"activeStreams"`
	RxBytes       uint64 `json:"rxBytes"`
	TxBytes       uint64 `json:"txBytes"`
	Reconnects    int    `json:"reconnects"`
	LastError     string `json:"lastError,omitempty"`
	// LocalRelay is the control address of the relay Snap Tunnel launched itself
	// ("" when it did not); DefaultRelay is the -relay flag value.
	LocalRelay   string `json:"localRelay,omitempty"`
	DefaultRelay string `json:"defaultRelay,omitempty"`
	// AutoRelay: Snap Tunnel may launch its own relay. RelayOverride: -relay or
	// -pair was given. SavedRelay: metadata (never the token) of the opt-in
	// saved remote relay.
	AutoRelay     bool            `json:"autoRelay,omitempty"`
	RelayOverride bool            `json:"relayOverride,omitempty"`
	SavedRelay    *savedRelayMeta `json:"savedRelay,omitempty"`

	// TargetMode is "port", "folder" or "file"; TargetPath is the shared
	// folder/file. LocalPort (above) is then the built-in file server's port.
	TargetMode string `json:"targetMode,omitempty"`
	TargetPath string `json:"targetPath,omitempty"`
	// NetworkScope is "local" (This PC) or "lan" (Local Wi-Fi) for a loopback
	// relay and absent for a remote one; LANIP is the address in the public
	// URL in Local Wi-Fi mode; HTTPPort is the relay's HTTP edge port.
	NetworkScope string `json:"networkScope,omitempty"`
	LANIP        string `json:"lanIP,omitempty"`
	HTTPPort     int    `json:"httpPort,omitempty"`
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := Status{
		State:         m.state,
		Connected:     m.state == "connected",
		PublicURL:     m.publicURL,
		RxBytes:       m.stats.rx.Load(),
		TxBytes:       m.stats.tx.Load(),
		Reconnects:    m.reconnects,
		LastError:     m.lastErr,
		ActiveStreams: m.active.Load(),
		Uptime:        "0s",
		DefaultRelay:  m.defaultRelay,
		AutoRelay:     m.autoRelay,
		RelayOverride: m.relayOverride,
	}
	if m.saved != nil {
		st.SavedRelay = m.saved.meta().ptr()
	}
	if m.local != nil {
		st.LocalRelay = m.local.addr
	}
	if m.cfg.Subdomain != "" {
		st.Mode, st.Subdomain, st.RelayAddr, st.LocalPort = m.cfg.Mode, m.cfg.Subdomain, m.cfg.RelayAddr, m.cfg.LocalPort
		st.TargetMode, st.NetworkScope = m.cfg.TargetMode, m.cfg.Scope
		if st.TargetMode == "" {
			st.TargetMode = targetPort
		}
		if st.TargetMode != targetPort {
			st.TargetPath = m.cfg.TargetPath
		}
		if m.cfg.Scope == "lan" {
			st.LANIP = m.cfg.LANIP
		}
	}
	switch {
	case m.httpPort > 0:
		st.HTTPPort = m.httpPort
	case m.local != nil:
		st.HTTPPort = m.local.httpPort
	}
	if st.Connected {
		d := time.Since(m.connectedAt)
		st.UptimeSeconds = d.Seconds()
		st.Uptime = d.Round(time.Second).String()
		if m.sess != nil {
			st.RTTMs = float64(m.sess.RTT().Microseconds()) / 1000.0
			st.PingSeq = m.sess.PingSeq()
		}
	}
	return st
}

// ------------------------------------------------------------------ HTTP API

type startRequest struct {
	LocalPort flexInt `json:"localPort"`
	Subdomain string  `json:"subdomain"`
	RelayAddr string  `json:"relayAddr"`
	Mode      string  `json:"mode"`
	// Token and CertFP are optional: blank means "use the managed local relay's
	// (when RelayAddr is that relay) or else the -token / -cert-fp defaults".
	Token  string `json:"token"`
	CertFP string `json:"certFP"`

	// TargetMode is "port" (default: forward to LocalPort), "folder" or "file"
	// (Snap Tunnel serves TargetPath itself).
	TargetMode string `json:"targetMode"`
	TargetPath string `json:"targetPath"`
	// NetworkScope is "local" (This PC, default) or "lan" (Local Wi-Fi) and only
	// applies to a loopback relay; LANIP picks the address phones use.
	NetworkScope string `json:"networkScope"`
	LANIP        string `json:"lanIP"`
	// PairingLink is a mytunnel:// link filling in relay, token, fingerprint
	// and public domain. It is used for this start only, never stored.
	PairingLink string `json:"pairingLink"`
	// RememberRelay (opt-in) stores a relay's address, token, pin and public
	// domain in saved-relay.json after a successful start. Ignored for the
	// managed local relay, whose secrets are random per run and never touch disk.
	RememberRelay bool `json:"rememberRelay"`
}

// getLocal returns the managed relay (nil if none). It changes at runtime now
// that a scope switch restarts it, hence the lock. A relay that has exited (it
// crashed, or was ended in Task Manager) is forgotten here, so that the next
// start launches a new one instead of dialing the dead one.
func (m *Manager) getLocal() *localRelay {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.local.exited() {
		m.local = nil
	}
	return m.local
}

func (m *Manager) setLocal(lr *localRelay) {
	m.mu.Lock()
	m.local = lr
	m.mu.Unlock()
}

// resolveCreds picks the token and certificate fingerprint for a connection.
// Explicit values win. Otherwise the credentials of the relay we launched
// ourselves are used, but ONLY when the target really is that loopback relay,
// so its secrets can never be sent to a remote host; everything else falls back
// to the command-line / environment defaults.
func (m *Manager) resolveCreds(reqToken, reqFP, relayAddr string) (token, fp string) {
	token, fp = strings.TrimSpace(reqToken), strings.TrimSpace(reqFP)
	if local := m.getLocal(); local != nil && sameRelay(relayAddr, local.addr) {
		if token == "" {
			token = local.token
		}
		if fp == "" {
			fp = local.fp
		}
	}
	if token == "" {
		token = m.defToken
	}
	if fp == "" {
		fp = m.defCertFP
	}
	return token, fp
}

// resolveScope validates a start request's networkScope / lanIP for the relay
// host. A remote relay always yields ("", "", nil): the fields are ignored
// (even malformed ones). A loopback relay yields "local" or "lan"; for "lan"
// the LAN address defaults to the recommended one and must otherwise be one of
// this machine's own addresses (it ends up in a public URL).
func resolveScope(relayHost, scope, lanIP string) (outScope, outLAN string, err error) {
	scope = strings.ToLower(strings.TrimSpace(scope))
	if !isLoopbackHost(relayHost) {
		return "", "", nil
	}
	switch scope {
	case "":
		scope = "local"
	case "local", "lan":
	default:
		return "", "", errors.New(`networkScope must be "local" or "lan"`)
	}
	if scope == "local" {
		return "local", "", nil
	}
	if lanIP = strings.TrimSpace(lanIP); lanIP == "" {
		if lanIP = recommendedLANIP(detectLANIPs()); lanIP == "" {
			return "", "", errors.New("no LAN address found: connect this PC to Wi-Fi or Ethernet, or use This PC")
		}
	} else if !validLANIP(lanIP) {
		return "", "", errors.New("lanIP " + lanIP + " is not an address of this machine")
	}
	return "lan", lanIP, nil
}

func sameHostPort(a, b string) bool {
	ha, pa, err1 := net.SplitHostPort(a)
	hb, pb, err2 := net.SplitHostPort(b)
	return err1 == nil && err2 == nil && pa == pb && strings.EqualFold(ha, hb)
}

func (m *Manager) handleStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		jsonError(w, http.StatusMethodNotAllowed, "use POST")
		return
	}
	var req startRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	cfg := tunnelConfig{
		LocalPort:  int(req.LocalPort),
		Subdomain:  strings.ToLower(strings.TrimSpace(req.Subdomain)),
		Mode:       strings.ToLower(strings.TrimSpace(req.Mode)),
		TargetMode: strings.ToLower(strings.TrimSpace(req.TargetMode)),
		TargetPath: strings.TrimSpace(req.TargetPath),
	}
	if cfg.Mode == "" {
		cfg.Mode = "http"
	}
	if cfg.TargetMode == "" {
		cfg.TargetMode = targetPort
	}
	bad := func(msg string) { jsonError(w, http.StatusBadRequest, msg) }
	switch {
	case cfg.TargetMode != targetPort && cfg.TargetMode != targetFolder && cfg.TargetMode != targetFile:
		bad(`targetMode must be "port", "folder" or "file"`)
		return
	case cfg.TargetMode == targetPort && (cfg.LocalPort < 1 || cfg.LocalPort > 65535):
		bad("localPort must be between 1 and 65535")
		return
	case cfg.Mode != "http" && cfg.Mode != "tcp":
		bad(`mode must be "http" or "tcp"`)
		return
	case cfg.TargetMode != targetPort && cfg.Mode != "http":
		bad("a folder or file can only be shared in HTTP mode")
		return
	case !subdomainRE.MatchString(cfg.Subdomain):
		bad("subdomain must be 1-32 chars of a-z, 0-9 or '-' (not at the ends)")
		return
	}
	if cfg.TargetMode != targetPort {
		_, abs, err := newStaticHandler(cfg.TargetMode, cfg.TargetPath)
		if err != nil {
			bad(err.Error())
			return
		}
		cfg.TargetPath = abs
	}

	// A pairing link supplies relay, token, certificate pin and public domain.
	// What the user typed wins; the link's secrets only ever go to the relay
	// the link names.
	var pl *pairlink.Link
	if raw := strings.TrimSpace(req.PairingLink); raw != "" {
		l, err := parsePairingLink(raw)
		if err != nil {
			bad(err.Error())
			return
		}
		pl = &l
	}
	local := m.getLocal()
	relayInput := strings.TrimSpace(req.RelayAddr)
	if relayInput == "" && pl != nil {
		relayInput = pl.Addr()
	}
	if relayInput == "" { // blank means "the local relay": the one we manage, else the -relay default
		switch {
		case local != nil:
			relayInput = local.addr
		case m.defaultRelay != "":
			relayInput = m.defaultRelay
		}
	}
	var err error
	if cfg.RelayAddr, cfg.RelayHost, err = normalizeRelayAddr(relayInput); err != nil {
		bad(err.Error())
		return
	}

	// The managed local relay: an address of it (127.0.0.1, localhost, [::1], or
	// a stale copy of this PC's own LAN address with its port) always connects
	// with ITS in-memory token and certificate pin, whatever stale values the UI
	// or a pairing link carry; its certificate is new on every launch. Dial the
	// address it really listens on.
	managed := local != nil && (sameRelay(cfg.RelayAddr, local.addr) || isOwnLANAddr(cfg.RelayAddr, local.addr))
	reqToken, reqFP := req.Token, req.CertFP
	if managed {
		cfg.RelayAddr = local.addr
		_, cfg.RelayHost, _ = normalizeRelayAddr(local.addr)
		reqToken, reqFP = "", ""
	} else {
		// A REMOTE relay: its credentials come from what was typed, else from a
		// pairing link that names this very host:port, else from -pair, else
		// from the saved relay for this host:port; they are never sent anywhere
		// else.
		saved := m.getSaved()
		switch {
		case pl != nil && sameHostPort(cfg.RelayAddr, pl.Addr()):
			if strings.TrimSpace(reqToken) == "" {
				reqToken = pl.Token
			}
			if strings.TrimSpace(reqFP) == "" {
				reqFP = pl.FP
			}
			cfg.PairDomain, cfg.PairScheme = pl.Domain, pl.Scheme
		case pl == nil && m.defPair != nil && sameHostPort(cfg.RelayAddr, m.defPair.Addr()):
			cfg.PairDomain, cfg.PairScheme = m.defPair.Domain, m.defPair.Scheme // from -pair
		case pl == nil && saved != nil && sameHostPort(cfg.RelayAddr, saved.RelayAddr):
			if strings.TrimSpace(reqToken) == "" {
				reqToken = saved.Token
			}
			if strings.TrimSpace(reqFP) == "" {
				reqFP = saved.CertFP
			}
			cfg.PairDomain, cfg.PairScheme = saved.PublicDomain, saved.PublicScheme
		}
	}
	cfg.OverrideDomain, cfg.OverrideScheme = m.overrideDomain, m.overrideScheme

	// Network scope only means something for a loopback relay; for a remote one
	// it is ignored on purpose (a remote relay is never launched or rebound).
	if cfg.Scope, cfg.LANIP, err = resolveScope(cfg.RelayHost, req.NetworkScope, req.LANIP); err != nil {
		bad(err.Error())
		return
	}

	cfg.ReqToken, cfg.ReqFP = strings.TrimSpace(reqToken), strings.TrimSpace(reqFP)
	cfg.Token, cfg.CertFP = m.resolveCreds(reqToken, reqFP, cfg.RelayAddr)
	cfg.Insecure = m.insecure

	if err := m.Start(cfg); err != nil {
		var rej *rejectedError
		var cfgErr *configError
		code := http.StatusBadGateway
		switch {
		case errors.As(err, &rej):
			code = http.StatusConflict
			if rej.code == http.StatusUnauthorized {
				code = http.StatusUnauthorized
			}
		case errors.As(err, &cfgErr):
			code = http.StatusBadRequest
		}
		writeJSON(w, code, map[string]any{"error": err.Error(), "status": m.Status()})
		return
	}
	reply := startReply{Status: m.Status()}
	if req.RememberRelay && !managed {
		rec := savedRelay{
			RelayAddr: cfg.RelayAddr, Token: cfg.Token, CertFP: cfg.CertFP,
			PublicDomain: cfg.PairDomain, PublicScheme: cfg.PairScheme,
		}
		if err := writeSavedRelay(rec); err != nil {
			m.log.Warn("could not save the relay", "err", err)
			reply.SaveError = "the tunnel is up, but the relay could not be remembered: " + err.Error()
		} else {
			m.setSaved(&rec)
			reply.Status.SavedRelay = rec.meta().ptr()
		}
	}
	writeJSON(w, http.StatusOK, reply)
}

// startReply is the successful reply of POST /api/tunnel/start: the Status
// plus, when "Remember this relay" failed to save, a note for the UI.
type startReply struct {
	Status
	SaveError string `json:"saveError,omitempty"`
}

// isOwnLANAddr reports whether hostport is one of THIS machine's own addresses
// carrying the managed relay's control port. The control port listens on
// loopback only, so such an address can only be a stale copy of the managed
// relay (a LAN address remembered from an earlier run), never somebody else's.
func isOwnLANAddr(hostport, managedAddr string) bool {
	h, p, err := net.SplitHostPort(hostport)
	if err != nil {
		return false
	}
	_, mp, err := net.SplitHostPort(managedAddr)
	if err != nil || p != mp {
		return false
	}
	h = strings.Trim(h, "[]")
	return net.ParseIP(h) != nil && validLANIP(h)
}

func (m *Manager) handleStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		jsonError(w, http.StatusMethodNotAllowed, "use POST")
		return
	}
	m.Stop()
	writeJSON(w, http.StatusOK, m.Status())
}

func (m *Manager) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		jsonError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	writeJSON(w, http.StatusOK, m.Status())
}

// guard protects the loopback control API from malicious web pages: the Host
// header must be a loopback name (anti DNS-rebinding) and any browser-supplied
// Origin / Sec-Fetch-Site must be same-origin (anti CSRF). Without this, any
// site you visit could POST to 127.0.0.1:4040 and expose your local services.
func guard(listenAddr string, next http.Handler) http.Handler {
	_, port, _ := net.SplitHostPort(listenAddr)
	allowed := map[string]bool{strings.ToLower(listenAddr): true}
	for _, h := range []string{"127.0.0.1", "localhost", "[::1]"} {
		allowed[h+":"+port] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowed[strings.ToLower(r.Host)] {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if o := r.Header.Get("Origin"); o != "" {
			u, err := url.Parse(o)
			if err != nil || !strings.EqualFold(u.Host, r.Host) {
				http.Error(w, "forbidden origin", http.StatusForbidden)
				return
			}
		}
		if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
			http.Error(w, "forbidden cross-site request", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// newUIHandler builds the Control Panel / API router, wrapped in guard.
func newUIHandler(mgr *Manager, uiAddr string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/index.html" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(web.Index)
	})
	mux.HandleFunc("/api/tunnel/start", mgr.handleStart)
	mux.HandleFunc("/api/tunnel/stop", mgr.handleStop)
	mux.HandleFunc("/api/status", mgr.handleStatus)
	mux.HandleFunc("/api/saved-relay", mgr.handleSavedRelay)
	mux.HandleFunc("/api/events", mgr.insp.ServeEvents)
	mux.HandleFunc("/api/replay", mgr.insp.ServeReplay)
	mux.HandleFunc("/api/browse", handleBrowse)
	mux.HandleFunc("/api/lan-ips", handleLANIPs)
	mux.HandleFunc("/api/qr", mgr.handleQR)
	mux.HandleFunc("/api/shutdown", mgr.handleShutdown)
	return guard(uiAddr, mgr.ui.track(mux))
}

// ------------------------------------------------------- managed local relay

const (
	relayReadyTimeout = 5 * time.Second
	relayStopGrace    = 2 * time.Second
	relayProbeTimeout = 200 * time.Millisecond
)

// localRelay is a relay process started (and owned) by this Snap Tunnel.
type localRelay struct {
	addr  string // control address clients dial, e.g. 127.0.0.1:9000
	token string
	fp    string // SHA-256 of its certificate, from its READY line

	// scope is "local" (This PC: every listener on loopback) or "lan" (Local
	// Wi-Fi: HTTP and TCP edges on all interfaces; the control port stays on
	// loopback in both). httpPort/tcpPort are the edge ports it really bound.
	scope             string
	httpPort, tcpPort int
	httpAddr          string // as printed in READY, e.g. 127.0.0.1:8080 or [::]:8080

	cmd   *exec.Cmd
	stdin io.WriteCloser
	done  chan struct{} // closed when the process has exited and been reaped
}

// exited reports whether the relay process has ended.
func (lr *localRelay) exited() bool {
	if lr == nil {
		return false
	}
	select {
	case <-lr.done:
		return true
	default:
		return false
	}
}

// stop releases the relay: closing its stdin makes it shut down gracefully
// (-exit-on-stdin-eof); if it has not exited after relayStopGrace it is killed.
func (lr *localRelay) stop(log *slog.Logger) {
	if lr == nil {
		return
	}
	_ = lr.stdin.Close()
	select {
	case <-lr.done:
		return
	case <-time.After(relayStopGrace):
	}
	log.Warn("local relay did not exit after stdin closed; killing it")
	_ = lr.cmd.Process.Kill()
	select {
	case <-lr.done:
	case <-time.After(relayStopGrace):
	}
}

func isLoopbackHost(h string) bool {
	h = strings.Trim(strings.ToLower(h), "[]")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// sameRelay reports whether two host:port relay addresses are the same
// loopback endpoint ("localhost:9000" == "127.0.0.1:9000"). A non-loopback
// host never matches, so a remote relay is never mistaken for the managed one.
func sameRelay(a, b string) bool {
	ha, pa, err1 := net.SplitHostPort(a)
	hb, pb, err2 := net.SplitHostPort(b)
	if err1 != nil || err2 != nil || pa != pb {
		return false
	}
	if isLoopbackHost(ha) && isLoopbackHost(hb) {
		return true
	}
	return strings.EqualFold(ha, hb) && isLoopbackHost(ha)
}

// relayBinaryNames lists the file names the relay may have, preferred first: the
// short name, then the name of the release download (relay-windows-amd64.exe), so
// a relay saved straight from the Releases page works without renaming it.
func relayBinaryNames() []string {
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	return []string{"relay" + ext, "relay-" + runtime.GOOS + "-" + runtime.GOARCH + ext}
}

// relayBinaryPath looks for the relay executable next to Snap Tunnel, then in the
// working directory. When there is none, the error says which file to put where.
func relayBinaryPath() (string, error) {
	var dirs []string
	if exe, err := os.Executable(); err == nil {
		dirs = append(dirs, filepath.Dir(exe))
	}
	if wd, err := os.Getwd(); err == nil {
		dirs = append(dirs, wd)
	}
	names := relayBinaryNames()
	for _, d := range dirs {
		for _, name := range names {
			p := filepath.Join(d, name)
			if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
				return p, nil
			}
		}
	}
	where := "the folder Snap Tunnel runs from"
	if len(dirs) > 0 {
		where = dirs[0]
	}
	return "", &configError{fmt.Sprintf("This PC and Local Wi-Fi need the relay program, which was not found. "+
		"Put %s (or %s) from the same release in %s, then press Start again", names[1], names[0], where)}
}

// freeLoopbackAddr returns 127.0.0.1:<preferred> when that port is free, else
// 127.0.0.1:0 (the relay then picks a free port and reports it in READY).
func freeLoopbackAddr(preferred int) string {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(preferred))
	if ln, err := net.Listen("tcp", addr); err == nil {
		_ = ln.Close()
		return addr
	}
	return "127.0.0.1:0"
}

// freeAnyAddr returns ":<preferred>" (all interfaces) when that port is free,
// else ":0". The probe binds loopback only: probing the wildcard address from
// this process would raise a firewall prompt for Snap Tunnel itself; a port that
// is taken on any interface is taken on loopback too.
func freeAnyAddr(preferred int) string {
	if ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(preferred))); err == nil {
		_ = ln.Close()
		return ":" + strconv.Itoa(preferred)
	}
	return ":0"
}

// parseReady extracts the fields of the relay's READY line:
//
//	READY control=<addr> http=<addr> tcp=<addr> fp=<64 hex>
func parseReady(line string) (fields map[string]string, ok bool) {
	rest, found := strings.CutPrefix(strings.TrimSpace(line), "READY ")
	if !found {
		return nil, false
	}
	fields = map[string]string{}
	for _, kv := range strings.Fields(rest) {
		if k, v, ok := strings.Cut(kv, "="); ok {
			fields[k] = v
		}
	}
	fp, err := normalizeFingerprint(fields["fp"])
	if err != nil || fields["control"] == "" {
		return nil, false
	}
	fields["fp"] = fp
	return fields, true
}

// errRelayListening is launchLocalRelay's answer when something already accepts
// connections at the address: a relay that is not ours to replace.
var errRelayListening = errors.New("a relay is already listening here")

// maybeStartLocalRelay launches the sibling relay binary (This PC scope) when,
// and only when, ALL of these hold: autoRelay is on, relayAddr is a loopback
// address, nothing is accepting TCP connections there, and the binary exists.
// token may be empty, in which case a random one is generated. It returns
// (nil, nil) when it decided not to launch, and an error when launching was
// attempted but failed. It is for application startup, where running without a
// local relay is fine; a tunnel start uses launchLocalRelay, which says why.
func maybeStartLocalRelay(log *slog.Logger, out io.Writer, autoRelay bool, relayAddr, token string) (*localRelay, error) {
	if !autoRelay {
		return nil, nil
	}
	hostport, host, err := normalizeRelayAddr(relayAddr)
	if err != nil || !isLoopbackHost(host) {
		return nil, nil // remote relay: never launch anything
	}
	lr, err := launchLocalRelay(log, out, hostport, token, "local")
	var missing *configError
	switch {
	case errors.Is(err, errRelayListening):
		log.Info("a relay is already listening here; not launching one", "addr", hostport)
		return nil, nil
	case errors.As(err, &missing):
		log.Warn("auto-relay: continuing without a local relay", "err", err)
		return nil, nil
	}
	return lr, err
}

// launchLocalRelay starts the relay binary at hostport (a loopback address).
// "Somebody is already listening" (errRelayListening) and "there is no relay
// binary" (a *configError) are distinct errors: they need opposite actions from
// the user, so they must never be reported as each other.
func launchLocalRelay(log *slog.Logger, out io.Writer, hostport, token, scope string) (*localRelay, error) {
	if c, err := net.DialTimeout("tcp", hostport, relayProbeTimeout); err == nil {
		_ = c.Close()
		return nil, errRelayListening
	}
	bin, err := relayBinaryPath()
	if err != nil {
		return nil, err
	}
	if token == "" {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, err
		}
		token = hex.EncodeToString(b[:])
	}
	return spawnLocalRelay(log, out, bin, hostport, token, scope)
}

// spawnLocalRelay starts relay at bin and waits for its READY line.
//
// Control is ALWAYS bound to loopback (the tunnel's control port stays private
// to this machine). The HTTP/TCP edges are loopback too for scope "local" (no
// firewall prompt, nothing exposed) and on all interfaces for "lan", each
// preferring :8080 / :8081 and falling back to a free port.
func spawnLocalRelay(log *slog.Logger, out io.Writer, bin, hostport, token, scope string) (*localRelay, error) {
	httpAddr, tcpAddr := freeLoopbackAddr(8080), freeLoopbackAddr(8081)
	if scope == "lan" {
		httpAddr, tcpAddr = freeAnyAddr(8080), freeAnyAddr(8081)
	}
	cmd := exec.Command(bin,
		"-exit-on-stdin-eof",
		"-tunnel-addr", hostport,
		"-http-addr", httpAddr,
		"-tcp-addr", tcpAddr,
	)
	cmd.Env = append(os.Environ(), "MYTUNNEL_TOKEN="+token)
	hideWindow(cmd)
	stdin, err := cmd.StdinPipe() // held open for as long as we live
	if err != nil {
		return nil, err
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	cmd.Stdout, cmd.Stderr = pw, pw
	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return nil, fmt.Errorf("starting %s: %w", bin, err)
	}
	_ = pw.Close() // the child owns the write end now

	lr := &localRelay{addr: hostport, token: token, scope: scope, cmd: cmd, stdin: stdin, done: make(chan struct{})}
	type readyResult struct {
		fields map[string]string
		lines  []string
	}
	ready := make(chan readyResult, 1)
	// The relay echoes the token in its banner and pairing link; never show it.
	scrub := strings.NewReplacer(token, "<token>", url.QueryEscape(token), "<token>")
	go func() {
		defer close(lr.done)
		defer pr.Close()
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		var early []string
		sent := false
		var filter relayConsoleFilter
		for sc.Scan() {
			line := scrub.Replace(sc.Text())
			if !sent {
				if f, ok := parseReady(sc.Text()); ok {
					sent = true
					ready <- readyResult{fields: f}
					continue
				}
				early = append(early, line)
			}
			if !filter.keep(line) {
				continue
			}
			fmt.Fprintf(out, "[relay] %s\n", line)
		}
		if !sent {
			ready <- readyResult{lines: early}
		}
		_ = cmd.Wait()
	}()

	select {
	case r := <-ready:
		if r.fields == nil {
			_ = lr.stdin.Close()
			return nil, fmt.Errorf("relay exited before it was ready: %s", strings.Join(r.lines, " | "))
		}
		lr.fp = r.fields["fp"]
		// Use the address the relay actually bound (it may differ from the one
		// requested when the port was 0).
		if r.fields["control"] != "" && !strings.HasSuffix(hostport, ":0") {
			lr.addr = hostport
		} else {
			lr.addr = r.fields["control"]
		}
		lr.httpAddr = r.fields["http"]
		lr.httpPort, lr.tcpPort = addrPort(r.fields["http"]), addrPort(r.fields["tcp"])
		return lr, nil
	case <-time.After(relayReadyTimeout):
		_ = cmd.Process.Kill()
		_ = stdin.Close()
		<-lr.done
		return nil, fmt.Errorf("relay did not print its READY line within %s", relayReadyTimeout)
	}
}

// relayConsoleFilter drops the copy-paste blocks of a relay's startup banner
// from the console output of the MANAGED local relay:
//
//	Pairing link (paste it into Snap Tunnel, ...):
//	  mytunnel://127.0.0.1:9000?token=<token>&fp=...
//	Connect from another machine:
//	  snaptunnel -relay 127.0.0.1:9000 -cert-fp ... -token <token>
//
// A person using the managed relay never has to paste anything, and those lines
// suggest otherwise. A relay you start yourself (relay.exe) still prints them:
// the filter only sits between Snap Tunnel and the relay it launched.
type relayConsoleFilter struct{ skipping bool }

// keep reports whether line should be shown.
func (f *relayConsoleFilter) keep(line string) bool {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "Pairing link") || strings.HasPrefix(trimmed, "Connect from another machine") {
		f.skipping = true
		return false
	}
	if f.skipping && line != "" && (line[0] == ' ' || line[0] == '\t') {
		return false // the indented link / command under a dropped heading
	}
	f.skipping = false
	return true
}

// addrPort returns the numeric port of a "host:port" string (0 if none).
func addrPort(hostport string) int {
	if _, p, err := net.SplitHostPort(hostport); err == nil {
		if n, err := strconv.Atoi(p); err == nil {
			return n
		}
	}
	return 0
}

// ensureManagedRelay makes the relay behind a loopback target match cfg.Scope.
// opMu must be held. A relay Snap Tunnel launched earlier with the other scope is
// stopped (stdin closed, brief wait, kill if needed) and replaced by a fresh
// one that reuses the same session token; cfg is updated to the new address.
// When none of ours is running (the binary was added after startup, the launch
// failed, or the relay died) one is launched now, for either scope.
// A relay somebody else runs is never touched: This PC then connects to it with
// the credentials the user gave (and is refused without a certificate pin), and
// Local Wi-Fi is refused because its edges would not be reachable.
func (m *Manager) ensureManagedRelay(cfg *tunnelConfig) error {
	cur := m.getLocal()
	out := m.relayOut
	if out == nil {
		out = io.Discard
	}
	const lanOnlyOurs = "Local Wi-Fi needs the relay that Snap Tunnel launches itself, but "

	switch {
	case cur != nil && sameRelay(cfg.RelayAddr, cur.addr):
		if cur.scope == cfg.Scope || (cur.scope == "" && cfg.Scope == "local") {
			return nil
		}
		m.log.Info("switching the local relay", "from", cur.scope, "to", cfg.Scope)
		bin, err := relayBinaryPath()
		if err != nil {
			return err
		}
		cur.stop(m.log)
		m.setLocal(nil)
		lr, err := spawnLocalRelay(m.log, out, bin, cur.addr, cur.token, cfg.Scope)
		if err != nil { // the old port may not be free yet: let the relay pick one
			lr, err = spawnLocalRelay(m.log, out, bin, "127.0.0.1:0", cur.token, cfg.Scope)
		}
		if err != nil {
			return fmt.Errorf("restarting the local relay: %w", err)
		}
		m.setLocal(lr)
		cfg.RelayAddr = lr.addr
		_, cfg.RelayHost, _ = normalizeRelayAddr(lr.addr)
		m.adoptManagedCreds(cfg, lr)
		return nil

	case cur == nil && m.autoRelay:
		lr, err := launchLocalRelay(m.log, out, cfg.RelayAddr, m.defToken, cfg.Scope)
		var missing *configError
		switch {
		case errors.Is(err, errRelayListening) && cfg.Scope == "lan":
			return &configError{lanOnlyOurs + "another program is already using " + cfg.RelayAddr +
				". Close it and press Start again. If it is a relay you started, you can instead run it with -http-addr :8080 " +
				"and use its LAN address as the relay server."}
		case errors.Is(err, errRelayListening) && cfg.CertFP == "" && !cfg.Insecure:
			return &configError{"This PC cannot start its relay: another program is already using " + cfg.RelayAddr +
				". Close it and press Start again. If it is a relay you started, enter its token and Cert SHA-256 instead."}
		case errors.Is(err, errRelayListening):
			return nil // somebody's own relay, and we were told how to verify it
		case errors.As(err, &missing):
			return err
		case err != nil:
			return fmt.Errorf("starting the local relay: %w", err)
		}
		m.log.Info("local relay started", "control", lr.addr, "scope", lr.scope, "cert_sha256", lr.fp)
		m.setLocal(lr)
		cfg.RelayAddr = lr.addr
		_, cfg.RelayHost, _ = normalizeRelayAddr(lr.addr)
		// Its certificate was made a moment ago, so a typed token or pin can only
		// be left over from another relay (handleStart ignores them likewise).
		cfg.Token, cfg.CertFP = lr.token, lr.fp
		return nil

	case cfg.Scope == "lan" && cur == nil:
		return &configError{lanOnlyOurs + "launching it is turned off (-auto-relay=false, or -pair with a remote relay). " +
			"Restart Snap Tunnel without that option."}
	case cfg.Scope == "lan":
		return &configError{lanOnlyOurs + "the relay server is set to " + cfg.RelayAddr + " and that relay runs at " + cur.addr +
			". Press Reset to local, then Start."}
	}
	return nil
}

// adoptManagedCreds fills the token / pin the user did not type from a freshly
// started managed relay (its certificate is new on every launch).
func (m *Manager) adoptManagedCreds(cfg *tunnelConfig, lr *localRelay) {
	if cfg.ReqToken == "" {
		cfg.Token = lr.token
	}
	if cfg.ReqFP == "" {
		cfg.CertFP = lr.fp
	}
}

// prepareLocked gets everything a new run needs: the managed relay in the
// requested scope and, for folder/file targets, the built-in file server.
// opMu must be held. On error nothing is left running.
func (m *Manager) prepareLocked(cfg *tunnelConfig) (*staticServer, error) {
	var ss *staticServer
	if cfg.TargetMode == targetFolder || cfg.TargetMode == targetFile {
		var err error
		if ss, err = startStaticServer(cfg.TargetMode, cfg.TargetPath, m.log); err != nil {
			return nil, err
		}
		cfg.LocalPort = ss.port
		cfg.TargetPath = ss.path
	}
	if cfg.Scope != "" && isLoopbackHost(cfg.RelayHost) {
		if err := m.ensureManagedRelay(cfg); err != nil {
			ss.Close()
			return nil, err
		}
	}
	m.static = ss
	return ss, nil
}

// closeLocal stops the managed relay (application exit).
func (m *Manager) closeLocal(log *slog.Logger) {
	lr := m.getLocal()
	m.setLocal(nil)
	lr.stop(log)
}

func openBrowser(target string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", target)
	case "darwin":
		cmd = exec.Command("open", target)
	default:
		cmd = exec.Command("xdg-open", target)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

func main() {
	// Output first: the windowless Windows build has no stdout unless started
	// from a terminal, so everything (flag errors included) also goes to a file.
	out, errOut, logPath, logErr, closeLog := setupOutput()
	defer closeLog()
	flag.CommandLine.SetOutput(errOut)
	fatal := func(code int, msg string) {
		fmt.Fprintln(errOut, msg)
		showFatal(msg + "\n\nLog: " + logPath)
		closeLog()
		os.Exit(code)
	}

	uiAddr := flag.String("ui", "127.0.0.1:4040", "address for the Control Panel / Inspector")
	noBrowser := flag.Bool("no-browser", false, "do not open the browser on startup")
	logLevel := flag.String("log-level", "info", "log level: debug|info|warn|error")
	relayFlag := flag.String("relay", "127.0.0.1:"+defaultRelayPort, "relay control address (host:port); the UI starts out pointing here")
	tokenFlag := flag.String("token", "", "auth token the relay requires (default: $MYTUNNEL_TOKEN)")
	certFPFlag := flag.String("cert-fp", "", "SHA-256 fingerprint of the relay's TLS certificate to pin (hex, colons allowed)")
	insecure := flag.Bool("insecure", false, "connect without verifying the relay's certificate (NOT recommended; only when no -cert-fp is given)")
	autoRelay := flag.Bool("auto-relay", true, "launch the sibling relay binary when -relay is a loopback address nobody is listening on")
	pairFlag := flag.String("pair", "", "mytunnel:// pairing link printed by the relay: sets -relay, -token, -cert-fp and the public domain in one go")
	publicDomain := flag.String("public-domain", "", "override the public URL's domain (e.g. example.duckdns.org): URLs become <scheme>://<subdomain>.<domain>")
	publicScheme := flag.String("public-scheme", "", "scheme for the overridden public URL: http or https (default https)")
	autoExit := flag.Bool("auto-exit", true, "exit once the Control Panel tab has been closed for a while and no tunnel is running")
	flag.Usage = func() {
		fmt.Fprintf(errOut, "Snap Tunnel: share a local port, folder or file over HTTP(S).\n\nUsage: snaptunnel [flags]\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	explicit := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	relayOverride := explicit["relay"] || explicit["pair"]

	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(*logLevel)); err != nil {
		fatal(2, "invalid -log-level: "+err.Error())
	}
	log := slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: lvl}))
	if logErr != nil {
		log.Warn("cannot write the log file; logging to the console only", "path", logPath, "err", logErr)
	} else {
		log.Debug("logging to file", "path", logPath)
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, quit := context.WithCancel(sigCtx) // quit: the Quit button and auto-exit
	defer quit()

	ln, err := net.Listen("tcp", *uiAddr)
	if err != nil {
		// A second launch (double-click, clicked pairing link) finds the first
		// one already serving the panel: bring that up instead of failing.
		if existing := "http://" + loopbackUIHost(*uiAddr); existingInstance(existing) {
			log.Info("Snap Tunnel is already running; opening its Control Panel", "url", existing)
			if *pairFlag != "" {
				log.Warn("-pair was ignored because Snap Tunnel is already running: paste the link into the open Control Panel, or Quit and try again")
			}
			if !*noBrowser {
				_ = openBrowser(existing)
			}
			return
		}
		log.Error("cannot start the UI server", "addr", *uiAddr, "err", err)
		fatal(1, "Snap Tunnel cannot listen on "+*uiAddr+": "+err.Error())
	}

	token := *tokenFlag
	if token == "" {
		token = os.Getenv("MYTUNNEL_TOKEN")
	}
	var pair *pairlink.Link
	if *pairFlag != "" {
		l, err := parsePairingLink(*pairFlag)
		if err != nil {
			fatal(2, "invalid -pair: "+err.Error())
		}
		pair = &l
		*relayFlag, token, *certFPFlag = l.Addr(), l.Token, l.FP
		if !isLoopbackHost(l.Host) {
			*autoRelay = false // a paired relay is somebody else's: never launch one
		}
	}
	overDomain, err := pairlink.NormalizeDomain(*publicDomain)
	if err != nil {
		fatal(2, "invalid -public-domain: "+err.Error())
	}
	overScheme, err := pairlink.NormalizeScheme(*publicScheme)
	if err != nil {
		fatal(2, "invalid -public-scheme: "+err.Error())
	}
	if *certFPFlag != "" {
		if _, err := normalizeFingerprint(*certFPFlag); err != nil {
			fatal(2, "invalid -cert-fp: "+err.Error())
		}
	}

	mgr := NewManager(ctx, log)
	mgr.defToken, mgr.defCertFP, mgr.insecure, mgr.defaultRelay = token, *certFPFlag, *insecure, *relayFlag
	mgr.autoRelay, mgr.relayOut, mgr.defPair = *autoRelay, out, pair
	mgr.quit = quit
	mgr.overrideDomain, mgr.overrideScheme = overDomain, overScheme
	mgr.relayOverride = relayOverride

	// The opt-in saved remote relay (saved-relay.json) is loaded only when the
	// command line did not name a relay. It stays in memory; the token is never
	// echoed to the UI.
	if !relayOverride {
		switch sv, err := loadSavedRelay(); {
		case err != nil:
			log.Warn("ignoring the saved relay", "err", err)
		case sv != nil:
			mgr.setSaved(sv)
			log.Info("saved remote relay loaded", "relay", sv.RelayAddr)
		}
	}

	// Launch the relay ourselves when the target is loopback and nobody is
	// listening. It is tied to this process through its stdin, so it cannot
	// outlive us even if we crash or our console window is closed.
	local, err := maybeStartLocalRelay(log, out, *autoRelay, *relayFlag, token)
	if err != nil {
		log.Warn("could not start the local relay", "err", err)
	}
	if local != nil {
		mgr.setLocal(local)
		defer mgr.closeLocal(log) // the relay may be replaced at runtime: always stop the current one
		log.Info("local relay started", "control", local.addr, "cert_sha256", local.fp)
	}

	srv := &http.Server{
		Handler:           newUIHandler(mgr, *uiAddr),
		ReadHeaderTimeout: 10 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()

	uiURL := "http://" + ln.Addr().String()
	if tcp, ok := ln.Addr().(*net.TCPAddr); ok && (tcp.IP.IsUnspecified() || tcp.IP.IsLoopback()) {
		uiURL = "http://127.0.0.1:" + strconv.Itoa(tcp.Port)
	}
	log.Info("Snap Tunnel UI ready", "url", uiURL, "log", logPath)
	if !*noBrowser {
		if err := openBrowser(uiURL); err != nil {
			log.Warn("could not open the browser; open the URL manually", "err", err)
		}
	}
	if *autoExit {
		go watchIdle(ctx, mgr, log, quit)
	}

	select {
	case <-ctx.Done():
	case err := <-errc:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("UI server failed", "err", err)
		}
	}

	log.Info("shutting down")
	mgr.Stop() // also closes the built-in file server
	mgr.closeLocal(log)
	shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shCtx); err != nil {
		_ = srv.Close()
	}
	log.Info("bye")
}
