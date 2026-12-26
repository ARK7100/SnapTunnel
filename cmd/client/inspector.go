package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"snaptunnel/protocol"
)

const (
	ringSize        = 200       // requests kept for the inspector
	bodyPreviewCap  = 256 << 10 // stored preview per body; the wire is never truncated
	binaryPreview   = 4 << 10   // preview size for non-text bodies
	tapBacklogLimit = 8 << 20   // observer lag before it gives up (data path is unaffected)
	subBuffer       = 256       // SSE subscriber queue
)

// Entry is one captured HTTP transaction. This is the JSON schema pushed over
// GET /api/events and returned by POST /api/replay.
type Entry struct {
	ID         int64     `json:"id"`
	Time       time.Time `json:"time"` // when the request head was received
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	Query      string    `json:"query"`
	URL        string    `json:"url"` // request-target exactly as sent
	Proto      string    `json:"proto"`
	Host       string    `json:"host"`
	RemoteAddr string    `json:"remoteAddr,omitempty"`

	Status     int     `json:"status"` // 0 = no response was received
	StatusText string  `json:"statusText,omitempty"`
	LatencyMs  float64 `json:"latencyMs"` // request head received -> response fully received
	TTFBMs     float64 `json:"ttfbMs"`    // request head received -> response head received

	RequestHeaders  http.Header `json:"requestHeaders"`
	ResponseHeaders http.Header `json:"responseHeaders"`

	RequestBody             string `json:"requestBody"`
	RequestBodySize         int64  `json:"requestBodySize"`
	RequestBodyTruncated    bool   `json:"requestBodyTruncated"`
	RequestBodyBinary       bool   `json:"requestBodyBinary"`
	ResponseBody            string `json:"responseBody"`
	ResponseBodySize        int64  `json:"responseBodySize"`
	ResponseBodyTruncated   bool   `json:"responseBodyTruncated"`
	ResponseBodyBinary      bool   `json:"responseBodyBinary"`
	ResponseBodyDecodedFrom string `json:"responseBodyDecodedFrom,omitempty"`

	Replay   bool   `json:"replay"`
	Upgraded bool   `json:"upgraded,omitempty"` // protocol switch (e.g. WebSocket)
	Error    string `json:"error,omitempty"`
}

// ------------------------------------------------------------------ Inspector

type subscriber struct{ ch chan []byte }

// Inspector keeps the ring buffer of captured requests and fans new ones out
// to SSE subscribers.
type Inspector struct {
	log       *slog.Logger
	rootCtx   context.Context
	localPort func() int // port of the running tunnel (used by replay)

	mu     sync.Mutex
	ring   [ringSize]*Entry
	next   int // ring index of the next write
	count  int
	nextID int64
	subs   map[*subscriber]struct{}
}

func NewInspector(ctx context.Context, log *slog.Logger, localPort func() int) *Inspector {
	return &Inspector{log: log, rootCtx: ctx, localPort: localPort, subs: make(map[*subscriber]struct{})}
}

func eventBytes(e *Entry) []byte {
	b, err := json.Marshal(e)
	if err != nil {
		b = []byte(`{"error":"encode failed"}`)
	}
	var sb bytes.Buffer
	fmt.Fprintf(&sb, "id: %d\ndata: ", e.ID)
	sb.Write(b)
	sb.WriteString("\n\n")
	return sb.Bytes()
}

// record assigns an ID, stores the entry in the ring and pushes it to
// subscribers. The entry must not be modified afterwards.
func (in *Inspector) record(e *Entry) {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.nextID++
	e.ID = in.nextID
	in.ring[in.next] = e
	in.next = (in.next + 1) % ringSize
	if in.count < ringSize {
		in.count++
	}
	msg := eventBytes(e)
	for sub := range in.subs {
		select {
		case sub.ch <- msg:
		default:
			// Too slow: drop the subscription; EventSource reconnects and
			// catches up from the ring via Last-Event-ID.
			delete(in.subs, sub)
			close(sub.ch)
		}
	}
}

// snapshotLocked returns entries with ID > after, oldest first.
func (in *Inspector) snapshotLocked(after int64) []*Entry {
	out := make([]*Entry, 0, in.count)
	start := (in.next - in.count + ringSize) % ringSize
	for i := 0; i < in.count; i++ {
		if e := in.ring[(start+i)%ringSize]; e != nil && e.ID > after {
			out = append(out, e)
		}
	}
	return out
}

// ServeEvents implements GET /api/events (Server-Sent Events). Each captured
// request is sent as an unnamed event (`onmessage`) whose data is an Entry
// JSON object; the SSE id equals Entry.ID. On connect the ring buffer is
// replayed first, so a page reload keeps the history. Clients should upsert by
// Entry.ID.
func (in *Inspector) ServeEvents(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	var last int64
	if v := r.Header.Get("Last-Event-ID"); v != "" {
		last, _ = strconv.ParseInt(v, 10, 64)
	} else if v := r.URL.Query().Get("lastEventId"); v != "" {
		last, _ = strconv.ParseInt(v, 10, 64)
	}

	sub := &subscriber{ch: make(chan []byte, subBuffer)}
	in.mu.Lock()
	history := in.snapshotLocked(last)
	in.subs[sub] = struct{}{}
	in.mu.Unlock()
	defer func() {
		in.mu.Lock()
		if _, ok := in.subs[sub]; ok {
			delete(in.subs, sub)
			close(sub.ch)
		}
		in.mu.Unlock()
	}()

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache, no-transform")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, "retry: 2000\n\n")
	for _, e := range history {
		if _, err := w.Write(eventBytes(e)); err != nil {
			return
		}
	}
	fl.Flush()

	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-in.rootCtx.Done():
			return
		case msg, ok := <-sub.ch:
			if !ok {
				return
			}
			if _, err := w.Write(msg); err != nil {
				return
			}
			fl.Flush()
		case <-tick.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			fl.Flush()
		}
	}
}

// ----------------------------------------------------------- body capture

// capBuf stores at most `limit` bytes while counting everything written.
type capBuf struct {
	mu    sync.Mutex
	b     []byte
	total int64
	limit int
}

func newCapBuf() *capBuf { return &capBuf{limit: bodyPreviewCap} }

func (c *capBuf) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.total += int64(len(p))
	if room := c.limit - len(c.b); room > 0 {
		if room > len(p) {
			room = len(p)
		}
		c.b = append(c.b, p[:room]...)
	}
	c.mu.Unlock()
	return len(p), nil
}

func (c *capBuf) snapshot() (b []byte, total int64, truncated bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.b...), c.total, c.total > int64(len(c.b))
}

// preview turns captured bytes into a displayable string. Text is returned
// as-is; non-text is flagged binary and only a short lossy preview is kept.
func preview(b []byte, truncated bool) (s string, binary bool) {
	if truncated { // do not mistake a split multi-byte rune for binary data
		for i := 0; i < utf8.UTFMax && len(b) > 0 && !utf8.Valid(b); i++ {
			b = b[:len(b)-1]
		}
	}
	if utf8.Valid(b) && bytes.IndexByte(b, 0) < 0 {
		return string(b), false
	}
	if len(b) > binaryPreview {
		b = b[:binaryPreview]
	}
	return strings.ToValidUTF8(string(b), "�"), true
}

// decodedPreview is preview() after best-effort gzip decoding.
func decodedPreview(b []byte, truncated bool, contentEncoding string) (s string, binary bool, decodedFrom string) {
	if strings.EqualFold(strings.TrimSpace(contentEncoding), "gzip") && len(b) > 0 {
		if zr, err := gzip.NewReader(bytes.NewReader(b)); err == nil {
			plain, _ := io.ReadAll(io.LimitReader(zr, bodyPreviewCap)) // partial data is fine
			if len(plain) > 0 {
				s, binary = preview(plain, truncated || len(plain) >= bodyPreviewCap)
				return s, binary, "gzip"
			}
		}
	}
	s, binary = preview(b, truncated)
	return s, binary, ""
}

// ------------------------------------------------------------------- tap

var errTapDead = errors.New("tap: observer fell too far behind")

// tap is a non-blocking tee target: the data path appends to it and never
// waits; the HTTP parser goroutine consumes it. If the parser lags more than
// tapBacklogLimit the tap dies and observation of that connection stops, but
// forwarding is never affected.
type tap struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	off    int
	closed bool
	dead   bool
}

func newTap() *tap {
	t := &tap{}
	t.cond = sync.NewCond(&t.mu)
	return t
}

func (t *tap) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.dead || t.closed {
		return len(p), nil
	}
	if len(t.buf)-t.off+len(p) > tapBacklogLimit {
		t.dead = true
		t.buf, t.off = nil, 0
		t.cond.Broadcast()
		return len(p), nil
	}
	if t.off > 0 && t.off == len(t.buf) {
		t.buf, t.off = t.buf[:0], 0
	}
	t.buf = append(t.buf, p...)
	t.cond.Broadcast()
	return len(p), nil
}

// Close signals EOF to the parser once buffered data is consumed.
func (t *tap) Close() error {
	t.mu.Lock()
	t.closed = true
	t.cond.Broadcast()
	t.mu.Unlock()
	return nil
}

// Discard stops observation (used after a protocol upgrade such as WebSocket).
func (t *tap) Discard() {
	t.mu.Lock()
	t.dead = true
	t.buf, t.off = nil, 0
	t.cond.Broadcast()
	t.mu.Unlock()
}

func (t *tap) Read(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for {
		if t.dead {
			return 0, errTapDead
		}
		if t.off < len(t.buf) {
			n := copy(p, t.buf[t.off:])
			t.off += n
			return n, nil
		}
		if t.closed {
			return 0, io.EOF
		}
		t.cond.Wait()
	}
}

// ------------------------------------------------------- transaction model

type txn struct {
	req     *http.Request
	uri     string // request-target override (replay requests have no RequestURI)
	start   time.Time
	remote  string
	reqBody *capBuf
	reqDone chan struct{} // closed when the request body has been read (or failed)
	reqErr  error
	decide  chan bool // upgrade requests only: did the server answer 101?

	resBody  *capBuf
	status   int
	statusTx string
	resHdr   http.Header
	ttfb     time.Duration
	latency  time.Duration
	upgraded bool
	errMsg   string
}

func newTxn(req *http.Request, remote string) *txn {
	t := &txn{
		req: req, start: time.Now(), remote: remote,
		reqBody: newCapBuf(), reqDone: make(chan struct{}),
		resBody: newCapBuf(),
	}
	return t
}

func isUpgrade(h http.Header) bool {
	return strings.Contains(strings.ToLower(h.Get("Connection")), "upgrade") && h.Get("Upgrade") != ""
}

func requestHeaders(req *http.Request) http.Header {
	h := req.Header.Clone()
	if h == nil {
		h = http.Header{}
	}
	if req.Host != "" {
		h.Set("Host", req.Host)
	}
	if len(req.TransferEncoding) > 0 {
		h.Set("Transfer-Encoding", strings.Join(req.TransferEncoding, ", "))
	}
	return h
}

func responseHeaders(resp *http.Response) http.Header {
	h := resp.Header.Clone()
	if h == nil {
		h = http.Header{}
	}
	if len(resp.TransferEncoding) > 0 {
		h.Set("Transfer-Encoding", strings.Join(resp.TransferEncoding, ", "))
	}
	return h
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000.0 }

func (t *txn) entry() *Entry {
	e := &Entry{
		Time:       t.start,
		Method:     t.req.Method,
		Path:       t.req.URL.EscapedPath(),
		Query:      t.req.URL.RawQuery,
		URL:        t.uri,
		Proto:      t.req.Proto,
		Host:       t.req.Host,
		RemoteAddr: t.remote,

		Status:          t.status,
		StatusText:      t.statusTx,
		LatencyMs:       ms(t.latency),
		TTFBMs:          ms(t.ttfb),
		RequestHeaders:  requestHeaders(t.req),
		ResponseHeaders: t.resHdr,
		Upgraded:        t.upgraded,
		Error:           t.errMsg,
	}
	if e.ResponseHeaders == nil {
		e.ResponseHeaders = http.Header{}
	}
	if e.URL == "" {
		e.URL = t.req.RequestURI
	}
	if e.URL == "" {
		e.URL = t.req.URL.RequestURI()
	}
	rb, rtotal, rtrunc := t.reqBody.snapshot()
	e.RequestBody, e.RequestBodyBinary = preview(rb, rtrunc)
	e.RequestBodySize, e.RequestBodyTruncated = rtotal, rtrunc

	sb, stotal, strunc := t.resBody.snapshot()
	e.ResponseBody, e.ResponseBodyBinary, e.ResponseBodyDecodedFrom =
		decodedPreview(sb, strunc, e.ResponseHeaders.Get("Content-Encoding"))
	e.ResponseBodySize, e.ResponseBodyTruncated = stotal, strunc
	return e
}

// ---------------------------------------------------------------- observer

// observer watches the two byte streams of ONE tunneled connection. Bytes are
// forwarded untouched by bridge(); copies are parsed here purely to build log
// entries. Requests and responses are matched in order (HTTP/1.1 semantics).
type observer struct {
	in     *Inspector
	remote string

	reqTap, respTap *tap

	mu      sync.Mutex
	pending []*txn
	reqEnd  bool
	sig     chan struct{}

	respDone chan struct{}
	wg       sync.WaitGroup
}

func (in *Inspector) newObserver(remote string) *observer {
	o := &observer{
		in: in, remote: remote,
		reqTap: newTap(), respTap: newTap(),
		sig: make(chan struct{}, 1), respDone: make(chan struct{}),
	}
	o.wg.Add(2)
	go o.parseRequests()
	go o.parseResponses()
	return o
}

func (o *observer) wake() {
	select {
	case o.sig <- struct{}{}:
	default:
	}
}

func (o *observer) enqueue(t *txn) {
	o.mu.Lock()
	o.pending = append(o.pending, t)
	o.mu.Unlock()
	o.wake()
}

func (o *observer) endRequests() {
	o.mu.Lock()
	o.reqEnd = true
	o.mu.Unlock()
	o.wake()
}

// nextPending blocks until a request is waiting for its response; nil means
// no more requests will ever arrive.
func (o *observer) nextPending() *txn {
	for {
		o.mu.Lock()
		if len(o.pending) > 0 {
			t := o.pending[0]
			o.pending = o.pending[1:]
			o.mu.Unlock()
			return t
		}
		ended := o.reqEnd
		o.mu.Unlock()
		if ended {
			return nil
		}
		<-o.sig
	}
}

func (o *observer) parseRequests() {
	defer o.wg.Done()
	defer o.endRequests()
	br := bufio.NewReaderSize(o.reqTap, 32<<10)
	for {
		if _, err := br.Peek(1); err != nil {
			return
		}
		req, err := http.ReadRequest(br)
		if err != nil {
			return // not (valid) HTTP: stop observing, forwarding continues
		}
		t := newTxn(req, o.remote)
		upgrade := isUpgrade(req.Header)
		if upgrade {
			t.decide = make(chan bool, 1)
		}
		o.enqueue(t)

		_, err = io.Copy(t.reqBody, req.Body)
		if err != nil {
			t.reqErr = err
		}
		close(t.reqDone)
		if err != nil {
			return
		}
		if upgrade {
			select {
			case switched := <-t.decide:
				if switched {
					o.reqTap.Discard()
					return
				}
			case <-o.respDone:
				return
			}
		}
	}
}

// readFinalResponse skips interim 1xx responses (100-continue, 103 ...).
func readFinalResponse(br *bufio.Reader, req *http.Request) (*http.Response, error) {
	for {
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode/100 == 1 && resp.StatusCode != http.StatusSwitchingProtocols {
			continue
		}
		return resp, nil
	}
}

func (o *observer) parseResponses() {
	defer o.wg.Done()
	defer close(o.respDone)
	br := bufio.NewReaderSize(o.respTap, 32<<10)
	for {
		if _, err := br.Peek(1); err != nil {
			return
		}
		t := o.nextPending()
		if t == nil {
			return
		}
		resp, err := readFinalResponse(br, t.req)
		if err != nil {
			t.errMsg = "unreadable response: " + err.Error()
			t.latency = time.Since(t.start)
			o.in.record(t.entry())
			if t.decide != nil {
				t.decide <- false
			}
			return
		}
		t.ttfb = time.Since(t.start)
		t.status, t.statusTx = resp.StatusCode, http.StatusText(resp.StatusCode)
		t.resHdr = responseHeaders(resp)

		if resp.StatusCode == http.StatusSwitchingProtocols {
			t.upgraded = true
			t.latency = t.ttfb
			o.in.record(t.entry())
			t.decide <- true
			o.respTap.Discard()
			return
		}
		_, berr := io.Copy(t.resBody, resp.Body)
		t.latency = time.Since(t.start)
		if berr != nil {
			t.errMsg = "response body interrupted: " + berr.Error()
		}
		// Let a still-uploading request body finish being captured.
		select {
		case <-t.reqDone:
			// reqErr is only safe to read after reqDone is closed.
			if t.reqErr != nil && t.errMsg == "" {
				t.errMsg = "request body interrupted: " + t.reqErr.Error()
			}
		case <-time.After(250 * time.Millisecond):
		}
		o.in.record(t.entry())
		if t.decide != nil {
			t.decide <- false
		}
		if berr != nil {
			return
		}
	}
}

// finish waits for both parsers (the taps must be closed first) and logs any
// request that never received a response.
func (o *observer) finish() {
	o.wg.Wait()
	o.mu.Lock()
	left := o.pending
	o.pending = nil
	o.mu.Unlock()
	for _, t := range left {
		t.errMsg = "connection closed before a response was received"
		t.latency = time.Since(t.start)
		o.in.record(t.entry())
	}
}

// ------------------------------------------------------------- stream entry

// HandleStream serves one tunneled HTTP connection: it dials the local
// service, forwards bytes untouched in both directions and records every
// transaction it sees. Keep-alive, chunked bodies, pipelining and WebSocket
// upgrades all work because forwarding is byte-for-byte.
func (in *Inspector) HandleStream(ctx context.Context, st *protocol.Stream, addr string, stats *Stats) {
	remote := string(st.Meta())
	d := net.Dialer{Timeout: localDialTimeout}
	local, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		in.logUnreachable(ctx, st, remote, addr, err)
		return
	}
	defer local.Close()

	o := in.newObserver(remote)
	bridge(ctx, st, local, stats, o.reqTap, o.respTap)
	o.reqTap.Close()
	o.respTap.Close()
	o.finish()
}

// logUnreachable records a 502 for a request whose local service could not be
// reached. The request head is read (briefly) just so it can be displayed; the
// caller then closes the stream, which makes the relay answer with its 502 page.
func (in *Inspector) logUnreachable(ctx context.Context, st *protocol.Stream, remote, addr string, derr error) {
	in.log.Warn("local service unreachable", "addr", addr, "err", derr)
	got := make(chan *http.Request, 1)
	go func() {
		req, err := http.ReadRequest(bufio.NewReader(st))
		if err != nil {
			got <- nil
			return
		}
		got <- req
	}()
	var req *http.Request
	select {
	case req = <-got:
	case <-time.After(3 * time.Second):
	case <-ctx.Done():
	}
	_ = st.Close() // also unblocks the reader goroutine
	if req == nil {
		return
	}
	t := newTxn(req, remote)
	t.status, t.statusTx = http.StatusBadGateway, http.StatusText(http.StatusBadGateway)
	t.resHdr = http.Header{}
	t.errMsg = "local service unreachable: " + derr.Error()
	in.record(t.entry())
}

// ------------------------------------------------------------------- replay

// HeaderMap accepts both {"A":"b"} and {"A":["b","c"]}.
type HeaderMap map[string][]string

func (h *HeaderMap) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	out := make(HeaderMap, len(raw))
	for k, v := range raw {
		var one string
		if err := json.Unmarshal(v, &one); err == nil {
			out[k] = []string{one}
			continue
		}
		var many []string
		if err := json.Unmarshal(v, &many); err != nil {
			return fmt.Errorf("header %q must be a string or array of strings", k)
		}
		out[k] = many
	}
	*h = out
	return nil
}

type replayRequest struct {
	Method    string    `json:"method"`
	Path      string    `json:"path"`
	Query     string    `json:"query"`
	Headers   HeaderMap `json:"headers"`
	Body      string    `json:"body"`
	LocalPort flexInt   `json:"localPort"`
}

var tokenChars = func(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", r):
		default:
			return false
		}
	}
	return true
}

func jsonError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// ServeReplay implements POST /api/replay: fire a (possibly edited) request at
// 127.0.0.1:<localPort>, record it in the inspector (replay=true) and return
// the recorded Entry, which includes the live response.
func (in *Inspector) ServeReplay(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		jsonError(w, http.StatusMethodNotAllowed, "use POST")
		return
	}
	var rq replayRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<20)).Decode(&rq); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	method := strings.ToUpper(strings.TrimSpace(rq.Method))
	if method == "" {
		method = http.MethodGet
	}
	if !tokenChars(method) {
		jsonError(w, http.StatusBadRequest, "invalid method")
		return
	}
	port := int(rq.LocalPort)
	if port == 0 {
		port = in.localPort()
	}
	if port < 1 || port > 65535 {
		jsonError(w, http.StatusBadRequest, "no active tunnel: pass localPort")
		return
	}
	target := strings.TrimSpace(rq.Path)
	if target == "" {
		target = "/"
	}
	if !strings.HasPrefix(target, "/") {
		target = "/" + target
	}
	if q := strings.TrimPrefix(rq.Query, "?"); q != "" && !strings.Contains(target, "?") {
		target += "?" + q
	}
	if strings.ContainsAny(target, " \r\n\t") {
		jsonError(w, http.StatusBadRequest, "path must not contain whitespace (percent-encode it)")
		return
	}
	u, err := url.Parse("http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) + target)
	if err != nil {
		jsonError(w, http.StatusBadRequest, "invalid path: "+err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	out, err := http.NewRequestWithContext(ctx, method, u.String(), strings.NewReader(rq.Body))
	if err != nil {
		jsonError(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	out.Host = u.Host
	for k, vs := range rq.Headers {
		switch strings.ToLower(k) {
		case "content-length", "transfer-encoding":
			continue // recomputed from the (possibly edited) body
		case "host":
			if len(vs) > 0 {
				out.Host = vs[0]
			}
			continue
		}
		for _, v := range vs {
			out.Header.Add(k, v)
		}
	}
	if rq.Body == "" {
		out.Body, out.ContentLength = http.NoBody, 0
	}

	client := &http.Client{
		Transport: &http.Transport{
			DisableCompression: true, // keep the response byte-exact
			DisableKeepAlives:  true,
			Proxy:              nil,
			DialContext:        (&net.Dialer{Timeout: localDialTimeout}).DialContext,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	t := newTxn(out, "replay")
	t.uri = target
	_, _ = io.Copy(t.reqBody, strings.NewReader(rq.Body))
	close(t.reqDone)

	resp, err := client.Do(out)
	if err != nil {
		t.status, t.statusTx = http.StatusBadGateway, http.StatusText(http.StatusBadGateway)
		t.resHdr = http.Header{}
		t.latency = time.Since(t.start)
		t.errMsg = "local service unreachable: " + err.Error()
		e := t.entry()
		e.Replay = true
		in.record(e)
		writeJSON(w, http.StatusBadGateway, e)
		return
	}
	defer resp.Body.Close()
	t.ttfb = time.Since(t.start)
	t.status, t.statusTx = resp.StatusCode, http.StatusText(resp.StatusCode)
	t.resHdr = responseHeaders(resp)
	if _, berr := io.Copy(t.resBody, resp.Body); berr != nil {
		t.errMsg = "response body interrupted: " + berr.Error()
	}
	t.latency = time.Since(t.start)

	e := t.entry()
	e.Replay = true
	in.record(e)
	writeJSON(w, http.StatusOK, e)
}
