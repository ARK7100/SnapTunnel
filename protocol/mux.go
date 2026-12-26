package protocol

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Errors returned by Session and Stream.
var (
	ErrSessionClosed      = errors.New("protocol: session closed")
	ErrStreamClosed       = errors.New("protocol: write on closed stream")
	ErrStreamOverflow     = errors.New("protocol: stream receive buffer overflow")
	ErrPongTimeout        = errors.New("protocol: pong timeout (half-open connection?)")
	ErrIdleTimeout        = errors.New("protocol: idle timeout")
	ErrStreamIDsExhausted = errors.New("protocol: stream ids exhausted")
)

// CLOSE_STREAM payload: empty (or 0) = half close ("I will send no more");
// 1 = full close ("I will send no more AND I discard whatever you send").
const (
	closeHalf byte = 0
	closeFull byte = 1
)

// Config tunes a Session. The zero value is usable.
type Config struct {
	// Server selects the stream-ID parity this side allocates (server: even,
	// client: odd) so both ends may open streams without colliding.
	Server bool
	// PingInterval > 0 makes this side send PING frames; the peer always
	// answers with PONG regardless of its own configuration.
	PingInterval time.Duration
	// PongTimeout is how long to wait for a PONG before the session is torn
	// down (default 5s when PingInterval is set).
	PongTimeout time.Duration
	// IdleTimeout > 0 tears the session down if no frame at all arrives for
	// that long. Use it on the side that does not send PINGs.
	IdleTimeout time.Duration
	// WriteTimeout bounds each write to the underlying connection (default 30s).
	WriteTimeout time.Duration
	// MaxStreamBuffer bounds unread bytes buffered per stream (default 64 MiB).
	// The protocol has no flow-control frame, so a stream whose consumer falls
	// that far behind is reset instead of blocking every other stream.
	MaxStreamBuffer int
	// AcceptBacklog is the number of peer-opened streams that may await Accept.
	AcceptBacklog int
	// DisallowInbound refuses every OPEN_STREAM from the peer.
	DisallowInbound bool
}

func (c Config) withDefaults() Config {
	if c.WriteTimeout <= 0 {
		c.WriteTimeout = 30 * time.Second
	}
	if c.MaxStreamBuffer <= 0 {
		c.MaxStreamBuffer = 64 << 20
	}
	if c.AcceptBacklog <= 0 {
		c.AcceptBacklog = 128
	}
	if c.PingInterval > 0 && c.PongTimeout <= 0 {
		c.PongTimeout = 5 * time.Second
	}
	return c
}

// Session multiplexes streams over one net.Conn.
//
// Writers never touch the connection directly: they enqueue frames on a
// channel drained by a single writer goroutine, which batches them into one
// flush. Control frames (PING/PONG/resets) use a separate priority queue so
// heartbeats are never stuck behind bulk DATA, and the read loop never blocks.
type Session struct {
	conn net.Conn
	cfg  Config

	out  chan Frame // DATA / OPEN / CLOSE from stream users (ordered, back-pressured)
	ctrl chan Frame // PING / PONG / resets (priority, never blocks the read loop)

	done     chan struct{}
	failOnce sync.Once
	err      error // valid once done is closed

	mu       sync.Mutex
	streams  map[uint32]*Stream
	nextID   uint32
	acceptCh chan *Stream

	epoch   time.Time
	pongCh  chan struct{}
	pingSeq atomic.Uint64
	pingAt  atomic.Int64
	rtt     atomic.Int64

	// rttSeq counts accepted PONGs, i.e. fresh RTT samples; see PingSeq.
	rttSeq      atomic.Uint64
	lastPongSeq atomic.Uint64 // heartbeat seq already counted in rttSeq
	// probes holds the waiters of Ping calls, keyed by their PING payload.
	probeN atomic.Uint64
	probes sync.Map // uint64 -> chan struct{}

	rx, tx atomic.Uint64
}

// NewSession starts the read, write and (optionally) heartbeat goroutines.
func NewSession(conn net.Conn, cfg Config) *Session {
	cfg = cfg.withDefaults()
	s := &Session{
		conn:    conn,
		cfg:     cfg,
		out:     make(chan Frame, 256),
		ctrl:    make(chan Frame, 1024),
		done:    make(chan struct{}),
		streams: make(map[uint32]*Stream),
		epoch:   time.Now(),
		pongCh:  make(chan struct{}, 1),
	}
	if cfg.Server {
		s.nextID = 2
	} else {
		s.nextID = 1
	}
	if !cfg.DisallowInbound {
		s.acceptCh = make(chan *Stream, cfg.AcceptBacklog)
	}
	go s.readLoop()
	go s.writeLoop()
	if cfg.PingInterval > 0 {
		go s.pingLoop()
	}
	return s
}

// Done is closed when the session has terminated.
func (s *Session) Done() <-chan struct{} { return s.done }

// Err returns why the session terminated, or nil while it is alive.
func (s *Session) Err() error {
	select {
	case <-s.done:
		return s.err
	default:
		return nil
	}
}

// Close tears the session down immediately, failing every open stream.
func (s *Session) Close() error {
	s.fail(ErrSessionClosed)
	return nil
}

// RTT returns the most recent PING/PONG round-trip time (0 if none yet).
func (s *Session) RTT() time.Duration { return time.Duration(s.rtt.Load()) }

// PingSeq returns a monotonic counter that is incremented every time a fresh
// PING/PONG round trip completes (the moment RTT is updated). A caller that
// plots RTT should record a sample only when PingSeq changed since its last
// look, otherwise it re-plots the same stale value on every poll.
func (s *Session) PingSeq() uint64 { return s.rttSeq.Load() }

// probeFlag marks PING payloads sent by Ping. Heartbeat sequence numbers start
// at 1 and can never reach 2^63, so the two payload spaces cannot collide.
const probeFlag = uint64(1) << 63

// Ping sends one PING and waits up to timeout for the matching PONG, returning
// the round-trip time. It does not touch the heartbeat state, so it is safe to
// use on a session that has no PingInterval (the relay uses it to find out
// whether an existing tunnel is alive or a half-open ghost). It returns
// ErrPongTimeout when no PONG arrives in time.
func (s *Session) Ping(timeout time.Duration) (time.Duration, error) {
	id := probeFlag | s.probeN.Add(1)
	ch := make(chan struct{}, 1)
	s.probes.Store(id, ch)
	defer s.probes.Delete(id)

	var p [8]byte
	binary.BigEndian.PutUint64(p[:], id)
	start := s.now()
	select {
	case <-s.done:
		return 0, s.err
	default:
	}
	s.sendCtrl(Frame{Type: TypePing, Payload: p[:]})

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
		return time.Duration(max(s.now()-start, 1)), nil // > 0 even on a coarse clock
	case <-timer.C:
		return 0, ErrPongTimeout
	case <-s.done:
		return 0, s.err
	}
}

// NumStreams returns the number of streams currently tracked.
func (s *Session) NumStreams() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.streams)
}

// Bytes returns the DATA payload bytes received and sent over the session.
func (s *Session) Bytes() (rx, tx uint64) { return s.rx.Load(), s.tx.Load() }

// RemoteAddr returns the peer address of the underlying connection.
func (s *Session) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }

// OpenStream opens a new logical stream. meta is delivered to the peer's
// Accept side (see Stream.Meta); it may be nil.
func (s *Session) OpenStream(meta []byte) (*Stream, error) {
	if len(meta) > MaxPayload {
		return nil, ErrFrameTooLarge
	}
	s.mu.Lock()
	if s.nextID == 0 || s.nextID > math.MaxUint32-2 {
		s.mu.Unlock()
		return nil, ErrStreamIDsExhausted
	}
	id := s.nextID
	s.nextID += 2
	s.mu.Unlock()

	st := newStream(s, id, nil)
	if err := s.register(st); err != nil {
		return nil, err
	}
	if err := s.send(Frame{StreamID: id, Type: TypeOpen, Payload: append([]byte(nil), meta...)}); err != nil {
		s.removeStream(id)
		return nil, err
	}
	return st, nil
}

// Accept waits for a stream opened by the peer.
func (s *Session) Accept() (*Stream, error) {
	if s.acceptCh == nil {
		<-s.done
		return nil, s.err
	}
	select {
	case st := <-s.acceptCh:
		return st, nil
	case <-s.done:
		return nil, s.err
	}
}

// ---------------------------------------------------------------- internals

func (s *Session) register(st *Stream) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.done:
		return s.err
	default:
	}
	s.streams[st.id] = st
	return nil
}

func (s *Session) lookup(id uint32) *Stream {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.streams[id]
}

func (s *Session) removeStream(id uint32) {
	s.mu.Lock()
	delete(s.streams, id)
	s.mu.Unlock()
}

// send enqueues an ordered frame, blocking while the queue is full
// (back-pressure towards the producer).
func (s *Session) send(f Frame) error {
	select {
	case <-s.done:
		return s.err
	default:
	}
	select {
	case s.out <- f:
		return nil
	case <-s.done:
		return s.err
	}
}

// sendCtrl enqueues a priority frame without ever blocking.
func (s *Session) sendCtrl(f Frame) {
	select {
	case s.ctrl <- f:
	default:
		s.fail(errors.New("protocol: control queue overflow"))
	}
}

func (s *Session) fail(cause error) {
	s.failOnce.Do(func() {
		s.err = cause
		close(s.done)
		_ = s.conn.Close()

		s.mu.Lock()
		list := make([]*Stream, 0, len(s.streams))
		for _, st := range s.streams {
			list = append(list, st)
		}
		s.streams = make(map[uint32]*Stream)
		s.mu.Unlock()

		for _, st := range list {
			st.mu.Lock()
			if st.err == nil {
				st.err = cause
			}
			st.cond.Broadcast()
			st.mu.Unlock()
		}
	})
}

func (s *Session) readLoop() {
	br := bufio.NewReaderSize(s.conn, 64<<10)
	for {
		if s.cfg.IdleTimeout > 0 {
			_ = s.conn.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout))
		}
		f, err := ReadFrame(br)
		if err != nil {
			switch {
			case errors.Is(err, os.ErrDeadlineExceeded):
				err = ErrIdleTimeout
			default:
				err = fmt.Errorf("protocol: connection lost: %w", err)
			}
			s.fail(err)
			return
		}
		switch f.Type {
		case TypeOpen:
			s.handleOpen(f)
		case TypeData:
			s.rx.Add(uint64(len(f.Payload)))
			if st := s.lookup(f.StreamID); st != nil {
				st.push(f.Payload)
			}
		case TypeClose:
			s.handleClose(f)
		case TypePing:
			s.sendCtrl(Frame{Type: TypePong, Payload: f.Payload})
		case TypePong:
			s.handlePong(f)
		default:
			// Unknown frame types are ignored for forward compatibility.
		}
	}
}

func (s *Session) handleOpen(f Frame) {
	reject := func() {
		s.sendCtrl(Frame{StreamID: f.StreamID, Type: TypeClose, Payload: []byte{closeFull}})
	}
	// The peer may only open ids of ITS parity (server even, client odd) and
	// never id 0, which carries connection-level frames (PING/PONG). Accepting
	// one of our own ids would let a later OpenStream silently overwrite the
	// peer's stream in s.streams and cross-wire two conversations.
	if f.StreamID == 0 || (f.StreamID%2 == 0) == s.cfg.Server {
		reject()
		return
	}
	if s.acceptCh == nil || s.lookup(f.StreamID) != nil {
		reject()
		return
	}
	st := newStream(s, f.StreamID, f.Payload)
	if err := s.register(st); err != nil {
		return
	}
	select {
	case s.acceptCh <- st:
	default:
		s.removeStream(f.StreamID)
		reject()
	}
}

func (s *Session) handleClose(f Frame) {
	st := s.lookup(f.StreamID)
	if st == nil {
		return
	}
	full := len(f.Payload) > 0 && f.Payload[0] == closeFull
	st.mu.Lock()
	st.gotClose = true
	if full {
		st.peerFull = true
	}
	finished := st.sentClose
	st.cond.Broadcast()
	st.mu.Unlock()
	if finished || full {
		s.removeStream(f.StreamID)
	}
}

func (s *Session) handlePong(f Frame) {
	// Only a PONG that echoes the outstanding PING proves the path is alive.
	// A stale (previous sequence) or malformed PONG must not reset the
	// keep-alive timer, or a half-open tunnel could linger indefinitely.
	// pingLoop stores pingAt before pingSeq, so a matching seq implies a
	// matching pingAt.
	if len(f.Payload) != 8 {
		return
	}
	seq := binary.BigEndian.Uint64(f.Payload)
	if seq&probeFlag != 0 { // answer to Ping, not to the heartbeat
		if ch, ok := s.probes.Load(seq); ok {
			select {
			case ch.(chan struct{}) <- struct{}{}:
			default:
			}
		}
		return
	}
	if seq != s.pingSeq.Load() {
		return
	}
	if d := s.now() - s.pingAt.Load(); d >= 0 {
		s.rtt.Store(max(d, 1)) // 1ns floor: a coarse clock (Windows) can measure 0 over loopback, which reads as "no sample"
	}
	if s.lastPongSeq.Swap(seq) != seq { // a duplicate echo is not a new sample
		s.rttSeq.Add(1)
	}
	select {
	case s.pongCh <- struct{}{}:
	default:
	}
}

func (s *Session) now() int64 { return int64(time.Since(s.epoch)) }

func (s *Session) pingLoop() {
	t := time.NewTicker(s.cfg.PingInterval)
	defer t.Stop()
	first := true
	for {
		if !first {
			select {
			case <-t.C:
			case <-s.done:
				return
			}
		}
		first = false

		select { // drop stale pongs
		case <-s.pongCh:
		default:
		}
		seq := s.pingSeq.Load() + 1
		s.pingAt.Store(s.now())
		s.pingSeq.Store(seq)
		var p [8]byte
		binary.BigEndian.PutUint64(p[:], seq)
		s.sendCtrl(Frame{Type: TypePing, Payload: p[:]})

		timer := time.NewTimer(s.cfg.PongTimeout)
		select {
		case <-s.pongCh:
			timer.Stop()
		case <-timer.C:
			s.fail(ErrPongTimeout)
			return
		case <-s.done:
			timer.Stop()
			return
		}
	}
}

// tryNext returns the next queued frame without blocking, control frames first.
func (s *Session) tryNext() (Frame, bool) {
	select {
	case f := <-s.ctrl:
		return f, true
	default:
	}
	select {
	case f := <-s.out:
		return f, true
	default:
	}
	return Frame{}, false
}

func (s *Session) writeLoop() {
	bw := bufio.NewWriterSize(s.conn, 64<<10)
	write := func(f Frame) bool {
		_ = s.conn.SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout))
		if err := WriteFrame(bw, f); err != nil {
			s.fail(fmt.Errorf("protocol: write: %w", err))
			return false
		}
		return true
	}
	for {
		f, ok := s.tryNext()
		if !ok {
			select {
			case f = <-s.ctrl:
			case f = <-s.out:
			case <-s.done:
				return
			}
		}
		if !write(f) {
			return
		}
		for {
			f, ok = s.tryNext()
			if !ok {
				break
			}
			if !write(f) {
				return
			}
		}
		_ = s.conn.SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout))
		if err := bw.Flush(); err != nil {
			s.fail(fmt.Errorf("protocol: flush: %w", err))
			return
		}
	}
}

// ------------------------------------------------------------------- Stream

// Stream is one multiplexed virtual connection. Read must not be called from
// more than one goroutine at a time; Write may be called concurrently with
// Read and Close.
//
// Close semantics mirror TCP: CloseWrite sends CLOSE_STREAM (half close, the
// peer's Read returns io.EOF after draining) while the read side stays open;
// Close additionally discards unread data and tells the peer it is a full
// close, so the peer's further writes fail fast.
type Stream struct {
	id   uint32
	s    *Session
	meta []byte

	mu        sync.Mutex
	cond      *sync.Cond
	chunks    [][]byte
	size      int
	gotClose  bool // peer sent CLOSE_STREAM: EOF once the buffer drains
	peerFull  bool // ...and it was a full close
	rdClosed  bool // local Close called
	sentClose bool
	err       error
}

func newStream(s *Session, id uint32, meta []byte) *Stream {
	st := &Stream{id: id, s: s, meta: meta}
	st.cond = sync.NewCond(&st.mu)
	return st
}

// ID returns the stream identifier.
func (st *Stream) ID() uint32 { return st.id }

// Meta returns the metadata the opener attached to OPEN_STREAM.
func (st *Stream) Meta() []byte { return st.meta }

// PeerClosed reports whether the peer fully closed the stream (as opposed to
// only half-closing its sending side).
func (st *Stream) PeerClosed() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.peerFull
}

// push is called by the session read loop and never blocks.
func (st *Stream) push(p []byte) {
	st.mu.Lock()
	if st.rdClosed || st.gotClose || st.err != nil {
		st.mu.Unlock()
		return
	}
	if st.size+len(p) > st.s.cfg.MaxStreamBuffer {
		st.err = ErrStreamOverflow
		st.chunks, st.size = nil, 0
		reset := !st.sentClose
		st.sentClose = true
		st.cond.Broadcast()
		st.mu.Unlock()
		if reset {
			st.s.sendCtrl(Frame{StreamID: st.id, Type: TypeClose, Payload: []byte{closeFull}})
		}
		st.s.removeStream(st.id)
		return
	}
	st.chunks = append(st.chunks, p)
	st.size += len(p)
	st.cond.Broadcast()
	st.mu.Unlock()
}

// Read implements io.Reader. Buffered data is always delivered before EOF or
// an error is reported.
func (st *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	for {
		if st.rdClosed {
			return 0, io.ErrClosedPipe
		}
		if len(st.chunks) > 0 {
			n := copy(p, st.chunks[0])
			if n == len(st.chunks[0]) {
				st.chunks[0] = nil
				st.chunks = st.chunks[1:]
				if len(st.chunks) == 0 {
					st.chunks = nil
				}
			} else {
				st.chunks[0] = st.chunks[0][n:]
			}
			st.size -= n
			return n, nil
		}
		if st.gotClose {
			return 0, io.EOF
		}
		if st.err != nil {
			return 0, st.err
		}
		st.cond.Wait()
	}
}

// Write implements io.Writer. The data is copied, so p may be reused at once.
func (st *Stream) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		st.mu.Lock()
		err := st.err
		if err == nil {
			switch {
			case st.sentClose:
				err = ErrStreamClosed
			case st.peerFull:
				err = io.ErrClosedPipe
			}
		}
		st.mu.Unlock()
		if err != nil {
			return written, err
		}
		n := len(p)
		if n > ChunkSize {
			n = ChunkSize
		}
		buf := make([]byte, n)
		copy(buf, p[:n])
		if err := st.s.send(Frame{StreamID: st.id, Type: TypeData, Payload: buf}); err != nil {
			return written, err
		}
		st.s.tx.Add(uint64(n))
		written += n
		p = p[n:]
	}
	return written, nil
}

// CloseWrite half-closes the stream: the peer sees EOF after the data already
// written, but this side can still Read.
func (st *Stream) CloseWrite() error {
	st.mu.Lock()
	if st.sentClose {
		st.mu.Unlock()
		return nil
	}
	st.sentClose = true
	finished := st.gotClose
	st.mu.Unlock()
	err := st.s.send(Frame{StreamID: st.id, Type: TypeClose, Payload: []byte{closeHalf}})
	if finished {
		st.s.removeStream(st.id)
	}
	return err
}

// Close fully closes the stream and discards unread data. It is idempotent.
func (st *Stream) Close() error {
	st.mu.Lock()
	st.rdClosed = true
	st.chunks, st.size = nil, 0
	notify := !st.sentClose
	st.sentClose = true
	st.cond.Broadcast()
	st.mu.Unlock()

	var err error
	if notify {
		err = st.s.send(Frame{StreamID: st.id, Type: TypeClose, Payload: []byte{closeFull}})
	}
	st.s.removeStream(st.id)
	return err
}
