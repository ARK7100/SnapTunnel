package protocol

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"snaptunnel/internal/testutil"
)

// leakPatterns match every goroutine the protocol package starts.
var leakPatterns = []string{"protocol.(*Session)", "protocol.(*Stream)"}

// ------------------------------------------------------------------ fixtures

// pipePair returns a client (odd IDs) and server (even IDs) session joined by
// a synchronous in-memory pipe. Both are closed by t.Cleanup.
func pipePair(t *testing.T, client, server Config) (*Session, *Session) {
	t.Helper()
	a, b := net.Pipe()
	client.Server, server.Server = false, true
	c := NewSession(a, client)
	s := NewSession(b, server)
	t.Cleanup(func() { c.Close(); s.Close() })
	return c, s
}

// tcpPair is pipePair over a real loopback TCP connection (kernel buffering,
// partial reads/writes).
func tcpPair(t *testing.T, client, server Config) (*Session, *Session) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			close(accepted)
			return
		}
		accepted <- c
	}()
	cc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	sc, ok := <-accepted
	if !ok {
		t.Fatal("accept failed")
	}
	client.Server, server.Server = false, true
	c := NewSession(cc, client)
	s := NewSession(sc, server)
	t.Cleanup(func() { c.Close(); s.Close() })
	return c, s
}

// rawPeer is a hand-driven peer: the test sees every frame the Session emits
// and can inject arbitrary (even malformed) bytes.
type rawPeer struct {
	conn   net.Conn
	frames chan Frame
	wmu    sync.Mutex
}

func newRawPeer(t *testing.T, cfg Config, drain bool) (*Session, *rawPeer) {
	t.Helper()
	a, b := net.Pipe()
	s := NewSession(a, cfg)
	p := &rawPeer{conn: b, frames: make(chan Frame, 1<<14)}
	if drain {
		go func() {
			defer close(p.frames)
			for {
				f, err := ReadFrame(b)
				if err != nil {
					return
				}
				select {
				case p.frames <- f:
				default: // test is not interested; keep draining
				}
			}
		}()
	}
	t.Cleanup(func() { s.Close(); b.Close() })
	return s, p
}

func (p *rawPeer) send(t *testing.T, f Frame) {
	t.Helper()
	p.wmu.Lock()
	defer p.wmu.Unlock()
	_ = p.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if err := WriteFrame(p.conn, f); err != nil {
		t.Fatalf("raw peer write %v: %v", f, err)
	}
}

func (p *rawPeer) sendRaw(t *testing.T, b []byte) {
	t.Helper()
	p.wmu.Lock()
	defer p.wmu.Unlock()
	_ = p.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := p.conn.Write(b); err != nil {
		t.Fatalf("raw peer write: %v", err)
	}
}

// expect returns the first frame matching pred (skipping others).
func (p *rawPeer) expect(t *testing.T, what string, pred func(Frame) bool) Frame {
	t.Helper()
	timeout := time.After(3 * time.Second)
	for {
		select {
		case f, ok := <-p.frames:
			if !ok {
				t.Fatalf("connection closed while waiting for %s", what)
			}
			if pred(f) {
				return f
			}
		case <-timeout:
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func echoServer(sess *Session) {
	go func() {
		for {
			st, err := sess.Accept()
			if err != nil {
				return
			}
			go func() {
				defer st.Close()
				_, _ = io.Copy(st, st)
				_ = st.CloseWrite()
			}()
		}
	}()
}

func randBytes(t testing.TB, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func waitErr(t *testing.T, s *Session, within time.Duration) error {
	t.Helper()
	select {
	case <-s.Done():
		return s.Err()
	case <-time.After(within):
		t.Fatalf("session still alive after %v", within)
		return nil
	}
}

// --------------------------------------------------------------- basic flow

func TestMuxOpenAcceptEchoAndMeta(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	c, s := pipePair(t, Config{}, Config{})

	acc := make(chan *Stream, 1)
	go func() { st, _ := s.Accept(); acc <- st }()

	cs, err := c.OpenStream([]byte("198.51.100.7:5555"))
	if err != nil {
		t.Fatal(err)
	}
	ss := <-acc
	if ss == nil {
		t.Fatal("accept failed")
	}
	if got := string(ss.Meta()); got != "198.51.100.7:5555" {
		t.Fatalf("Meta = %q", got)
	}
	if cs.ID() != ss.ID() || cs.ID()%2 != 1 {
		t.Fatalf("ids: client=%d server=%d (client must allocate odd ids)", cs.ID(), ss.ID())
	}
	go func() { _, _ = io.Copy(ss, ss); _ = ss.CloseWrite() }()

	msg := randBytes(t, 100_000)
	go func() { _, _ = cs.Write(msg); _ = cs.CloseWrite() }()
	got, err := io.ReadAll(cs)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("echo mismatch: len=%d err=%v", len(got), err)
	}
	testutil.Eventually(t, 2*time.Second, "streams released on both sides", func() bool {
		return c.NumStreams() == 0 && s.NumStreams() == 0
	})
	rx, tx := c.Bytes()
	if rx != uint64(len(msg)) || tx != uint64(len(msg)) {
		t.Fatalf("client Bytes() = rx %d tx %d, want %d each", rx, tx, len(msg))
	}
}

func TestMuxStreamIDParityBothDirections(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	c, s := pipePair(t, Config{}, Config{})
	echoServer(c)
	echoServer(s)
	for i := 0; i < 5; i++ {
		a, err := c.OpenStream(nil)
		if err != nil {
			t.Fatal(err)
		}
		b, err := s.OpenStream(nil)
		if err != nil {
			t.Fatal(err)
		}
		if a.ID()%2 != 1 || b.ID()%2 != 0 || b.ID() == 0 {
			t.Fatalf("parity violated: client=%d server=%d", a.ID(), b.ID())
		}
		a.Close()
		b.Close()
	}
}

func TestMuxHighConcurrency(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	for _, transport := range []string{"pipe", "tcp"} {
		t.Run(transport, func(t *testing.T) {
			mk := pipePair
			if transport == "tcp" {
				mk = tcpPair
			}
			c, s := mk(t, Config{}, Config{})
			echoServer(s)
			echoServer(c) // the server side opens streams too

			const streams = 128
			var wg sync.WaitGroup
			errs := make(chan error, 2*streams)
			run := func(sess *Session, i int) {
				defer wg.Done()
				size := 1 + int(randBytes(t, 1)[0])*700 // 1 B .. ~178 KiB
				msg := randBytes(t, size)
				st, err := sess.OpenStream([]byte(fmt.Sprint(i)))
				if err != nil {
					errs <- err
					return
				}
				defer st.Close()
				werr := make(chan error, 1)
				go func() {
					// write in uneven pieces to exercise chunking
					p := msg
					for len(p) > 0 {
						n := 1 + len(p)/3
						if _, err := st.Write(p[:n]); err != nil {
							werr <- err
							return
						}
						p = p[n:]
					}
					werr <- st.CloseWrite()
				}()
				got, err := io.ReadAll(st)
				if err != nil {
					errs <- fmt.Errorf("stream %d read: %w", i, err)
					return
				}
				if err := <-werr; err != nil {
					errs <- fmt.Errorf("stream %d write: %w", i, err)
					return
				}
				if sha256.Sum256(got) != sha256.Sum256(msg) {
					errs <- fmt.Errorf("stream %d: corrupted echo (%d vs %d bytes)", i, len(got), len(msg))
				}
			}
			for i := 0; i < streams; i++ {
				wg.Add(2)
				go run(c, i)
				go run(s, i)
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Error(err)
			}
			testutil.Eventually(t, 3*time.Second, "all streams released", func() bool {
				return c.NumStreams() == 0 && s.NumStreams() == 0
			})
			if c.Err() != nil || s.Err() != nil {
				t.Fatalf("sessions died: %v / %v", c.Err(), s.Err())
			}
		})
	}
}

func TestMuxConcurrentWritersKeepFramesAtomic(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	c, s := pipePair(t, Config{}, Config{})
	acc := make(chan *Stream, 1)
	go func() { st, _ := s.Accept(); acc <- st }()
	cs, _ := c.OpenStream(nil)
	ss := <-acc

	const writers, per, rec = 16, 200, 64
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				_, _ = cs.Write(bytes.Repeat([]byte{byte('A' + w)}, rec))
			}
		}(w)
	}
	go func() { wg.Wait(); _ = cs.CloseWrite() }()

	data, err := io.ReadAll(ss)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != writers*per*rec {
		t.Fatalf("got %d bytes, want %d", len(data), writers*per*rec)
	}
	for i := 0; i < len(data); i += rec {
		r := data[i : i+rec]
		if !bytes.Equal(r, bytes.Repeat(r[:1], rec)) {
			t.Fatalf("record at %d interleaved: %q", i, r)
		}
	}
}

// ------------------------------------------------------------ close semantics

func TestMuxHalfClose(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	c, s := pipePair(t, Config{}, Config{})
	acc := make(chan *Stream, 1)
	go func() { st, _ := s.Accept(); acc <- st }()
	a, _ := c.OpenStream(nil)
	b := <-acc

	if _, err := a.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := a.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := a.CloseWrite(); err != nil { // idempotent
		t.Fatalf("second CloseWrite: %v", err)
	}
	if _, err := a.Write([]byte("x")); !errors.Is(err, ErrStreamClosed) {
		t.Fatalf("Write after CloseWrite: %v, want ErrStreamClosed", err)
	}

	got, err := io.ReadAll(b) // data then EOF (FIN)
	if err != nil || string(got) != "request" {
		t.Fatalf("peer read %q, %v", got, err)
	}
	if b.PeerClosed() {
		t.Fatal("half close must not be reported as a full close")
	}
	// The half-closed side can still receive.
	if _, err := b.Write([]byte("response")); err != nil {
		t.Fatalf("write on peer-half-closed stream: %v", err)
	}
	if c.NumStreams() != 1 || s.NumStreams() != 1 {
		t.Fatalf("stream released too early: %d/%d", c.NumStreams(), s.NumStreams())
	}
	_ = b.CloseWrite()
	got, err = io.ReadAll(a)
	if err != nil || string(got) != "response" {
		t.Fatalf("read after own CloseWrite %q, %v", got, err)
	}
	testutil.Eventually(t, 2*time.Second, "both FINs release the stream", func() bool {
		return c.NumStreams() == 0 && s.NumStreams() == 0
	})
}

func TestMuxFullClose(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	c, s := pipePair(t, Config{}, Config{})
	acc := make(chan *Stream, 1)
	go func() { st, _ := s.Accept(); acc <- st }()
	a, _ := c.OpenStream(nil)
	b := <-acc

	// Data sent before a full close is still delivered, then EOF.
	_, _ = a.Write([]byte("last words"))
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatalf("Close must be idempotent: %v", err)
	}
	got, err := io.ReadAll(b)
	if err != nil || string(got) != "last words" {
		t.Fatalf("peer read %q, %v", got, err)
	}
	if !b.PeerClosed() {
		t.Fatal("PeerClosed() = false after full close")
	}
	if _, err := b.Write([]byte("anyone?")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write to fully closed peer: %v, want io.ErrClosedPipe", err)
	}
	if _, err := a.Read(make([]byte, 1)); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Read after own Close: %v, want io.ErrClosedPipe", err)
	}
	if n, err := a.Read(nil); n != 0 || err != nil {
		t.Fatalf("zero-length Read = %d, %v", n, err)
	}
	testutil.Eventually(t, 2*time.Second, "streams released", func() bool {
		return c.NumStreams() == 0 && s.NumStreams() == 0
	})
}

func TestMuxCloseUnblocksLocalReader(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	c, s := pipePair(t, Config{}, Config{})
	go func() { _, _ = s.Accept() }()
	a, _ := c.OpenStream(nil)
	done := make(chan error, 1)
	go func() { _, err := a.Read(make([]byte, 10)); done <- err }()
	time.Sleep(20 * time.Millisecond)
	a.Close()
	select {
	case err := <-done:
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("blocked Read returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not unblock Read")
	}
}

// ----------------------------------------------------- back-pressure / limits

func TestMuxReceiveBufferOverflowResetsOnlyThatStream(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	const limit = 64 << 10
	c, s := pipePair(t, Config{}, Config{MaxStreamBuffer: limit})

	acc := make(chan *Stream, 2)
	go func() {
		for i := 0; i < 2; i++ {
			st, err := s.Accept()
			if err != nil {
				return
			}
			acc <- st
		}
	}()
	victim, _ := c.OpenStream([]byte("victim"))
	vs := <-acc // never read: a stalled consumer

	// Keep writing until the peer's reset arrives.
	chunk := make([]byte, 16<<10)
	var werr error
	deadline := time.Now().Add(5 * time.Second)
	for werr == nil && time.Now().Before(deadline) {
		_, werr = victim.Write(chunk)
	}
	if !errors.Is(werr, io.ErrClosedPipe) {
		t.Fatalf("writer error = %v, want io.ErrClosedPipe after peer reset", werr)
	}
	if !victim.PeerClosed() {
		t.Fatal("victim not marked PeerClosed")
	}
	if _, err := vs.Read(make([]byte, 1)); !errors.Is(err, ErrStreamOverflow) {
		t.Fatalf("overflowed stream Read = %v, want ErrStreamOverflow", err)
	}

	// The session and other streams are unaffected.
	other, _ := c.OpenStream([]byte("other"))
	os := <-acc
	go func() { _, _ = io.Copy(os, os); _ = os.CloseWrite() }()
	_, _ = other.Write([]byte("still alive"))
	_ = other.CloseWrite()
	got, err := io.ReadAll(other)
	if err != nil || string(got) != "still alive" {
		t.Fatalf("healthy stream broken by neighbour overflow: %q %v", got, err)
	}
	if c.Err() != nil || s.Err() != nil {
		t.Fatalf("session died: %v / %v", c.Err(), s.Err())
	}
}

func TestMuxWriteBlocksWhenTransportStalls(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	// The raw peer never reads: the kernel/pipe is "full". Writers must block
	// on the bounded send queue instead of buffering without limit.
	s, p := newRawPeer(t, Config{}, false)
	st, err := s.OpenStream(nil)
	if err != nil {
		t.Fatal(err)
	}
	var written atomic.Int64
	done := make(chan error, 1)
	go func() {
		chunk := make([]byte, ChunkSize)
		for {
			if _, err := st.Write(chunk); err != nil {
				done <- err
				return
			}
			written.Add(ChunkSize)
		}
	}()
	time.Sleep(300 * time.Millisecond)
	w1 := written.Load()
	time.Sleep(200 * time.Millisecond)
	w2 := written.Load()
	if w1 != w2 {
		t.Fatalf("writer still progressing (%d -> %d) although nothing is read", w1, w2)
	}
	// Queue (256 frames) + one in-flight frame + bufio buffer.
	if max := int64(260 * ChunkSize); w2 > max {
		t.Fatalf("%d bytes accepted with a stalled transport; bound is %d", w2, max)
	}
	p.conn.Close() // transport dies -> blocked writer must be released
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected an error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("writer stayed blocked after the transport died")
	}
}

func TestMuxAcceptBacklogOverflowRejects(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	c, s := pipePair(t, Config{}, Config{AcceptBacklog: 2})
	var sts []*Stream
	for i := 0; i < 5; i++ {
		st, err := c.OpenStream(nil)
		if err != nil {
			t.Fatal(err)
		}
		sts = append(sts, st)
	}
	testutil.Eventually(t, 2*time.Second, "3 streams rejected", func() bool {
		n := 0
		for _, st := range sts {
			if st.PeerClosed() {
				n++
			}
		}
		return n == 3
	})
	for i := 0; i < 2; i++ {
		if _, err := s.Accept(); err != nil {
			t.Fatal(err)
		}
	}
	if s.Err() != nil {
		t.Fatal("backlog overflow must not kill the session")
	}
}

func TestMuxDisallowInbound(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	c, s := pipePair(t, Config{}, Config{DisallowInbound: true})
	st, _ := c.OpenStream(nil)
	got, err := io.ReadAll(st)
	if err != nil || len(got) != 0 || !st.PeerClosed() {
		t.Fatalf("inbound stream not refused: %q %v peerClosed=%v", got, err, st.PeerClosed())
	}
	acc := make(chan error, 1)
	go func() { _, err := s.Accept(); acc <- err }()
	select {
	case <-acc:
		t.Fatal("Accept returned while session alive")
	case <-time.After(50 * time.Millisecond):
	}
	s.Close()
	if err := <-acc; !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Accept after Close = %v", err)
	}
}

func TestMuxLargeWriteIsChunkedAndCopied(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	s, p := newRawPeer(t, Config{}, true)
	st, _ := s.OpenStream([]byte("m"))
	open := p.expect(t, "OPEN", func(f Frame) bool { return f.Type == TypeOpen })
	if open.StreamID != st.ID() || string(open.Payload) != "m" {
		t.Fatalf("bad OPEN %v", open)
	}
	msg := randBytes(t, 3*ChunkSize+100)
	orig := append([]byte(nil), msg...)
	if n, err := st.Write(msg); err != nil || n != len(msg) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	for i := range msg { // caller may reuse its buffer immediately
		msg[i] = 0
	}
	var got []byte
	sizes := []int{}
	for len(got) < len(orig) {
		f := p.expect(t, "DATA", func(f Frame) bool { return f.Type == TypeData })
		if len(f.Payload) > ChunkSize {
			t.Fatalf("DATA frame of %d bytes exceeds ChunkSize", len(f.Payload))
		}
		sizes = append(sizes, len(f.Payload))
		got = append(got, f.Payload...)
	}
	if !bytes.Equal(got, orig) {
		t.Fatal("payload altered (buffer not copied?)")
	}
	if fmt.Sprint(sizes) != fmt.Sprint([]int{ChunkSize, ChunkSize, ChunkSize, 100}) {
		t.Fatalf("frame sizes %v", sizes)
	}
}

// ------------------------------------------------------------------ keepalive

func TestMuxPingPongMeasuresRTT(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	c, s := pipePair(t, Config{PingInterval: 20 * time.Millisecond, PongTimeout: time.Second}, Config{})
	testutil.Eventually(t, 2*time.Second, "RTT measured", func() bool { return c.RTT() > 0 })
	time.Sleep(150 * time.Millisecond) // several heartbeat cycles
	if c.Err() != nil || s.Err() != nil {
		t.Fatalf("heartbeat killed a healthy session: %v / %v", c.Err(), s.Err())
	}
	if s.RTT() != 0 {
		t.Fatal("non-pinging side should not report an RTT")
	}
}

func TestMuxPongTimeoutTearsDownHalfOpenConnection(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	// Peer swallows PINGs (half-open NAT entry).
	s, p := newRawPeer(t, Config{PingInterval: 30 * time.Millisecond, PongTimeout: 60 * time.Millisecond}, true)
	st, _ := s.OpenStream(nil)
	p.expect(t, "PING", func(f Frame) bool { return f.Type == TypePing && len(f.Payload) == 8 })

	readErr := make(chan error, 1)
	go func() { _, err := st.Read(make([]byte, 1)); readErr <- err }()
	if err := waitErr(t, s, 2*time.Second); !errors.Is(err, ErrPongTimeout) {
		t.Fatalf("session error = %v, want ErrPongTimeout", err)
	}
	if err := <-readErr; !errors.Is(err, ErrPongTimeout) {
		t.Fatalf("blocked stream Read = %v, want ErrPongTimeout", err)
	}
	if _, err := s.OpenStream(nil); !errors.Is(err, ErrPongTimeout) {
		t.Fatalf("OpenStream after teardown = %v", err)
	}
}

func TestMuxStaleOrForgedPongDoesNotCountAsAlive(t *testing.T) {
	cases := map[string]func(ping []byte) []byte{
		"previous sequence": func(ping []byte) []byte {
			b := make([]byte, 8)
			binary.BigEndian.PutUint64(b, binary.BigEndian.Uint64(ping)-1)
			return b
		},
		"empty payload": func([]byte) []byte { return nil },
		"garbage":       func([]byte) []byte { return []byte("not-a-seq") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			testutil.CheckNoLeaks(t, leakPatterns...)
			s, p := newRawPeer(t, Config{PingInterval: 30 * time.Millisecond, PongTimeout: 80 * time.Millisecond}, true)
			go func() {
				for f := range p.frames {
					if f.Type == TypePing {
						p.wmu.Lock()
						_ = WriteFrame(p.conn, Frame{Type: TypePong, Payload: mutate(f.Payload)})
						p.wmu.Unlock()
					}
				}
			}()
			if err := waitErr(t, s, 2*time.Second); !errors.Is(err, ErrPongTimeout) {
				t.Fatalf("session error = %v, want ErrPongTimeout (a PONG that does not echo the current PING must not keep a dead tunnel alive)", err)
			}
		})
	}
}

func TestMuxIdleTimeout(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	t.Run("silent peer is reaped", func(t *testing.T) {
		s, _ := newRawPeer(t, Config{Server: true, IdleTimeout: 80 * time.Millisecond}, true)
		if err := waitErr(t, s, 2*time.Second); !errors.Is(err, ErrIdleTimeout) {
			t.Fatalf("err = %v, want ErrIdleTimeout", err)
		}
	})
	t.Run("pings keep it alive", func(t *testing.T) {
		c, s := pipePair(t, Config{PingInterval: 20 * time.Millisecond}, Config{IdleTimeout: 120 * time.Millisecond})
		time.Sleep(400 * time.Millisecond)
		if c.Err() != nil || s.Err() != nil {
			t.Fatalf("idle timeout fired despite heartbeats: %v / %v", c.Err(), s.Err())
		}
	})
}

// ------------------------------------------------------------ hostile peers

func TestMuxRejectsPeerOpenWithInvalidStreamID(t *testing.T) {
	for _, tc := range []struct {
		name   string
		server bool
		id     uint32
	}{
		{"client side, peer uses client parity", false, 1},
		{"client side, peer uses client parity (large)", false, 101},
		{"server side, peer uses server parity", true, 2},
		{"stream id 0 is reserved", false, 0},
		{"stream id 0 is reserved (server)", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testutil.CheckNoLeaks(t, leakPatterns...)
			s, p := newRawPeer(t, Config{Server: tc.server}, true)
			p.send(t, Frame{StreamID: tc.id, Type: TypeOpen})
			f := p.expect(t, "CLOSE reject", func(f Frame) bool { return f.Type == TypeClose && f.StreamID == tc.id })
			if len(f.Payload) != 1 || f.Payload[0] != closeFull {
				t.Fatalf("reject frame %v should be a full close", f)
			}
			acc := make(chan *Stream, 1)
			go func() { st, _ := s.Accept(); acc <- st }()
			select {
			case st := <-acc:
				if st != nil {
					t.Fatalf("stream with invalid id %d was accepted", st.ID())
				}
			case <-time.After(50 * time.Millisecond):
			}
			if s.NumStreams() != 0 {
				t.Fatalf("invalid stream registered (%d streams)", s.NumStreams())
			}
			if s.Err() != nil {
				t.Fatalf("a bad OPEN should be refused, not kill the session: %v", s.Err())
			}
		})
	}
}

func TestMuxDuplicateOpenRejected(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	s, p := newRawPeer(t, Config{Server: true}, true)
	p.send(t, Frame{StreamID: 1, Type: TypeOpen})
	st, err := s.Accept()
	if err != nil {
		t.Fatal(err)
	}
	p.send(t, Frame{StreamID: 1, Type: TypeOpen}) // duplicate
	p.expect(t, "CLOSE for duplicate", func(f Frame) bool { return f.Type == TypeClose && f.StreamID == 1 })
	p.send(t, Frame{StreamID: 1, Type: TypeData, Payload: []byte("ok")})
	buf := make([]byte, 2)
	if _, err := io.ReadFull(st, buf); err != nil || string(buf) != "ok" {
		t.Fatalf("original stream damaged: %q %v", buf, err)
	}
}

func TestMuxOversizedFrameKillsSession(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	s, p := newRawPeer(t, Config{Server: true}, true)
	p.send(t, Frame{StreamID: 1, Type: TypeOpen})
	st, _ := s.Accept()
	p.sendRaw(t, header(1, TypeData, MaxPayload+1))
	if err := waitErr(t, s, 2*time.Second); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("err = %v, want ErrFrameTooLarge", err)
	}
	if _, err := st.Read(make([]byte, 1)); err == nil {
		t.Fatal("stream survived a protocol violation")
	}
}

func TestMuxTruncatedFrameKillsSession(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	s, p := newRawPeer(t, Config{Server: true}, true)
	p.sendRaw(t, header(1, TypeData, 100)[:5])
	p.conn.Close()
	if err := waitErr(t, s, 2*time.Second); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("err = %v, want io.ErrUnexpectedEOF", err)
	}
}

func TestMuxIgnoresUnknownTypesAndStrayFrames(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	s, p := newRawPeer(t, Config{Server: true}, true)
	p.send(t, Frame{StreamID: 7, Type: 0x7E, Payload: []byte("future")})
	p.send(t, Frame{StreamID: 99, Type: TypeData, Payload: []byte("stray")})
	p.send(t, Frame{StreamID: 99, Type: TypeClose})
	p.send(t, Frame{Type: TypePing, Payload: []byte("abcdefgh")})
	pong := p.expect(t, "PONG", func(f Frame) bool { return f.Type == TypePong })
	if string(pong.Payload) != "abcdefgh" {
		t.Fatalf("PONG must echo the PING payload, got %q", pong.Payload)
	}
	if s.Err() != nil || s.NumStreams() != 0 {
		t.Fatalf("session state after stray frames: err=%v streams=%d", s.Err(), s.NumStreams())
	}
	if rx, _ := s.Bytes(); rx != 5 {
		t.Fatalf("rx counter = %d, want 5 (stray DATA is still counted)", rx)
	}
}

func TestMuxStreamIDsExhausted(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	c, _ := pipePair(t, Config{}, Config{})
	c.mu.Lock()
	c.nextID = math.MaxUint32 - 2 // highest odd id that cannot wrap
	c.mu.Unlock()
	if _, err := c.OpenStream(nil); err != nil {
		t.Fatalf("last valid id refused: %v", err)
	}
	if _, err := c.OpenStream(nil); !errors.Is(err, ErrStreamIDsExhausted) {
		t.Fatalf("err = %v, want ErrStreamIDsExhausted", err)
	}
	if _, err := c.OpenStream(make([]byte, MaxPayload+1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversized meta: %v", err)
	}
}

// ------------------------------------------------------------------ teardown

func TestMuxSessionCloseReleasesEverything(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	c, s := pipePair(t, Config{PingInterval: 10 * time.Millisecond}, Config{IdleTimeout: time.Second})
	echoServer(s)

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 20; i++ {
		st, err := c.OpenStream(nil)
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(2)
		go func() { defer wg.Done(); _, err := io.Copy(io.Discard, st); errs <- err }() // blocked reader
		go func() {                                                                     // busy writer
			defer wg.Done()
			for {
				if _, err := st.Write(make([]byte, 1024)); err != nil {
					return
				}
			}
		}()
	}
	accErr := make(chan error, 1)
	go func() { _, err := c.Accept(); accErr <- err }()
	time.Sleep(50 * time.Millisecond)

	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("stream goroutines not released by Session.Close")
	}
	close(errs)
	for err := range errs {
		if !errors.Is(err, ErrSessionClosed) {
			t.Fatalf("reader got %v, want ErrSessionClosed", err)
		}
	}
	if err := <-accErr; !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Accept = %v", err)
	}
	if c.NumStreams() != 0 {
		t.Fatal("streams still tracked after Close")
	}
	// The peer notices the dead transport too.
	if err := waitErr(t, s, 2*time.Second); err == nil {
		t.Fatal("peer session should have terminated")
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close must be idempotent: %v", err)
	}
	if c.RemoteAddr() == nil {
		t.Fatal("RemoteAddr nil")
	}
}

func TestMuxNoLeaksAcrossManySessions(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	for i := 0; i < 50; i++ {
		a, b := net.Pipe()
		c := NewSession(a, Config{PingInterval: 5 * time.Millisecond})
		s := NewSession(b, Config{Server: true, IdleTimeout: time.Second})
		echoServer(s)
		st, err := c.OpenStream(nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = st.Write([]byte("x"))
		_ = st.CloseWrite()
		_, _ = io.ReadAll(st)
		if i%2 == 0 {
			c.Close()
		} else {
			s.Close()
		}
		<-c.Done()
		<-s.Done()
	}
}

// ---------------------------------------------------------------- PingSeq/Ping

// PingSeq must advance exactly once per completed PING/PONG round trip (a fresh
// RTT sample), so a UI polling faster than the heartbeat can tell new samples
// from a repeat of the old value.
func TestMuxPingSeqIncrementsOncePerFreshRTTSample(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	c, s := pipePair(t, Config{PingInterval: 25 * time.Millisecond, PongTimeout: time.Second}, Config{})
	if c.PingSeq() > 1 { // a sample may already have landed before we looked
		t.Fatalf("PingSeq = %d right after start", c.PingSeq())
	}
	var last uint64
	for want := uint64(1); want <= 4; want++ {
		testutil.Eventually(t, 2*time.Second, fmt.Sprintf("PingSeq >= %d", want), func() bool { return c.PingSeq() >= want })
		got := c.PingSeq()
		if got < last {
			t.Fatalf("PingSeq went backwards: %d -> %d", last, got)
		}
		last = got
		if c.RTT() <= 0 {
			t.Fatalf("PingSeq=%d but no RTT recorded", got)
		}
	}
	// With the heartbeat no longer running the counter must stand still.
	c.Close()
	frozen := c.PingSeq()
	time.Sleep(120 * time.Millisecond)
	if c.PingSeq() != frozen {
		t.Fatalf("PingSeq kept moving after Close: %d -> %d", frozen, c.PingSeq())
	}
	if s.PingSeq() != 0 {
		t.Fatalf("non-pinging side has PingSeq %d, want 0", s.PingSeq())
	}
}

// Stale, forged and Ping-probe PONGs are not fresh heartbeat samples.
func TestMuxPingSeqIgnoresStaleForgedAndProbePongs(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	s, p := newRawPeer(t, Config{PingInterval: time.Hour, PongTimeout: time.Hour}, true)
	ping := p.expect(t, "first heartbeat PING", func(f Frame) bool { return f.Type == TypePing })
	seq := binary.BigEndian.Uint64(ping.Payload)

	forged := make([]byte, 8)
	binary.BigEndian.PutUint64(forged, seq+7)
	probe := make([]byte, 8)
	binary.BigEndian.PutUint64(probe, probeFlag|42)
	for _, payload := range [][]byte{forged, probe, nil, []byte("junk")} {
		p.send(t, Frame{Type: TypePong, Payload: payload})
	}
	time.Sleep(100 * time.Millisecond)
	if got := s.PingSeq(); got != 0 {
		t.Fatalf("PingSeq = %d after only invalid PONGs", got)
	}

	p.send(t, Frame{Type: TypePong, Payload: ping.Payload}) // the real echo
	testutil.Eventually(t, time.Second, "PingSeq == 1", func() bool { return s.PingSeq() == 1 })
	p.send(t, Frame{Type: TypePong, Payload: ping.Payload}) // duplicate of the same echo
	time.Sleep(100 * time.Millisecond)
	if got := s.PingSeq(); got != 1 {
		t.Fatalf("PingSeq = %d after a duplicate echo of the same PING, want 1", got)
	}
}

func TestMuxPingProbe(t *testing.T) {
	testutil.CheckNoLeaks(t, leakPatterns...)
	t.Run("live peer answers", func(t *testing.T) {
		c, s := pipePair(t, Config{}, Config{})
		rtt, err := s.Ping(time.Second)
		if err != nil || rtt <= 0 {
			t.Fatalf("Ping = %v, %v", rtt, err)
		}
		if _, err := c.Ping(time.Second); err != nil {
			t.Fatalf("Ping from the other side: %v", err)
		}
		if s.PingSeq() != 0 || s.RTT() != 0 {
			t.Fatalf("probe leaked into heartbeat state: seq=%d rtt=%v", s.PingSeq(), s.RTT())
		}
	})
	t.Run("concurrent probes each get their own answer", func(t *testing.T) {
		_, s := pipePair(t, Config{}, Config{})
		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := s.Ping(2 * time.Second); err != nil {
					t.Errorf("Ping: %v", err)
				}
			}()
		}
		wg.Wait()
	})
	t.Run("silent peer times out", func(t *testing.T) {
		s, _ := newRawPeer(t, Config{Server: true}, true)
		start := time.Now()
		if _, err := s.Ping(120 * time.Millisecond); !errors.Is(err, ErrPongTimeout) {
			t.Fatalf("Ping = %v, want ErrPongTimeout", err)
		}
		if d := time.Since(start); d < 100*time.Millisecond || d > time.Second {
			t.Fatalf("Ping returned after %v", d)
		}
		if s.Err() != nil {
			t.Fatalf("a failed probe must not kill the session: %v", s.Err())
		}
	})
	t.Run("closed session fails fast", func(t *testing.T) {
		_, s := pipePair(t, Config{}, Config{})
		s.Close()
		if _, err := s.Ping(time.Second); !errors.Is(err, ErrSessionClosed) {
			t.Fatalf("Ping after Close = %v", err)
		}
	})
	t.Run("session dying during the probe unblocks it", func(t *testing.T) {
		s, p := newRawPeer(t, Config{Server: true}, true)
		errc := make(chan error, 1)
		go func() { _, err := s.Ping(5 * time.Second); errc <- err }()
		p.expect(t, "probe PING", func(f Frame) bool { return f.Type == TypePing })
		s.Close()
		select {
		case err := <-errc:
			if err == nil {
				t.Fatal("Ping succeeded on a closed session")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Ping did not return after the session closed")
		}
	})
}
