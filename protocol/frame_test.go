package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"testing"
	"testing/iotest"
)

func header(id uint32, typ byte, n uint32) []byte {
	var h [HeaderSize]byte
	binary.BigEndian.PutUint32(h[0:4], id)
	h[4] = typ
	binary.BigEndian.PutUint32(h[5:9], n)
	return h[:]
}

func TestFrameWireLayout(t *testing.T) {
	var buf bytes.Buffer
	f := Frame{StreamID: 0x01020304, Type: TypeData, Payload: []byte("hello")}
	if err := WriteFrame(&buf, f); err != nil {
		t.Fatal(err)
	}
	want := append(header(0x01020304, TypeData, 5), "hello"...)
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("wire bytes\n got % x\nwant % x", buf.Bytes(), want)
	}
	if HeaderSize != 9 {
		t.Fatalf("HeaderSize = %d, want 9", HeaderSize)
	}
}

func TestFrameRoundTripAllTypes(t *testing.T) {
	cases := []Frame{
		{StreamID: 1, Type: TypeOpen, Payload: []byte("203.0.113.5:4411")},
		{StreamID: 1, Type: TypeData, Payload: bytes.Repeat([]byte{0xAB}, 4096)},
		{StreamID: 1, Type: TypeClose, Payload: []byte{1}},
		{StreamID: 0, Type: TypePing, Payload: []byte{0, 0, 0, 0, 0, 0, 0, 7}},
		{StreamID: 0, Type: TypePong, Payload: []byte{0, 0, 0, 0, 0, 0, 0, 7}},
		{StreamID: 0xFFFFFFFF, Type: TypeData},                    // empty payload
		{StreamID: 9, Type: 0x7F, Payload: []byte("future-type")}, // unknown type is transported verbatim
	}
	var buf bytes.Buffer
	for _, f := range cases {
		if err := WriteFrame(&buf, f); err != nil {
			t.Fatalf("write %v: %v", f, err)
		}
	}
	for _, want := range cases {
		got, err := ReadFrame(&buf)
		if err != nil {
			t.Fatalf("read %v: %v", want, err)
		}
		if got.StreamID != want.StreamID || got.Type != want.Type || !bytes.Equal(got.Payload, want.Payload) {
			t.Fatalf("got %v, want %v", got, want)
		}
		if len(want.Payload) == 0 && got.Payload != nil {
			t.Fatalf("empty payload should decode as nil, got %#v", got.Payload)
		}
	}
	if _, err := ReadFrame(&buf); err != io.EOF {
		t.Fatalf("after last frame: err = %v, want io.EOF", err)
	}
}

func TestFrameMaxPayloadBoundary(t *testing.T) {
	// Exactly MaxPayload is accepted in both directions.
	var buf bytes.Buffer
	big := bytes.Repeat([]byte{'x'}, MaxPayload)
	if err := WriteFrame(&buf, Frame{StreamID: 3, Type: TypeData, Payload: big}); err != nil {
		t.Fatalf("WriteFrame(MaxPayload): %v", err)
	}
	f, err := ReadFrame(&buf)
	if err != nil || len(f.Payload) != MaxPayload {
		t.Fatalf("ReadFrame(MaxPayload): len=%d err=%v", len(f.Payload), err)
	}

	// MaxPayload+1 is refused by the writer without emitting a single byte.
	buf.Reset()
	err = WriteFrame(&buf, Frame{StreamID: 3, Type: TypeData, Payload: make([]byte, MaxPayload+1)})
	if !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("WriteFrame(>MaxPayload) err = %v, want ErrFrameTooLarge", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("WriteFrame wrote %d bytes for an oversized frame", buf.Len())
	}
}

func TestFrameOversizedHeaderRejectedBeforeAllocation(t *testing.T) {
	for _, n := range []uint32{MaxPayload + 1, 1 << 30, 0xFFFFFFFF} {
		// Only the header is supplied: the length must be rejected up front,
		// without allocating attacker-controlled amounts of memory.
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for i := 0; i < 10; i++ {
			_, err := ReadFrame(bytes.NewReader(header(1, TypeData, n)))
			if !errors.Is(err, ErrFrameTooLarge) {
				t.Fatalf("len=%d: err = %v, want ErrFrameTooLarge", n, err)
			}
		}
		runtime.ReadMemStats(&after)
		if d := after.TotalAlloc - before.TotalAlloc; d > 256<<10 {
			t.Fatalf("len=%d: %d bytes allocated for 10 rejected headers; payload must not be allocated", n, d)
		}
	}
}

func TestFramePartialReads(t *testing.T) {
	var buf bytes.Buffer
	payload := bytes.Repeat([]byte("0123456789"), 1000)
	for i := 0; i < 3; i++ {
		_ = WriteFrame(&buf, Frame{StreamID: uint32(i + 1), Type: TypeData, Payload: payload})
	}
	raw := buf.Bytes()
	readers := map[string]func() io.Reader{
		"one-byte":  func() io.Reader { return iotest.OneByteReader(bytes.NewReader(raw)) },
		"half":      func() io.Reader { return iotest.HalfReader(bytes.NewReader(raw)) },
		"data-err":  func() io.Reader { return iotest.DataErrReader(bytes.NewReader(raw)) },
		"timeout-1": func() io.Reader { return &retryReader{r: iotest.TimeoutReader(bytes.NewReader(raw))} },
	}
	for name, mk := range readers {
		t.Run(name, func(t *testing.T) {
			r := mk()
			for i := 0; i < 3; i++ {
				f, err := ReadFrame(r)
				if err != nil {
					t.Fatalf("frame %d: %v", i, err)
				}
				if f.StreamID != uint32(i+1) || !bytes.Equal(f.Payload, payload) {
					t.Fatalf("frame %d corrupted: %v", i, f)
				}
			}
			if _, err := ReadFrame(r); err != io.EOF {
				t.Fatalf("trailing read: %v, want io.EOF", err)
			}
		})
	}
}

// retryReader hides a single iotest.ErrTimeout the way a caller would retry.
type retryReader struct{ r io.Reader }

func (rr *retryReader) Read(p []byte) (int, error) {
	n, err := rr.r.Read(p)
	if err == iotest.ErrTimeout {
		return n, nil
	}
	return n, err
}

func TestFrameEOFHandling(t *testing.T) {
	full := append(header(5, TypeData, 4), "abcd"...)
	cases := []struct {
		name string
		in   []byte
		want error
	}{
		{"clean EOF before header", nil, io.EOF},
		{"EOF inside header (1 byte)", full[:1], io.ErrUnexpectedEOF},
		{"EOF inside header (8 bytes)", full[:8], io.ErrUnexpectedEOF},
		{"EOF right after header", full[:9], io.ErrUnexpectedEOF},
		{"EOF inside payload", full[:11], io.ErrUnexpectedEOF},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ReadFrame(bytes.NewReader(c.in))
			if err != c.want {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
}

func TestFrameUnderlyingErrorsPropagate(t *testing.T) {
	boom := errors.New("boom")
	if _, err := ReadFrame(iotest.ErrReader(boom)); err != boom {
		t.Fatalf("ReadFrame err = %v, want %v", err, boom)
	}
	// Header ok, payload read fails with a non-EOF error: it must surface as is.
	r := io.MultiReader(bytes.NewReader(header(1, TypeData, 10)), iotest.ErrReader(boom))
	if _, err := ReadFrame(r); err != boom {
		t.Fatalf("payload err = %v, want %v", err, boom)
	}
	// Writer failing on the header or the payload.
	for _, failAt := range []int{0, 1} {
		w := &failingWriter{failAt: failAt, err: boom}
		if err := WriteFrame(w, Frame{StreamID: 1, Type: TypeData, Payload: []byte("x")}); err != boom {
			t.Fatalf("failAt=%d: WriteFrame err = %v, want %v", failAt, err, boom)
		}
	}
}

type failingWriter struct {
	calls, failAt int
	err           error
}

func (w *failingWriter) Write(p []byte) (int, error) {
	defer func() { w.calls++ }()
	if w.calls == w.failAt {
		return 0, w.err
	}
	return len(p), nil
}

func TestFrameWriteIssuesAtMostTwoWrites(t *testing.T) {
	w := &failingWriter{failAt: -1}
	_ = WriteFrame(w, Frame{Type: TypePing})
	if w.calls != 1 {
		t.Fatalf("empty payload: %d writes, want 1 (header only)", w.calls)
	}
	w = &failingWriter{failAt: -1}
	_ = WriteFrame(w, Frame{Type: TypeData, Payload: []byte("abc")})
	if w.calls != 2 {
		t.Fatalf("payload: %d writes, want 2", w.calls)
	}
}

func TestTypeNameAndString(t *testing.T) {
	names := map[byte]string{
		TypeOpen: "OPEN_STREAM", TypeData: "DATA", TypeClose: "CLOSE_STREAM",
		TypePing: "PING", TypePong: "PONG", 0xEE: "UNKNOWN(0xee)",
	}
	for typ, want := range names {
		if got := TypeName(typ); got != want {
			t.Errorf("TypeName(%#x) = %q, want %q", typ, got, want)
		}
	}
	if s := (Frame{StreamID: 7, Type: TypeData, Payload: []byte("ab")}).String(); s != "DATA stream=7 len=2" {
		t.Errorf("String() = %q", s)
	}
}

// FuzzReadFrame checks ReadFrame never panics, never accepts an oversized
// payload, and that anything it accepts re-encodes to the exact same bytes.
// The seed corpus runs as part of the normal `go test`.
func FuzzReadFrame(f *testing.F) {
	f.Add(append(header(1, TypeData, 3), "abc"...))
	f.Add(header(0, TypePing, 0))
	f.Add(header(1, TypeData, MaxPayload+1))
	f.Add([]byte{0, 0, 0})
	f.Add(append(header(2, TypeClose, 1), 1, 0xFF, 0xFF))
	f.Fuzz(func(t *testing.T, in []byte) {
		fr, err := ReadFrame(bytes.NewReader(in))
		if err != nil {
			return
		}
		if len(fr.Payload) > MaxPayload {
			t.Fatalf("accepted %d-byte payload", len(fr.Payload))
		}
		var out bytes.Buffer
		if err := WriteFrame(&out, fr); err != nil {
			t.Fatalf("re-encode: %v", err)
		}
		if !bytes.Equal(out.Bytes(), in[:out.Len()]) {
			t.Fatalf("re-encoded bytes differ")
		}
	})
}

func BenchmarkFrameRoundTrip(b *testing.B) {
	payload := make([]byte, ChunkSize)
	var buf bytes.Buffer
	b.SetBytes(int64(len(payload)))
	for i := 0; i < b.N; i++ {
		buf.Reset()
		_ = WriteFrame(&buf, Frame{StreamID: 1, Type: TypeData, Payload: payload})
		_, _ = ReadFrame(&buf)
	}
}
