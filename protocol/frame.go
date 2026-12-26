// Package protocol implements the Snap Tunnel wire protocol (see
// docs/architecture.md): a 9-byte frame header followed by an opaque payload, and a
// stream multiplexer (mux.go) that runs many virtual connections over a
// single physical connection.
//
//	+-------------------+---------------+------------------------+-------------------+
//	| Stream ID (4B)    | Frame Type(1B)| Payload Length (4B)    | Payload (N bytes) |
//	+-------------------+---------------+------------------------+-------------------+
//
// All integers are big-endian.
package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Frame types.
const (
	TypeOpen  byte = 0x01 // OPEN_STREAM: a new logical stream (payload = optional metadata)
	TypeData  byte = 0x02 // DATA: raw payload bytes
	TypeClose byte = 0x03 // CLOSE_STREAM: EOF / connection failure (payload byte 1 = full close)
	TypePing  byte = 0x04 // PING: application heartbeat
	TypePong  byte = 0x05 // PONG: heartbeat acknowledgement (echoes the PING payload)
)

const (
	// HeaderSize is the fixed size of the frame header in bytes.
	HeaderSize = 9
	// MaxPayload is the largest payload ReadFrame accepts. It protects the
	// receiver from allocating attacker-controlled amounts of memory.
	MaxPayload = 1 << 20
	// ChunkSize is the largest DATA payload Stream.Write emits per frame.
	ChunkSize = 32 * 1024
)

// ErrFrameTooLarge is returned when a payload exceeds MaxPayload.
var ErrFrameTooLarge = errors.New("protocol: frame payload exceeds MaxPayload")

// Frame is one decoded protocol frame.
type Frame struct {
	StreamID uint32
	Type     byte
	Payload  []byte
}

// TypeName returns a human readable name for a frame type.
func TypeName(t byte) string {
	switch t {
	case TypeOpen:
		return "OPEN_STREAM"
	case TypeData:
		return "DATA"
	case TypeClose:
		return "CLOSE_STREAM"
	case TypePing:
		return "PING"
	case TypePong:
		return "PONG"
	}
	return fmt.Sprintf("UNKNOWN(0x%02x)", t)
}

func (f Frame) String() string {
	return fmt.Sprintf("%s stream=%d len=%d", TypeName(f.Type), f.StreamID, len(f.Payload))
}

// WriteFrame encodes f onto w as header followed by payload. It issues up to
// two Write calls, so callers sharing a writer between goroutines must
// serialise access (Session does this for you).
func WriteFrame(w io.Writer, f Frame) error {
	if len(f.Payload) > MaxPayload {
		return ErrFrameTooLarge
	}
	var h [HeaderSize]byte
	binary.BigEndian.PutUint32(h[0:4], f.StreamID)
	h[4] = f.Type
	binary.BigEndian.PutUint32(h[5:9], uint32(len(f.Payload)))
	if _, err := w.Write(h[:]); err != nil {
		return err
	}
	if len(f.Payload) == 0 {
		return nil
	}
	_, err := w.Write(f.Payload)
	return err
}

// ReadFrame reads exactly one frame from r. It returns io.EOF only if the
// stream ended cleanly before the first header byte; a truncated frame yields
// io.ErrUnexpectedEOF.
func ReadFrame(r io.Reader) (Frame, error) {
	var h [HeaderSize]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return Frame{}, err
	}
	n := binary.BigEndian.Uint32(h[5:9])
	if n > MaxPayload {
		return Frame{}, fmt.Errorf("%w: %d bytes", ErrFrameTooLarge, n)
	}
	f := Frame{StreamID: binary.BigEndian.Uint32(h[0:4]), Type: h[4]}
	if n > 0 {
		f.Payload = make([]byte, n)
		if _, err := io.ReadFull(r, f.Payload); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return Frame{}, err
		}
	}
	return f, nil
}
