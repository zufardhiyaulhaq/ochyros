package session

import (
	"encoding/binary"
	"fmt"
	"io"
	"sync"
)

const (
	TagControl uint8 = 0
	TagStdin   uint8 = 1
	TagStdout  uint8 = 2
	TagStderr  uint8 = 3
)

// MaxFrame bounds one frame's payload so a peer cannot make us allocate arbitrarily.
const MaxFrame = 1 << 20 // 1 MiB

type Frame struct {
	Tag     uint8
	Payload []byte
}

// WriteFrame writes [tag:1][len:uint32 BE][payload].
func WriteFrame(w io.Writer, tag uint8, payload []byte) error {
	if len(payload) > MaxFrame {
		return fmt.Errorf("session: frame too large (%d bytes)", len(payload))
	}
	var hdr [5]byte
	hdr[0] = tag
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// ReadFrame reads one frame, rejecting a length prefix above MaxFrame.
func ReadFrame(r io.Reader) (Frame, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, err
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n > MaxFrame {
		return Frame{}, fmt.Errorf("session: frame length %d exceeds max", n)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return Frame{}, err
	}
	return Frame{Tag: hdr[0], Payload: payload}, nil
}

// frameWriter serializes concurrent WriteFrame calls on one conn — both session halves
// have concurrent producers (stdin+control / stdout+control) and an interleaved partial
// frame would corrupt the stream.
type frameWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func newFrameWriter(w io.Writer) *frameWriter { return &frameWriter{w: w} }

func (fw *frameWriter) write(tag uint8, payload []byte) error {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	return WriteFrame(fw.w, tag, payload)
}
