package wire

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
)

// MaxPreambleBytes bounds the length-prefixed preamble to stop a peer from
// making us allocate an arbitrary buffer.
const MaxPreambleBytes = 64 << 10

// DialRequest is the M1 routing preamble the proxy writes on each stream.
type DialRequest struct {
	Protocol  string `json:"protocol"`   // "tcp" in M1
	Target    string `json:"target"`     // host:port the agent should dial
	RequestID string `json:"request_id"` // ULID; threads logs + metrics
}

// WriteDialRequest writes a uvarint length prefix followed by JSON.
func WriteDialRequest(w io.Writer, r DialRequest) error {
	body, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if len(body) > MaxPreambleBytes {
		return fmt.Errorf("wire: preamble too large (%d bytes)", len(body))
	}
	var lenbuf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(lenbuf[:], uint64(len(body)))
	if _, err := w.Write(lenbuf[:n]); err != nil {
		return err
	}
	_, err = w.Write(body)
	return err
}

// ReadDialRequest reads one length-prefixed JSON preamble.
func ReadDialRequest(r io.Reader) (DialRequest, error) {
	br, ok := r.(io.ByteReader)
	if !ok {
		br = bufio.NewReader(r)
		r = br.(io.Reader)
	}
	n, err := binary.ReadUvarint(br)
	if err != nil {
		return DialRequest{}, fmt.Errorf("wire: read length: %w", err)
	}
	if n > MaxPreambleBytes {
		return DialRequest{}, fmt.Errorf("wire: preamble length %d exceeds max", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return DialRequest{}, fmt.Errorf("wire: read body: %w", err)
	}
	var dr DialRequest
	if err := json.Unmarshal(body, &dr); err != nil {
		return DialRequest{}, fmt.Errorf("wire: unmarshal: %w", err)
	}
	return dr, nil
}
