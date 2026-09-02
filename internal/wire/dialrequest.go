package wire

import (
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
	return writeFramed(w, body)
}

// ReadDialRequest reads one length-prefixed JSON preamble.
func ReadDialRequest(r io.Reader) (DialRequest, error) {
	body, err := readFramed(r)
	if err != nil {
		return DialRequest{}, err
	}
	var dr DialRequest
	if err := json.Unmarshal(body, &dr); err != nil {
		return DialRequest{}, fmt.Errorf("wire: unmarshal: %w", err)
	}
	return dr, nil
}
