package wire

import (
	"encoding/json"
	"fmt"
	"io"
)

// ClientHello is the routing preamble a client (e.g. `och proxy ssh`) writes to the proxy.
// The proxy routes on Node (metadata only — D-04) and never inspects the payload that follows.
type ClientHello struct {
	Protocol  string `json:"protocol"`   // "ssh"
	Node      string `json:"node"`       // agent host id to route to
	RequestID string `json:"request_id"` // ULID; threads logs
}

func WriteClientHello(w io.Writer, h ClientHello) error {
	body, err := json.Marshal(h)
	if err != nil {
		return err
	}
	return writeFramed(w, body)
}

func ReadClientHello(r io.Reader) (ClientHello, error) {
	body, err := readFramed(r)
	if err != nil {
		return ClientHello{}, err
	}
	var h ClientHello
	if err := json.Unmarshal(body, &h); err != nil {
		return ClientHello{}, fmt.Errorf("wire: unmarshal: %w", err)
	}
	return h, nil
}
