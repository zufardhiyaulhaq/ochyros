package wire

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
)

// writeFramed writes a uvarint length prefix followed by body, bounded by MaxPreambleBytes.
func writeFramed(w io.Writer, body []byte) error {
	if len(body) > MaxPreambleBytes {
		return fmt.Errorf("wire: preamble too large (%d bytes)", len(body))
	}
	var lenbuf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(lenbuf[:], uint64(len(body)))
	if _, err := w.Write(lenbuf[:n]); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}

// readFramed reads one uvarint-length-prefixed body, bounded by MaxPreambleBytes.
func readFramed(r io.Reader) ([]byte, error) {
	br, ok := r.(io.ByteReader)
	if !ok {
		b := bufio.NewReader(r)
		br = b
		r = b
	}
	n, err := binary.ReadUvarint(br)
	if err != nil {
		return nil, fmt.Errorf("wire: read length: %w", err)
	}
	if n > MaxPreambleBytes {
		return nil, fmt.Errorf("wire: preamble length %d exceeds max", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, fmt.Errorf("wire: read body: %w", err)
	}
	return body, nil
}
