package wire

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestDialRequestRoundTrip(t *testing.T) {
	want := DialRequest{Protocol: "tcp", Target: "127.0.0.1:9000", RequestID: "01HQ"}
	var buf bytes.Buffer
	if err := WriteDialRequest(&buf, want); err != nil {
		t.Fatal(err)
	}
	got, err := ReadDialRequest(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("got %+v want %+v", got, want)
	}
}

func TestReadDialRequestTruncated(t *testing.T) {
	var buf bytes.Buffer
	WriteDialRequest(&buf, DialRequest{Protocol: "tcp", Target: "x:1"})
	truncated := buf.Bytes()[:buf.Len()-3]
	if _, err := ReadDialRequest(bytes.NewReader(truncated)); err == nil {
		t.Fatal("expected error on truncated input")
	}
}

func TestReadDialRequestOversize(t *testing.T) {
	var buf bytes.Buffer
	var lenbuf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(lenbuf[:], uint64(MaxPreambleBytes+1))
	buf.Write(lenbuf[:n])
	buf.WriteString(strings.Repeat("a", 10))
	if _, err := ReadDialRequest(&buf); err == nil {
		t.Fatal("expected error on oversize length prefix")
	}
}
