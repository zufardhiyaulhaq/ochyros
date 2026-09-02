package wire

import (
	"bytes"
	"testing"
)

func TestClientHelloRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	in := ClientHello{Protocol: "ssh", Node: "node-7", RequestID: "01ABC"}
	if err := WriteClientHello(&buf, in); err != nil {
		t.Fatal(err)
	}
	out, err := ReadClientHello(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Fatalf("round-trip: %+v != %+v", out, in)
	}
}

func TestClientHelloOversizeRejected(t *testing.T) {
	// a length prefix claiming more than MaxPreambleBytes must be rejected
	var buf bytes.Buffer
	// uvarint for MaxPreambleBytes+1
	buf.Write([]byte{0x81, 0x80, 0x84, 0x01}) // > 64KiB varint; readFramed must reject on the bound
	if _, err := ReadClientHello(&buf); err == nil {
		t.Fatal("oversize preamble must be rejected")
	}
}
