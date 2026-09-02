package session

import (
	"bytes"
	"io"
	"sync"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, TagStdout, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	f, err := ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if f.Tag != TagStdout || string(f.Payload) != "hello" {
		t.Fatalf("got tag=%d payload=%q", f.Tag, f.Payload)
	}
}

func TestReadFrameOversizeRejected(t *testing.T) {
	// header claiming MaxFrame+1 bytes
	hdr := []byte{TagStdin, 0, 0x10, 0, 0x01} // 0x00100001 = 1<<20 + 1
	if _, err := ReadFrame(bytes.NewReader(hdr)); err == nil {
		t.Fatal("oversize frame length must be rejected")
	}
}

func TestFrameWriterSerializes(t *testing.T) {
	// N goroutines writing concurrently must produce only whole, well-formed frames.
	pr, pw := io.Pipe()
	fw := newFrameWriter(pw)
	const n = 50
	go func() {
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); _ = fw.write(TagStdout, bytes.Repeat([]byte("x"), 1000)) }()
		}
		wg.Wait()
		pw.Close()
	}()
	count := 0
	for {
		f, err := ReadFrame(pr)
		if err != nil {
			break
		}
		if f.Tag != TagStdout || len(f.Payload) != 1000 {
			t.Fatalf("interleaved/corrupt frame: tag=%d len=%d", f.Tag, len(f.Payload))
		}
		count++
	}
	if count != n {
		t.Fatalf("got %d frames, want %d", count, n)
	}
}

func TestControlRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	fw := newFrameWriter(&buf)
	in := Control{Type: "start", Start: &StartMsg{Login: "alice", PTY: true, Term: "xterm", Cols: 80, Rows: 24}}
	if err := writeControl(fw, in); err != nil {
		t.Fatal(err)
	}
	f, _ := ReadFrame(&buf)
	if f.Tag != TagControl {
		t.Fatalf("tag=%d", f.Tag)
	}
	out, err := parseControl(f.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if out.Type != "start" || out.Start == nil || out.Start.Login != "alice" || !out.Start.PTY {
		t.Fatalf("got %+v", out)
	}
}
