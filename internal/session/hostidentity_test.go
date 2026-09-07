// internal/session/hostidentity_test.go
package session

import (
	"bytes"
	"crypto/tls"
	"log/slog"
	"os/user"
	"strings"
	"testing"
	"time"
)

func TestSessionStartEmitsHostIdentity(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(old)

	serverTLS, clientTLS, _ := mtlsPair(t, "node-7")
	a, b := socketPair(t)
	// Capture Serve's completion so the buffer is read only after the server
	// goroutine has finished writing to it (bytes.Buffer is not concurrency-safe;
	// Serve keeps logging session.end after the exit frame, so reading buf.String()
	// mid-flight would race the -race detector).
	served := make(chan error, 1)
	go func() { served <- Serve(a, serverTLS, nil, nil, nil, "sess-hi") }()
	tc := tls.Client(b, clientTLS)
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	fw := newFrameWriter(tc)
	cu, _ := user.Current()
	writeControl(fw, Control{Type: "start", Start: &StartMsg{Login: cu.Username, Command: []string{"echo hi"}, PTY: true, Term: "xterm", Cols: 80, Rows: 24}})
	// drain until exit
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		f, err := ReadFrame(tc)
		if err != nil {
			break
		}
		if f.Tag == TagControl {
			if c, _ := parseControl(f.Payload); c.Type == "exit" {
				break
			}
		}
	}
	// Wait for Serve to return so all its buffer writes are complete before we read.
	select {
	case <-served:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
	out := buf.String()
	if !strings.Contains(out, "audit session.start") || !strings.Contains(out, "host_identity.source=") {
		t.Fatalf("session.start missing host_identity: %s", out)
	}
}
