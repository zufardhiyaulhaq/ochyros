package agent

import (
	"bufio"
	"net"
	"testing"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/wire"
)

// a stub SSH handler that records it was invoked
type stubSSH struct{ got chan string }

func (s *stubSSH) Serve(stream net.Conn, sessionID string) error {
	s.got <- sessionID
	stream.Close()
	return nil
}

func TestHandleDispatchesSSH(t *testing.T) {
	stub := &stubSSH{got: make(chan string, 1)}
	c1, c2 := net.Pipe()
	go handle(c2, Config{SSH: stub}) // Config.SSH is an interface the stub satisfies
	// write an "ssh" preamble; handle must route to the SSH handler, not net.Dial
	go func() {
		wire.WriteDialRequest(c1, wire.DialRequest{Protocol: "ssh", RequestID: "req-1"})
	}()
	select {
	case sid := <-stub.got:
		if sid != "req-1" {
			t.Fatalf("sessionID=%q", sid)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ssh stream not dispatched to the SSH handler")
	}
	_ = bufio.NewReader(c1)
}

func TestHandleDispatchesSession(t *testing.T) {
	stub := &stubSSH{got: make(chan string, 1)} // reuse the stub shape from the ssh dispatch test
	c1, c2 := net.Pipe()
	go handle(c2, Config{Session: stub})
	go func() { wire.WriteDialRequest(c1, wire.DialRequest{Protocol: "session", RequestID: "req-s"}) }()
	select {
	case sid := <-stub.got:
		if sid != "req-s" {
			t.Fatalf("sessionID=%q", sid)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("session stream not dispatched to the Session handler")
	}
}
