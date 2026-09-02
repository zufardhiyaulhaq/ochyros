package agent

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"github.com/zufardhiyaulhaq/ochyros/internal/wire"
)

// fakeTunnel yields exactly one pre-seeded stream, then blocks.
type fakeTunnel struct {
	stream net.Conn
	done   chan struct{}
}

func (f *fakeTunnel) PeerIdentity() (identity.SpiffeID, bool)      { return identity.SpiffeID{}, false }
func (f *fakeTunnel) OpenStream(context.Context) (net.Conn, error) { panic("agent never opens") }
func (f *fakeTunnel) AcceptStream(ctx context.Context) (net.Conn, error) {
	if f.stream != nil {
		s := f.stream
		f.stream = nil
		return s, nil
	}
	<-ctx.Done()
	return nil, ctx.Err()
}
func (f *fakeTunnel) Close() error { close(f.done); return nil }

func TestServePipesToAllowedUpstream(t *testing.T) {
	// A real echo upstream.
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		c, err := up.Accept()
		if err != nil {
			return
		}
		io.Copy(c, c)
		c.Close()
	}()

	// The "stream" the proxy would have opened: a pipe carrying the preamble.
	proxySide, agentSide := net.Pipe()
	go func() {
		wire.WriteDialRequest(proxySide, wire.DialRequest{
			Protocol: "tcp", Target: up.Addr().String(), RequestID: "01H",
		})
		proxySide.Write([]byte("hello"))
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ft := &fakeTunnel{stream: agentSide, done: make(chan struct{})}
	go Serve(ctx, ft, Config{Allowlist: []string{up.Addr().String()}})

	buf := make([]byte, 5)
	if _, err := io.ReadFull(proxySide, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "hello" {
		t.Fatalf("got %q", buf)
	}
}

func TestServeRejectsDisallowedTarget(t *testing.T) {
	// A would-be upstream that must never be dialed.
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		c, err := up.Accept()
		if err != nil {
			return
		}
		accepted <- struct{}{}
		c.Close()
	}()

	// The "stream" the proxy would have opened: a pipe carrying the preamble
	// naming the upstream's real address, which is deliberately absent from
	// the allowlist below.
	proxySide, agentSide := net.Pipe()
	go func() {
		wire.WriteDialRequest(proxySide, wire.DialRequest{
			Protocol: "tcp", Target: up.Addr().String(), RequestID: "01H",
		})
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ft := &fakeTunnel{stream: agentSide, done: make(chan struct{})}
	go Serve(ctx, ft, Config{Allowlist: []string{"127.0.0.1:1"}})

	// The upstream must never see a connection.
	select {
	case <-accepted:
		t.Fatal("upstream was dialed despite not being in the allowlist")
	case <-time.After(300 * time.Millisecond):
	}

	// handle() must close the stream after rejecting it, so the proxy side
	// observes the pipe closing.
	proxySide.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1)
	if _, err := proxySide.Read(buf); err == nil {
		t.Fatal("expected stream to be closed after rejection, got no error")
	}
}

func TestAllowlistRejects(t *testing.T) {
	if allowed("10.0.0.1:22", []string{"127.0.0.1:9000"}) {
		t.Fatal("should reject target not in allowlist")
	}
	if !allowed("127.0.0.1:9000", []string{"127.0.0.1:9000"}) {
		t.Fatal("should allow exact match")
	}
}
