// internal/tunnel/quic_test.go
package tunnel

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/tlsutil"
)

func TestInversionQUIC(t *testing.T)  { testInversion(t, NewQUIC()) }
func TestInversionYamux(t *testing.T) { testInversion(t, NewYamux()) }

func testInversion(t *testing.T, tr Transport) {
	pki, _ := tlsutil.GenerateDevPKI()
	serverTLS, _ := pki.ServerTLS()
	clientTLS, _ := pki.ClientTLS()
	clientTLS.ServerName = "proxy"

	ln, err := tr.Listen("127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// AGENT dials out. This must run concurrently with the proxy's Accept
	// below: QUIC's listener queues handshakes internally so a sequential
	// Dial-then-Accept happens to work there, but a TLS-over-TCP transport
	// (yamux) needs an active Accept()+read loop on the server side while
	// the client's handshake is in flight, or both sides deadlock waiting
	// on each other.
	type dialResult struct {
		tunnel Tunnel
		err    error
	}
	dialCh := make(chan dialResult, 1)
	go func() {
		tun, err := tr.Dial(ctx, ln.Addr().String(), clientTLS)
		dialCh <- dialResult{tun, err}
	}()

	// PROXY accepts the agent's tunnel and opens a stream BACKWARDS.
	proxyTunnel, err := ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer proxyTunnel.Close()

	dr := <-dialCh
	if dr.err != nil {
		t.Fatal(dr.err)
	}
	agentTunnel := dr.tunnel
	defer agentTunnel.Close()

	// Agent side echoes on whatever stream it accepts.
	go func() {
		s, err := agentTunnel.AcceptStream(ctx)
		if err != nil {
			return
		}
		io.Copy(s, s)
		s.Close()
	}()

	stream, err := proxyTunnel.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stream.Write([]byte("byte"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(stream, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "byte" {
		t.Fatalf("got %q", buf)
	}
}
