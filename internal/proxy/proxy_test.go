// internal/proxy/proxy_test.go
package proxy

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"github.com/zufardhiyaulhaq/ochyros/internal/wire"
)

type fakeTunnel struct{ agentSide, proxySide net.Conn }

func (f *fakeTunnel) OpenStream(context.Context) (net.Conn, error)   { return f.proxySide, nil }
func (f *fakeTunnel) AcceptStream(context.Context) (net.Conn, error) { panic("proxy never accepts") }
func (f *fakeTunnel) PeerIdentity() (identity.SpiffeID, bool)        { return identity.SpiffeID{}, false }
func (f *fakeTunnel) Close() error                                   { return nil }

func TestHandleClientOpensStreamAndPipes(t *testing.T) {
	proxySide, agentSide := net.Pipe()
	ft := &fakeTunnel{agentSide: agentSide, proxySide: proxySide}

	// Fake agent: read the preamble, then echo.
	go func() {
		req, err := wire.ReadDialRequest(agentSide)
		if err != nil || req.Target != "127.0.0.1:9000" {
			return
		}
		io.Copy(agentSide, agentSide)
	}()

	clientA, clientB := net.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go HandleClient(ctx, clientB, ft, Config{UpstreamTarget: "127.0.0.1:9000"})

	clientA.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(clientA, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("got %q", buf)
	}
}
