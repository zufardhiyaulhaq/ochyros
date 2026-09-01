// internal/tunnel/racing_test.go
package tunnel

import (
	"context"
	"testing"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/tlsutil"
)

func TestDialRaceFallsBackToTCP(t *testing.T) {
	pki, _ := tlsutil.GenerateDevPKI()
	serverTLS, _ := pki.ServerTLS()
	clientTLS, _ := pki.ClientTLS()
	clientTLS.ServerName = "proxy"

	// Only a TCP (yamux) listener exists at this addr; QUIC (UDP) will not connect.
	ln, _ := NewYamux().Listen("127.0.0.1:0", serverTLS)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// yamux (TLS-over-TCP) needs an active Accept()+read loop on the server
	// side while the client's handshake is in flight, or both sides deadlock
	// waiting on each other (same note as testInversion in quic_test.go).
	// Keep accepted tunnels open (not closed) so the handshake the client is
	// waiting on actually completes.
	go func() {
		for {
			t, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			defer t.Close()
		}
	}()

	var fellBack bool
	_, name, err := DialRace(ctx, ln.Addr().String(), clientTLS, NewQUIC(), NewYamux(),
		func() { fellBack = true })
	if err != nil {
		t.Fatal(err)
	}
	if name != "yamux" {
		t.Fatalf("expected yamux to win, got %q", name)
	}
	if !fellBack {
		t.Fatal("expected onFallback to fire")
	}
}
