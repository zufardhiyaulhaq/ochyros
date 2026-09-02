// internal/tunnel/integration_test.go
package tunnel_test

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/agent"
	"github.com/zufardhiyaulhaq/ochyros/internal/proxy"
	"github.com/zufardhiyaulhaq/ochyros/internal/tlsutil"
	"github.com/zufardhiyaulhaq/ochyros/internal/tunnel"
	"github.com/zufardhiyaulhaq/ochyros/internal/wire"
)

// startEcho returns a listener that echoes and its address.
func startEcho(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return ln
}

func TestEndToEndQUIC(t *testing.T)  { testEndToEnd(t, tunnel.NewQUIC()) }
func TestEndToEndYamux(t *testing.T) { testEndToEnd(t, tunnel.NewYamux()) }

func testEndToEnd(t *testing.T, tr tunnel.Transport) {
	echo := startEcho(t)
	defer echo.Close()

	pki, _ := tlsutil.GenerateDevPKI()
	serverTLS, _ := pki.ServerTLS()
	clientTLS, _ := pki.ClientTLS()
	clientTLS.ServerName = "proxy"

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	px, err := proxy.Start(ctx, proxy.Options{
		Transport:      tr,
		TunnelAddr:     "127.0.0.1:0",
		ClientAddr:     "127.0.0.1:0",
		UpstreamTarget: echo.Addr().String(),
		TLS:            serverTLS,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer px.Close()

	go agent.Run(ctx, agent.Options{
		Transport: tr,
		ProxyAddr: px.TunnelAddr(),
		Allowlist: []string{echo.Addr().String()},
		TLS:       clientTLS,
	})

	// Wait for the agent's tunnel to register, then send a byte through the client port.
	deadline := time.Now().Add(5 * time.Second)
	var conn net.Conn
	for time.Now().Before(deadline) {
		if !px.HasTunnel() {
			time.Sleep(20 * time.Millisecond)
			continue
		}
		conn, err = net.Dial("tcp", px.ClientAddr())
		if err == nil {
			break
		}
	}
	if conn == nil {
		t.Fatal("no client connection / no tunnel registered")
	}
	defer conn.Close()

	// M3a routing churn: the client port now speaks the ClientHello preamble for
	// every protocol; "tcp" selects the M1 fixed-upstream relay.
	if err := wire.WriteClientHello(conn, wire.ClientHello{Protocol: "tcp"}); err != nil {
		t.Fatal(err)
	}
	conn.Write([]byte("byte"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "byte" {
		t.Fatalf("end-to-end mismatch: %q", buf)
	}
}

func TestReconnect(t *testing.T) {
	echo := startEcho(t)
	defer echo.Close()
	pki, _ := tlsutil.GenerateDevPKI()
	serverTLS, _ := pki.ServerTLS()
	clientTLS, _ := pki.ClientTLS()
	clientTLS.ServerName = "proxy"

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	px, err := proxy.Start(ctx, proxy.Options{
		Transport: tunnel.NewQUIC(), TunnelAddr: "127.0.0.1:0", ClientAddr: "127.0.0.1:0",
		UpstreamTarget: echo.Addr().String(), TLS: serverTLS,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer px.Close()

	go agent.RunSupervised(ctx, agent.Options{
		Transport: tunnel.NewQUIC(), ProxyAddr: px.TunnelAddr(),
		Allowlist: []string{echo.Addr().String()}, TLS: clientTLS,
	})

	roundtrip := func() {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if !px.HasTunnel() {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			c, err := net.Dial("tcp", px.ClientAddr())
			if err != nil {
				continue
			}
			// M3a routing churn: write the "tcp" ClientHello preamble before payload.
			if err := wire.WriteClientHello(c, wire.ClientHello{Protocol: "tcp"}); err != nil {
				c.Close()
				continue
			}
			c.Write([]byte("hi"))
			buf := make([]byte, 2)
			if _, err := io.ReadFull(c, buf); err == nil && string(buf) == "hi" {
				c.Close()
				return
			}
			c.Close()
		}
		t.Fatal("no successful round trip within deadline")
	}

	roundtrip()
	px.DropTunnel() // force-close the held tunnel to simulate a drop
	roundtrip()     // supervisor must reconnect and succeed again
}
