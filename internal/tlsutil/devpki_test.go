// internal/tlsutil/devpki_test.go
package tlsutil

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
)

func TestDevPKIMutualHandshake(t *testing.T) {
	pki, err := GenerateDevPKI()
	if err != nil {
		t.Fatal(err)
	}
	serverCfg, err := pki.ServerTLS()
	if err != nil {
		t.Fatal(err)
	}
	clientCfg, err := pki.ClientTLS()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		io.Copy(c, c) // echo
		c.Close()
	}()

	clientCfg.ServerName = "proxy"
	conn, err := tls.Dial("tcp", ln.Addr().String(), clientCfg)
	if err != nil {
		t.Fatalf("mTLS handshake failed: %v", err)
	}
	defer conn.Close()
	if conn.ConnectionState().Version != tls.VersionTLS13 {
		t.Fatalf("want TLS 1.3, got %x", conn.ConnectionState().Version)
	}
	conn.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo mismatch: %q", buf)
	}
	_ = net.Conn(conn)
}
