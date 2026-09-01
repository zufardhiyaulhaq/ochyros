package tlsutil

import (
	"crypto/tls"
	"io"
	"testing"
)

func TestWriteThenLoadRoundTrips(t *testing.T) {
	pki, _ := GenerateDevPKI()
	dir := t.TempDir()
	if err := pki.Write(dir); err != nil {
		t.Fatal(err)
	}
	serverCfg, err := LoadServerTLS(dir)
	if err != nil {
		t.Fatal(err)
	}
	clientCfg, err := LoadClientTLS(dir)
	if err != nil {
		t.Fatal(err)
	}
	ln, _ := tls.Listen("tcp", "127.0.0.1:0", serverCfg)
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			io.Copy(c, c)
			c.Close()
		}
	}()
	clientCfg.ServerName = "proxy"
	conn, err := tls.Dial("tcp", ln.Addr().String(), clientCfg)
	if err != nil {
		t.Fatalf("loaded-config handshake failed: %v", err)
	}
	conn.Close()
}
