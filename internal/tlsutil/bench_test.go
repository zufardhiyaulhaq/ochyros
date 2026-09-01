package tlsutil

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
)

func benchHandshake(b *testing.B, curves []tls.CurveID) {
	pki, _ := GenerateDevPKI()
	s, _ := pki.ServerTLS()
	c, _ := pki.ClientTLS()
	s.CurvePreferences = curves
	c.CurvePreferences = curves
	c.ServerName = "proxy"
	ln, _ := tls.Listen("tcp", "127.0.0.1:0", s)
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(io.Discard, conn); conn.Close() }()
		}
	}()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		conn, err := tls.Dial("tcp", ln.Addr().String(), c)
		if err != nil {
			b.Fatal(err)
		}
		conn.Handshake()
		conn.Close()
	}
	_ = net.Conn(nil)
}

func BenchmarkHandshakeHybridPQC(b *testing.B) {
	benchHandshake(b, []tls.CurveID{tls.X25519MLKEM768})
}
func BenchmarkHandshakeClassical(b *testing.B) {
	benchHandshake(b, []tls.CurveID{tls.X25519})
}
