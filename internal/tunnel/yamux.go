// internal/tunnel/yamux.go
package tunnel

import (
	"context"
	"crypto/tls"
	"net"

	"github.com/hashicorp/yamux"
)

type yamuxTransport struct{}

func NewYamux() Transport { return &yamuxTransport{} }

func (yamuxTransport) Name() string { return "yamux" }

type yamuxTunnel struct{ sess *yamux.Session }

// yamux.Stream already implements net.Conn.
func (t *yamuxTunnel) OpenStream(context.Context) (net.Conn, error) { return t.sess.Open() }
func (t *yamuxTunnel) AcceptStream(ctx context.Context) (net.Conn, error) {
	return t.sess.AcceptStreamWithContext(ctx)
}
func (t *yamuxTunnel) Close() error { return t.sess.Close() }

func (yamuxTransport) Dial(ctx context.Context, addr string, tc *tls.Config) (Tunnel, error) {
	d := &tls.Dialer{Config: tc}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	// Agent (TCP client) is the yamux CLIENT.
	sess, err := yamux.Client(conn, nil)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return &yamuxTunnel{sess: sess}, nil
}

type yamuxListener struct{ ln net.Listener }

func (l *yamuxListener) Accept(ctx context.Context) (Tunnel, error) {
	conn, err := l.ln.Accept()
	if err != nil {
		return nil, err
	}
	// Proxy (TCP server) is the yamux SERVER — and the one that OpenStreams.
	sess, err := yamux.Server(conn, nil)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return &yamuxTunnel{sess: sess}, nil
}
func (l *yamuxListener) Addr() net.Addr { return l.ln.Addr() }
func (l *yamuxListener) Close() error   { return l.ln.Close() }

func (yamuxTransport) Listen(addr string, tc *tls.Config) (Listener, error) {
	ln, err := tls.Listen("tcp", addr, tc)
	if err != nil {
		return nil, err
	}
	return &yamuxListener{ln: ln}, nil
}
