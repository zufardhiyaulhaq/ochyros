// internal/tunnel/yamux.go
package tunnel

import (
	"context"
	"crypto/tls"
	"net"

	"github.com/hashicorp/yamux"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
)

type yamuxTransport struct{}

func NewYamux() Transport { return &yamuxTransport{} }

func (yamuxTransport) Name() string { return "yamux" }

type yamuxTunnel struct {
	sess  *yamux.Session
	state tls.ConnectionState
}

// yamux.Stream already implements net.Conn.
func (t *yamuxTunnel) OpenStream(context.Context) (net.Conn, error) { return t.sess.Open() }
func (t *yamuxTunnel) AcceptStream(ctx context.Context) (net.Conn, error) {
	// Return a genuine nil net.Conn on error: AcceptStreamWithContext yields a
	// typed-nil *yamux.Stream that would otherwise satisfy `conn != nil`.
	s, err := t.sess.AcceptStreamWithContext(ctx)
	if err != nil {
		return nil, err
	}
	return s, nil
}
func (t *yamuxTunnel) PeerIdentity() (identity.SpiffeID, bool) { return spiffeFromState(t.state) }
func (t *yamuxTunnel) Close() error                            { return t.sess.Close() }

func (yamuxTransport) Dial(ctx context.Context, addr string, tc *tls.Config) (Tunnel, error) {
	d := &tls.Dialer{Config: tc}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	// Force the TLS handshake so we can capture the verified peer identity
	// (the yamux session does not retain the *tls.Conn).
	tc2, _ := conn.(*tls.Conn)
	if tc2 != nil {
		if err := tc2.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, err
		}
	}
	// Agent (TCP client) is the yamux CLIENT.
	sess, err := yamux.Client(conn, nil)
	if err != nil {
		conn.Close()
		return nil, err
	}
	tn := &yamuxTunnel{sess: sess}
	if tc2 != nil {
		tn.state = tc2.ConnectionState()
	}
	return tn, nil
}

type yamuxListener struct{ ln net.Listener }

func (l *yamuxListener) Accept(ctx context.Context) (Tunnel, error) {
	conn, err := l.ln.Accept()
	if err != nil {
		return nil, err
	}
	// Force the TLS handshake so we can capture the verified peer identity
	// (the yamux session does not retain the *tls.Conn).
	tc2, _ := conn.(*tls.Conn)
	if tc2 != nil {
		if err := tc2.Handshake(); err != nil {
			conn.Close()
			return nil, err
		}
	}
	// Proxy (TCP server) is the yamux SERVER — and the one that OpenStreams.
	sess, err := yamux.Server(conn, nil)
	if err != nil {
		conn.Close()
		return nil, err
	}
	tn := &yamuxTunnel{sess: sess}
	if tc2 != nil {
		tn.state = tc2.ConnectionState()
	}
	return tn, nil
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
