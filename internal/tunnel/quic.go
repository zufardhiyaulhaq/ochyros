// internal/tunnel/quic.go
package tunnel

import (
	"context"
	"crypto/tls"
	"net"

	"github.com/quic-go/quic-go"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
)

type quicTransport struct{}

func NewQUIC() Transport { return &quicTransport{} }

func (quicTransport) Name() string { return "quic" }

// quicTunnel wraps *quic.Conn (the concrete connection type in the pinned
// quic-go release; older docs/examples call this quic.Connection).
type quicTunnel struct{ conn *quic.Conn }

func (t *quicTunnel) wrap(s *quic.Stream) net.Conn {
	return &streamConn{rwc: s, local: t.conn.LocalAddr(), remote: t.conn.RemoteAddr()}
}

func (t *quicTunnel) OpenStream(ctx context.Context) (net.Conn, error) {
	s, err := t.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	return t.wrap(s), nil
}

func (t *quicTunnel) AcceptStream(ctx context.Context) (net.Conn, error) {
	s, err := t.conn.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return t.wrap(s), nil
}

func (t *quicTunnel) PeerIdentity() (identity.SpiffeID, bool) {
	return spiffeFromState(t.conn.ConnectionState().TLS)
}

func (t *quicTunnel) Close() error {
	return t.conn.CloseWithError(0, "closed")
}

func (quicTransport) Dial(ctx context.Context, addr string, tc *tls.Config) (Tunnel, error) {
	conn, err := quic.DialAddr(ctx, addr, tc, quicConfig())
	if err != nil {
		return nil, err
	}
	return &quicTunnel{conn: conn}, nil
}

// quicListener wraps *quic.Listener (the pinned release's concrete listener
// type; older docs/examples call this quic.Listener as an interface).
type quicListener struct{ ln *quic.Listener }

func (l *quicListener) Accept(ctx context.Context) (Tunnel, error) {
	conn, err := l.ln.Accept(ctx)
	if err != nil {
		return nil, err
	}
	return &quicTunnel{conn: conn}, nil
}
func (l *quicListener) Addr() net.Addr { return l.ln.Addr() }
func (l *quicListener) Close() error   { return l.ln.Close() }

func (quicTransport) Listen(addr string, tc *tls.Config) (Listener, error) {
	ln, err := quic.ListenAddr(addr, tc, quicConfig())
	if err != nil {
		return nil, err
	}
	return &quicListener{ln: ln}, nil
}
