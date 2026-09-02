// internal/tunnel/tunnel.go
package tunnel

import (
	"context"
	"crypto/tls"
	"net"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
)

// Tunnel is a mux over one agent↔proxy connection. Convention (the inversion):
// the PROXY opens streams; the AGENT accepts them.
type Tunnel interface {
	OpenStream(ctx context.Context) (net.Conn, error)
	AcceptStream(ctx context.Context) (net.Conn, error)
	// PeerIdentity returns the verified SPIFFE id of the connection's peer
	// (from its host-cert mTLS leaf), and whether one was available.
	PeerIdentity() (identity.SpiffeID, bool)
	Close() error
}

// spiffeFromState extracts the verified peer's SPIFFE id from a TLS handshake state.
func spiffeFromState(cs tls.ConnectionState) (identity.SpiffeID, bool) {
	if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
		return identity.SpiffeID{}, false
	}
	leaf := cs.VerifiedChains[0][0]
	if len(leaf.URIs) != 1 {
		return identity.SpiffeID{}, false
	}
	id, err := identity.ParseSpiffeID(leaf.URIs[0])
	return id, err == nil
}

// Listener accepts inbound tunnels (proxy side).
type Listener interface {
	Accept(ctx context.Context) (Tunnel, error)
	Addr() net.Addr
	Close() error
}

// Transport is one way to carry a tunnel.
type Transport interface {
	Name() string
	Dial(ctx context.Context, addr string, tc *tls.Config) (Tunnel, error)
	Listen(addr string, tc *tls.Config) (Listener, error)
}

// streamConn adapts a stream that lacks Local/RemoteAddr (quic.Stream) into a
// full net.Conn by borrowing the connection's addresses.
type streamConn struct {
	rwc interface {
		Read([]byte) (int, error)
		Write([]byte) (int, error)
		Close() error
		SetDeadline(time.Time) error
		SetReadDeadline(time.Time) error
		SetWriteDeadline(time.Time) error
	}
	local, remote net.Addr
}

func (c *streamConn) Read(b []byte) (int, error)         { return c.rwc.Read(b) }
func (c *streamConn) Write(b []byte) (int, error)        { return c.rwc.Write(b) }
func (c *streamConn) Close() error                       { return c.rwc.Close() }
func (c *streamConn) LocalAddr() net.Addr                { return c.local }
func (c *streamConn) RemoteAddr() net.Addr               { return c.remote }
func (c *streamConn) SetDeadline(t time.Time) error      { return c.rwc.SetDeadline(t) }
func (c *streamConn) SetReadDeadline(t time.Time) error  { return c.rwc.SetReadDeadline(t) }
func (c *streamConn) SetWriteDeadline(t time.Time) error { return c.rwc.SetWriteDeadline(t) }
