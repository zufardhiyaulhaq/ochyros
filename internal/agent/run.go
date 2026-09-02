// internal/agent/run.go
package agent

import (
	"context"
	"crypto/tls"

	"github.com/zufardhiyaulhaq/ochyros/internal/telemetry"
	"github.com/zufardhiyaulhaq/ochyros/internal/tunnel"
)

type Options struct {
	Transport tunnel.Transport
	ProxyAddr string
	Allowlist []string
	TLS       *tls.Config

	// SSH is optional; when set, Protocol=="ssh" streams are served by it.
	SSH SSHHandler

	// Session is optional; when set, Protocol=="session" streams are served by it.
	Session SessionHandler

	// TCPTransport is optional. When set, RunSupervised races Transport
	// (expected to be QUIC) against TCPTransport via tunnel.DialRace instead
	// of dialing Transport alone. When nil, the existing single-transport
	// dial path is used unchanged.
	TCPTransport tunnel.Transport

	// Metrics is optional; when nil, no metrics are recorded.
	Metrics *telemetry.Metrics
}

// Run dials the proxy once and serves the resulting tunnel until it errors or
// ctx is done. The reconnect/supervisor loop lands in Task 8.
func Run(ctx context.Context, opts Options) error {
	t, err := opts.Transport.Dial(ctx, opts.ProxyAddr, opts.TLS)
	if err != nil {
		return err
	}
	defer t.Close()
	return Serve(ctx, t, Config{Allowlist: opts.Allowlist, SSH: opts.SSH, Session: opts.Session})
}
