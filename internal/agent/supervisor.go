// internal/agent/supervisor.go
package agent

import (
	"context"
	"log/slog"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/tunnel"
)

// RunSupervised dials the proxy, serves streams until the tunnel dies, then
// reconnects with jittered backoff — forever, until ctx is cancelled.
//
// When opts.TCPTransport is set, each dial races opts.Transport (expected to
// be QUIC) against opts.TCPTransport via tunnel.DialRace, incrementing the
// fallback metric when TCP wins. When opts.TCPTransport is nil, the original
// single-transport dial path is used unchanged (this keeps tests that pin a
// single transport working without modification).
func RunSupervised(ctx context.Context, opts Options) error {
	b := &backoff{base: time.Second, max: 60 * time.Second}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var t tunnel.Tunnel
		var name string
		var err error
		if opts.TCPTransport != nil {
			onFallback := func() {
				if opts.Metrics != nil {
					opts.Metrics.Fallback.WithLabelValues("quic", "tcp").Inc()
				}
			}
			t, name, err = tunnel.DialRace(ctx, opts.ProxyAddr, opts.TLS, opts.Transport, opts.TCPTransport, onFallback)
		} else {
			t, err = opts.Transport.Dial(ctx, opts.ProxyAddr, opts.TLS)
			name = opts.Transport.Name()
		}
		if err != nil {
			slog.Warn("agent: dial failed", "err", err)
		} else {
			b.reset()
			if opts.Metrics != nil {
				opts.Metrics.TunnelUp.WithLabelValues(name).Set(1)
			}
			tunnelErr := Serve(ctx, t, Config{Allowlist: opts.Allowlist, SSH: opts.SSH, Session: opts.Session}) // returns when the tunnel dies
			t.Close()
			slog.Warn("agent: tunnel closed", "err", tunnelErr)
			if opts.Metrics != nil {
				opts.Metrics.TunnelUp.WithLabelValues(name).Set(0)
				opts.Metrics.Reconnects.WithLabelValues("tunnel_closed").Inc()
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(b.next()):
		}
	}
}
