// internal/proxy/run.go
package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/telemetry"
	"github.com/zufardhiyaulhaq/ochyros/internal/tunnel"
	"github.com/zufardhiyaulhaq/ochyros/internal/wire"
)

type Options struct {
	Transport      tunnel.Transport
	TunnelAddr     string
	ClientAddr     string
	UpstreamTarget string
	TLS            *tls.Config

	// Metrics is optional; when nil, no metrics are recorded.
	Metrics *telemetry.Metrics
}

// Proxy holds one accepted agent tunnel and serves the client-facing listener.
type Proxy struct {
	tunnelLn tunnel.Listener
	clientLn net.Listener
	upstream string
	metrics  *telemetry.Metrics
	mu       sync.RWMutex
	current  tunnel.Tunnel
	reg      *registry
	cancel   context.CancelFunc
}

// Start begins listening for agent tunnels and client connections; both loops
// run in the background until Close is called.
func Start(ctx context.Context, opts Options) (*Proxy, error) {
	tln, err := opts.Transport.Listen(opts.TunnelAddr, opts.TLS)
	if err != nil {
		return nil, err
	}
	cln, err := net.Listen("tcp", opts.ClientAddr)
	if err != nil {
		tln.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	p := &Proxy{tunnelLn: tln, clientLn: cln, upstream: opts.UpstreamTarget, metrics: opts.Metrics, reg: newRegistry(), cancel: cancel}
	go p.acceptTunnels(ctx)
	go p.acceptClients(ctx)
	return p, nil
}

func (p *Proxy) acceptTunnels(ctx context.Context) {
	for {
		t, err := p.tunnelLn.Accept(ctx)
		if err != nil {
			return
		}
		p.mu.Lock()
		p.current = t // kept for HasTunnel / M1 reconnect helpers
		p.mu.Unlock()
		if id, ok := t.PeerIdentity(); ok {
			if old := p.reg.add(id.ID, t); old != nil && old != t {
				old.Close() // same-host reconnect: retire the stale tunnel
			}
		}
	}
}

func (p *Proxy) acceptClients(ctx context.Context) {
	for {
		c, err := p.clientLn.Accept()
		if err != nil {
			return
		}
		go func() {
			if p.metrics != nil {
				p.metrics.StreamsOpen.Inc()
				defer p.metrics.StreamsOpen.Dec()
			}
			p.serveClient(ctx, c)
		}()
	}
}

// serveClient reads one ClientHello routing preamble and dispatches on its protocol:
//   - "ssh": route by node via the registry (host-cert tunnels).
//   - "tcp": M1 back-compat fixed-upstream relay against the current tunnel.
//   - other: log and drop.
//
// The hello is read through a buffered reader so payload bytes that coalesced with the
// preamble on the wire are preserved and piped rather than dropped.
func (p *Proxy) serveClient(ctx context.Context, c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	// Bound the time to read the routing preamble (loopback slowloris hardening),
	// then clear the deadline so the relay/session itself is not time-bounded.
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	hello, err := wire.ReadClientHello(br)
	if err != nil {
		slog.Warn("proxy: bad client hello", "err", err)
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	switch hello.Protocol {
	case "ssh", "session":
		// Both take the registry-route path; the proxy relays bytes without
		// inspecting them (D-04). The relay's final copy returns a benign error
		// on every normal disconnect, so (as in the M1 path) the returned error
		// is not logged; a routing miss simply closes the client connection.
		_ = handleSSHRouted(ctx, br, c, p.reg, hello)
	case "tcp":
		p.mu.RLock()
		t := p.current
		p.mu.RUnlock()
		if t == nil {
			slog.Warn("proxy: no current tunnel for tcp client", "request_id", hello.RequestID)
			return
		}
		_ = handleTCP(ctx, br, c, t, p.upstream, hello)
	default:
		slog.Warn("proxy: unsupported client protocol", "protocol", hello.Protocol)
	}
}

func (p *Proxy) HasTunnel() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.current != nil
}
func (p *Proxy) TunnelAddr() string { return p.tunnelLn.Addr().String() }
func (p *Proxy) ClientAddr() string { return p.clientLn.Addr().String() }

// Lookup returns the live tunnel registered under host id, if any.
func (p *Proxy) Lookup(id string) (tunnel.Tunnel, bool) { return p.reg.get(id) }
func (p *Proxy) Close() error {
	p.cancel()
	p.clientLn.Close()
	p.mu.Lock()
	t := p.current
	p.current = nil
	p.mu.Unlock()
	if t != nil {
		t.Close()
	}
	p.reg.closeAll()
	return p.tunnelLn.Close()
}

// DropTunnel force-closes the currently held tunnel, simulating a connection
// drop so the agent's supervisor must reconnect.
func (p *Proxy) DropTunnel() {
	p.mu.Lock()
	t := p.current
	p.current = nil
	p.mu.Unlock()
	if t != nil {
		t.Close()
	}
}
