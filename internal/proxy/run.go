// internal/proxy/run.go
package proxy

import (
	"context"
	"crypto/tls"
	"net"
	"sync"

	"github.com/zufardhiyaulhaq/ochyros/internal/telemetry"
	"github.com/zufardhiyaulhaq/ochyros/internal/tunnel"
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
	p := &Proxy{tunnelLn: tln, clientLn: cln, upstream: opts.UpstreamTarget, metrics: opts.Metrics, cancel: cancel}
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
		old := p.current
		p.current = t
		p.mu.Unlock()
		if old != nil {
			old.Close()
		}
	}
}

func (p *Proxy) acceptClients(ctx context.Context) {
	for {
		c, err := p.clientLn.Accept()
		if err != nil {
			return
		}
		p.mu.RLock()
		t := p.current
		p.mu.RUnlock()
		if t == nil {
			c.Close()
			continue
		}
		go func() {
			if p.metrics != nil {
				p.metrics.StreamsOpen.Inc()
				defer p.metrics.StreamsOpen.Dec()
			}
			HandleClient(ctx, c, t, Config{UpstreamTarget: p.upstream})
		}()
	}
}

func (p *Proxy) HasTunnel() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.current != nil
}
func (p *Proxy) TunnelAddr() string { return p.tunnelLn.Addr().String() }
func (p *Proxy) ClientAddr() string { return p.clientLn.Addr().String() }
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
