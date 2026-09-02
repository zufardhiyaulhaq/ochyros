// internal/proxy/registry.go
package proxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"sync"

	"github.com/zufardhiyaulhaq/ochyros/internal/tunnel"
	"github.com/zufardhiyaulhaq/ochyros/internal/wire"
)

// registry maps a verified agent host id → its live tunnel.
type registry struct {
	mu sync.RWMutex
	m  map[string]tunnel.Tunnel
}

func newRegistry() *registry { return &registry{m: map[string]tunnel.Tunnel{}} }

// add registers t under id, returning any tunnel it displaced (a same-host reconnect).
func (r *registry) add(id string, t tunnel.Tunnel) (old tunnel.Tunnel) {
	r.mu.Lock()
	defer r.mu.Unlock()
	old = r.m[id]
	r.m[id] = t
	return old
}

func (r *registry) get(id string) (tunnel.Tunnel, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.m[id]
	return t, ok
}

// remove deletes id only if the registered tunnel is still t (never evict a newer one).
func (r *registry) remove(id string, t tunnel.Tunnel) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.m[id] == t {
		delete(r.m, id)
	}
}

func (r *registry) count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.m)
}

// closeAll closes every registered tunnel and clears the map.
func (r *registry) closeAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, t := range r.m {
		t.Close()
		delete(r.m, id)
	}
}

// route resolves a ClientHello to a tunnel. It serves node-routed "ssh" and the
// native "session" protocol; the proxy stays a dumb relay for both (D-04).
func route(reg *registry, hello wire.ClientHello) (tunnel.Tunnel, error) {
	if hello.Protocol != "ssh" && hello.Protocol != "session" {
		return nil, &routeError{"unsupported client protocol " + hello.Protocol}
	}
	t, ok := reg.get(hello.Node)
	if !ok {
		return nil, &routeError{"no agent for node " + hello.Node}
	}
	return t, nil
}

type routeError struct{ msg string }

func (e *routeError) Error() string { return "proxy: " + e.msg }

// HandleSSHClient reads the routing preamble, selects the node's tunnel, opens a stream with
// an "ssh" DialRequest, and pipes bytes both ways. The proxy never inspects the SSH session.
// It is retained as a standalone entry point; the proxy client loop reads the hello once via
// serveClient and calls handleSSHRouted directly.
func HandleSSHClient(ctx context.Context, client net.Conn, reg *registry) error {
	defer client.Close()
	// Read the hello through a buffered reader so any bytes that arrived in the same
	// segment as the preamble stay available for the pipe rather than being dropped.
	br := bufio.NewReader(client)
	hello, err := wire.ReadClientHello(br)
	if err != nil {
		return err
	}
	return handleSSHRouted(ctx, br, client, reg, hello)
}

// handleSSHRouted serves an already-read "ssh" ClientHello: select the node's tunnel, open a
// stream with an "ssh" DialRequest, and pipe. clientRead is the client's read side (may hold
// bytes buffered past the preamble); clientWrite is the client's write side. It does not close
// clientWrite (the caller owns that).
func handleSSHRouted(ctx context.Context, clientRead io.Reader, clientWrite net.Conn, reg *registry, hello wire.ClientHello) error {
	t, err := route(reg, hello)
	if err != nil {
		return err
	}
	stream, err := t.OpenStream(ctx)
	if err != nil {
		reg.remove(hello.Node, t) // the tunnel is dead; drop it
		return err
	}
	defer stream.Close()
	// Pass the client's protocol through unchanged; the proxy is a dumb relay (D-04).
	if err := wire.WriteDialRequest(stream, wire.DialRequest{Protocol: hello.Protocol, RequestID: hello.RequestID}); err != nil {
		return err
	}
	go func() { io.Copy(stream, clientRead); stream.Close() }()
	_, err = io.Copy(clientWrite, stream)
	return err
}

// handleTCP serves an already-read "tcp" ClientHello via the M1 fixed-upstream relay against
// tunnel t: open a stream with a "tcp" DialRequest naming upstream, then pipe. It does not
// close clientWrite (the caller owns that).
func handleTCP(ctx context.Context, clientRead io.Reader, clientWrite net.Conn, t tunnel.Tunnel, upstream string, hello wire.ClientHello) error {
	stream, err := t.OpenStream(ctx)
	if err != nil {
		return err
	}
	defer stream.Close()
	if err := wire.WriteDialRequest(stream, wire.DialRequest{Protocol: "tcp", Target: upstream, RequestID: hello.RequestID}); err != nil {
		return err
	}
	go func() { io.Copy(stream, clientRead); stream.Close() }()
	_, err = io.Copy(clientWrite, stream)
	return err
}
