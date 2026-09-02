// internal/proxy/registry_test.go
package proxy

import (
	"context"
	"net"
	"testing"

	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"github.com/zufardhiyaulhaq/ochyros/internal/tunnel"
	"github.com/zufardhiyaulhaq/ochyros/internal/wire"
)

// regTunnel is a minimal Tunnel for registry/routing tests.
type regTunnel struct {
	id     string
	opened chan struct{}
}

var _ tunnel.Tunnel = (*regTunnel)(nil)

func (f *regTunnel) OpenStream(context.Context) (net.Conn, error) {
	if f.opened != nil {
		close(f.opened)
	}
	c, _ := net.Pipe()
	return c, nil
}
func (f *regTunnel) AcceptStream(context.Context) (net.Conn, error) { return nil, net.ErrClosed }
func (f *regTunnel) Close() error                                   { return nil }
func (f *regTunnel) PeerIdentity() (identity.SpiffeID, bool) {
	return identity.SpiffeID{TrustDomain: "example.test", Kind: "host", ID: f.id}, true
}

func TestRegistryAddGetRemove(t *testing.T) {
	r := newRegistry()
	a, b := &regTunnel{id: "a"}, &regTunnel{id: "b"}
	r.add("a", a)
	r.add("b", b)
	if r.count() != 2 {
		t.Fatalf("count=%d", r.count())
	}
	if got, ok := r.get("a"); !ok || got != a {
		t.Fatal("get a failed")
	}
	r.remove("a", a)
	if _, ok := r.get("a"); ok {
		t.Fatal("a should be gone")
	}
	// remove is a no-op if the registered tunnel differs
	r.remove("b", a)
	if _, ok := r.get("b"); !ok {
		t.Fatal("b wrongly removed")
	}
}

func TestRouteSession(t *testing.T) {
	r := newRegistry()
	r.add("node-7", &regTunnel{id: "node-7"})
	if _, err := route(r, wire.ClientHello{Protocol: "session", Node: "node-7"}); err != nil {
		t.Fatalf("session to a known node should route: %v", err)
	}
	if _, err := route(r, wire.ClientHello{Protocol: "bogus", Node: "node-7"}); err == nil {
		t.Fatal("an unknown protocol must be rejected")
	}
}

func TestRouteUnknownNode(t *testing.T) {
	r := newRegistry()
	if _, err := route(r, wire.ClientHello{Protocol: "ssh", Node: "missing"}); err == nil {
		t.Fatal("unknown node must error")
	}
	r.add("node-7", &regTunnel{id: "node-7"})
	if _, err := route(r, wire.ClientHello{Protocol: "ssh", Node: "node-7"}); err != nil {
		t.Fatalf("known node should route: %v", err)
	}
	if _, err := route(r, wire.ClientHello{Protocol: "tcp", Node: "node-7"}); err == nil {
		t.Fatal("unsupported protocol must error")
	}
}
