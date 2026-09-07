package session_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"os/user"
	"strings"
	"testing"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/agent"
	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/enroll"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"github.com/zufardhiyaulhaq/ochyros/internal/proxy"
	"github.com/zufardhiyaulhaq/ochyros/internal/session"
	"github.com/zufardhiyaulhaq/ochyros/internal/tunnel"
)

// sessAdapter satisfies agent.SessionHandler by calling session.Serve.
type sessAdapter struct{ tls *tls.Config }

func (a sessAdapter) Serve(stream net.Conn, sessionID string) error {
	return session.Serve(stream, a.tls, nil, nil, nil, sessionID)
}

func hostLeaf(t *testing.T, c *ca.CA, id string) (tls.Certificate, ed25519.PublicKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	b, _ := c.SignHost(ca.HostCertRequest{PublicKey: pub,
		ID: identity.SpiffeID{TrustDomain: "example.test", Kind: "host", ID: id}, DNSNames: []string{"localhost"}})
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	kp, _ := tls.X509KeyPair(append(append([]byte{}, b.CertPEM...), b.ChainPEM...),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	return kp, pub
}

func TestNativeEndToEnd(t *testing.T) {
	c, err := ca.Open(t.TempDir(), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	const nodeID = "node-7"
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(c.TrustBundlePEM())

	// proxy (host-cert mTLS tunnel listener)
	proxyCert, _ := hostLeaf(t, c, "proxy-0")
	proxyTLS := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{proxyCert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, NextProtos: []string{"och"}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	px, err := proxy.Start(ctx, proxy.Options{Transport: tunnel.NewYamux(),
		TunnelAddr: "127.0.0.1:0", ClientAddr: "127.0.0.1:0", TLS: proxyTLS})
	if err != nil {
		t.Fatal(err)
	}
	defer px.Close()

	// agent: dial the proxy with a host cert, serve "session" via session.Serve
	agentCert, _ := hostLeaf(t, c, nodeID)
	agentTLS := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{agentCert},
		RootCAs: pool, ServerName: "localhost", NextProtos: []string{"och"}}
	tn, err := tunnel.NewYamux().Dial(ctx, px.TunnelAddr(), agentTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	sessTLS := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{agentCert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	go agent.Serve(ctx, tn, agent.Config{Session: sessAdapter{tls: sessTLS}})

	// wait for registration
	for deadline := time.Now().Add(5 * time.Second); ; {
		if _, ok := px.Lookup(nodeID); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("agent never registered")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// client: a persisted user identity, then RunSession through the proxy
	dir := t.TempDir()
	writeUser(t, c, dir)
	cu, _ := user.Current()
	var out bytes.Buffer
	status, err := session.RunSession(ctx, session.ClientConfig{
		ProxyAddr: px.ClientAddr(), Node: nodeID, Login: cu.Username, Command: []string{"echo hi"},
		IdentityDir: dir, Stdin: strings.NewReader(""), Stdout: &out, Stderr: io.Discard,
	}, fakeTermE{})
	if err != nil {
		t.Fatalf("RunSession: %v", err)
	}
	if status != 0 || !strings.Contains(out.String(), "hi") {
		t.Fatalf("status=%d out=%q", status, out.String())
	}
}

type fakeTermE struct{}

func (fakeTermE) MakeRaw() (func(), error)             { return func() {}, nil }
func (fakeTermE) Size() (uint16, uint16, error)        { return 80, 24, nil }
func (fakeTermE) OnResize(func(uint16, uint16)) func() { return func() {} }

// writeUser mints + persists a user identity (uses enroll.WriteIdentity, arity 6).
func writeUser(t *testing.T, c *ca.CA, dir string) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	ub, _ := c.SignUser(ca.UserCertRequest{PublicKey: pub,
		ID: identity.SpiffeID{TrustDomain: "example.test", Kind: "user", ID: "tester"}})
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	certChain := append(append([]byte{}, ub.CertPEM...), ub.ChainPEM...)
	writeIdentityFiles(t, dir, certChain, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), c.TrustBundlePEM())
}

// writeIdentityFiles persists the client identity via enroll.WriteIdentity (SSH fields nil).
func writeIdentityFiles(t *testing.T, dir string, certPEM, keyPEM, caPEM []byte) {
	t.Helper()
	if err := enroll.WriteIdentity(dir, certPEM, keyPEM, caPEM, nil, nil); err != nil {
		t.Fatal(err)
	}
}
