package session

import (
	"bufio"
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

	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/enroll"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"github.com/zufardhiyaulhaq/ochyros/internal/wire"
)

type fakeTerm struct{ cols, rows uint16 }

func (fakeTerm) MakeRaw() (func(), error)             { return func() {}, nil }
func (f fakeTerm) Size() (uint16, uint16, error)      { return f.cols, f.rows, nil }
func (fakeTerm) OnResize(func(uint16, uint16)) func() { return func() {} }

// agentServerTLS builds the agent's mTLS server config for hostID (host leaf + verify client vs CA root).
func agentServerTLS(t *testing.T, c *ca.CA, hostID string) *tls.Config {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	hb, _ := c.SignHost(ca.HostCertRequest{PublicKey: pub,
		ID: identity.SpiffeID{TrustDomain: "example.test", Kind: "host", ID: hostID}})
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(c.TrustBundlePEM())
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{leafKeyPair(t, hb.CertPEM, hb.ChainPEM, priv)},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
}

// writeUserIdentity mints a user identity and persists it (tls.crt/tls.key/ca.crt) to dir.
func writeUserIdentity(t *testing.T, c *ca.CA, dir string) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	ub, _ := c.SignUser(ca.UserCertRequest{PublicKey: pub,
		ID: identity.SpiffeID{TrustDomain: "example.test", Kind: "user", ID: "tester"}})
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	certChain := append(append([]byte{}, ub.CertPEM...), ub.ChainPEM...)
	if err := enroll.WriteIdentity(dir, certChain, keyPEM, c.TrustBundlePEM(), nil, nil); err != nil {
		t.Fatal(err)
	}
}

// fakeProxy accepts a client conn, reads its ClientHello, and hands the raw conn to Serve —
// mirroring the real proxy (relay) + agent (Serve) split. Returns the dial address.
func fakeProxy(t *testing.T, serverTLS *tls.Config) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				// Read the preamble through a buffered reader so TLS ClientHello bytes
				// that coalesced with it on the wire are preserved rather than dropped,
				// then hand the carried reader to Serve. This mirrors the real proxy
				// (internal/proxy/run.go serveClient), which pipes br — not the raw conn.
				br := bufio.NewReader(c)
				if _, err := wire.ReadClientHello(br); err != nil {
					c.Close()
					return
				}
				_ = Serve(preambleConn{r: br, Conn: c}, serverTLS, nil, nil, nil, "sess")
			}()
		}
	}()
	return ln.Addr().String()
}

// preambleConn lets Serve read the bytes the proxy already buffered while reading the
// routing preamble (r), while writes/deadlines/close pass through to the raw conn.
type preambleConn struct {
	r *bufio.Reader
	net.Conn
}

func (p preambleConn) Read(b []byte) (int, error) { return p.r.Read(b) }

func TestRunSessionExecEcho(t *testing.T) {
	c, _ := ca.Open(t.TempDir(), "example.test")
	addr := fakeProxy(t, agentServerTLS(t, c, "node-7"))
	dir := t.TempDir()
	writeUserIdentity(t, c, dir)
	cu, _ := user.Current()
	var out bytes.Buffer
	status, err := RunSession(context.Background(), ClientConfig{
		ProxyAddr: addr, Node: "node-7", Login: cu.Username, Command: []string{"echo hi"},
		IdentityDir: dir, Stdin: strings.NewReader(""), Stdout: &out, Stderr: io.Discard,
	}, fakeTerm{80, 24})
	if err != nil {
		t.Fatalf("RunSession: %v", err)
	}
	if status != 0 {
		t.Fatalf("status=%d", status)
	}
	if !strings.Contains(out.String(), "hi") {
		t.Fatalf("stdout=%q", out.String())
	}
}

func TestRunSessionRejectsWrongNode(t *testing.T) {
	c, _ := ca.Open(t.TempDir(), "example.test")
	// the agent identifies as node-7, but the client asks for (and pins) node-9
	addr := fakeProxy(t, agentServerTLS(t, c, "node-7"))
	dir := t.TempDir()
	writeUserIdentity(t, c, dir)
	cu, _ := user.Current()
	if _, err := RunSession(context.Background(), ClientConfig{
		ProxyAddr: addr, Node: "node-9", Login: cu.Username, Command: []string{"echo hi"},
		IdentityDir: dir, Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard,
	}, fakeTerm{80, 24}); err == nil {
		t.Fatal("client must reject an agent whose SPIFFE id != the requested node")
	}
}
