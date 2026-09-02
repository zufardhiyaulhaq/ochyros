// internal/tunnel/peerid_test.go
package tunnel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
)

// hostMTLS builds (serverTLS, clientTLS) where the client presents a host leaf for hostID
// and the server requires+verifies it against the CA root. Uses ca.Open + a minted host leaf.
func hostMTLS(t *testing.T, hostID string) (*tls.Config, *tls.Config, *ca.CA) {
	t.Helper()
	c, err := ca.Open(t.TempDir(), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := mintHostLeaf(t, c, hostID) // helper defined in this file (below)
	cert, err := tls.X509KeyPair(leaf, key)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(c.TrustBundlePEM())
	server := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, NextProtos: []string{"och"}}
	client := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		RootCAs: pool, ServerName: "localhost", NextProtos: []string{"och"}}
	return server, client, c
}

func mintHostLeaf(t *testing.T, c *ca.CA, hostID string) (certPEM, keyPEM []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.SignHost(ca.HostCertRequest{
		PublicKey: pub,
		ID:        identity.SpiffeID{TrustDomain: c.TrustDomain(), Kind: "host", ID: hostID},
		DNSNames:  []string{"localhost"},
	})
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	certPEM = append(append([]byte{}, b.CertPEM...), b.ChainPEM...)
	return certPEM, keyPEM
}

func testPeerIdentity(t *testing.T, tr Transport) {
	// NOTE: quic needs the server leaf to carry a DNS SAN "localhost"; mintHostLeaf adds it.
	srv, cli, _ := hostMTLS(t, "node-7")
	ln, err := tr.Listen("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	accepted := make(chan Tunnel, 1)
	go func() { tn, _ := ln.Accept(ctx); accepted <- tn }()
	ct, err := tr.Dial(ctx, ln.Addr().String(), cli)
	if err != nil {
		t.Fatal(err)
	}
	defer ct.Close()
	// drive a stream so the yamux/tls handshake completes on both sides
	go func() {
		s, _ := ct.AcceptStream(ctx)
		if s != nil {
			s.Close()
		}
	}()
	st := <-accepted
	if st == nil {
		t.Fatal("no tunnel accepted")
	}
	defer st.Close()
	if s, err := st.OpenStream(ctx); err == nil {
		s.Close()
	}
	id, ok := st.PeerIdentity()
	if !ok {
		t.Fatal("PeerIdentity not available")
	}
	want := identity.SpiffeID{TrustDomain: "example.test", Kind: "host", ID: "node-7"}
	if id != want {
		t.Fatalf("PeerIdentity = %v, want %v", id, want)
	}
}

func TestPeerIdentityQUIC(t *testing.T)  { testPeerIdentity(t, NewQUIC()) }
func TestPeerIdentityYamux(t *testing.T) { testPeerIdentity(t, NewYamux()) }
