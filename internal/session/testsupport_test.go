package session

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"testing"

	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
)

// socketPair returns (serverSide, clientSide) real loopback conns — net.Pipe is unbuffered
// and deadlocks the TLS handshake (both peers block writing their hello before reading).
func socketPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type res struct {
		c net.Conn
		e error
	}
	ch := make(chan res, 1)
	go func() { c, e := ln.Accept(); ch <- res{c, e} }()
	cli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	r := <-ch
	if r.e != nil {
		t.Fatal(r.e)
	}
	t.Cleanup(func() { cli.Close(); r.c.Close() })
	return r.c, cli
}

// mtlsPair builds (serverTLS for the agent, clientTLS for the client) sharing one CA:
// the agent presents a host leaf for hostID + RequireAndVerifyClientCert; the client
// presents a user leaf + verifies the agent leaf's SPIFFE id == host/hostID.
func mtlsPair(t *testing.T, hostID string) (*tls.Config, *tls.Config, *ca.CA) {
	t.Helper()
	c, err := ca.Open(t.TempDir(), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(c.TrustBundlePEM())
	// agent host leaf
	hpub, hpriv, _ := ed25519.GenerateKey(rand.Reader)
	hb, _ := c.SignHost(ca.HostCertRequest{PublicKey: hpub,
		ID: identity.SpiffeID{TrustDomain: "example.test", Kind: "host", ID: hostID}})
	hcert := leafKeyPair(t, hb.CertPEM, hb.ChainPEM, hpriv)
	serverTLS := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{hcert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	// client user leaf
	upub, upriv, _ := ed25519.GenerateKey(rand.Reader)
	ub, _ := c.SignUser(ca.UserCertRequest{PublicKey: upub,
		ID: identity.SpiffeID{TrustDomain: "example.test", Kind: "user", ID: "tester"}})
	ucert := leafKeyPair(t, ub.CertPEM, ub.ChainPEM, upriv)
	clientTLS := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{ucert},
		InsecureSkipVerify: true, VerifyPeerCertificate: verifyAgent(pool, "example.test", hostID)}
	return serverTLS, clientTLS, c
}

func leafKeyPair(t *testing.T, certPEM, chainPEM []byte, priv ed25519.PrivateKey) tls.Certificate {
	t.Helper()
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	kp, err := tls.X509KeyPair(append(append([]byte{}, certPEM...), chainPEM...), keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return kp
}
