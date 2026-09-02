// internal/proxy/e2e_ssh_test.go
package proxy_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os/user"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/zufardhiyaulhaq/ochyros/internal/agent"
	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"github.com/zufardhiyaulhaq/ochyros/internal/proxy"
	"github.com/zufardhiyaulhaq/ochyros/internal/sshsrv"
	"github.com/zufardhiyaulhaq/ochyros/internal/tunnel"
	"github.com/zufardhiyaulhaq/ochyros/internal/wire"
)

func TestSSHEndToEnd(t *testing.T) {
	c, err := ca.Open(t.TempDir(), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	const nodeID = "node-7"

	// --- agent host identity (X.509 host leaf + SSH host cert) ---
	hpub, hpriv, _ := ed25519.GenerateKey(rand.Reader)
	hb, _ := c.SignHost(ca.HostCertRequest{PublicKey: hpub,
		ID: identity.SpiffeID{TrustDomain: "example.test", Kind: "host", ID: nodeID}, DNSNames: []string{"localhost"}})
	hkeyDER, _ := x509.MarshalPKCS8PrivateKey(hpriv)
	hkeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: hkeyDER})
	agentCert, _ := tls.X509KeyPair(append(append([]byte{}, hb.CertPEM...), hb.ChainPEM...), hkeyPEM)
	sshHostPub, _ := ssh.NewPublicKey(hpub)
	sshHostCert, _ := c.SignSSHHost(sshHostPub, nodeID, time.Hour)
	rawHost, _ := ssh.NewSignerFromKey(hpriv)
	hostSigner, _ := ssh.NewCertSigner(sshHostCert, rawHost)
	userCAAuth, _ := c.SSHUserCAAuthorizedKey()
	userCA, _, _, _, _ := ssh.ParseAuthorizedKey(userCAAuth)

	// --- proxy (host-cert mTLS tunnel listener) ---
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(c.TrustBundlePEM())
	// proxy server identity = another host leaf with DNS SAN localhost
	ppub, ppriv, _ := ed25519.GenerateKey(rand.Reader)
	pb, _ := c.SignHost(ca.HostCertRequest{PublicKey: ppub,
		ID: identity.SpiffeID{TrustDomain: "example.test", Kind: "host", ID: "proxy-0"}, DNSNames: []string{"localhost"}})
	pkeyDER, _ := x509.MarshalPKCS8PrivateKey(ppriv)
	proxyCert, _ := tls.X509KeyPair(append(append([]byte{}, pb.CertPEM...), pb.ChainPEM...),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkeyDER}))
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

	// --- agent dials the proxy with its host cert and serves SSH ---
	agentTLS := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{agentCert},
		RootCAs: pool, ServerName: "localhost", NextProtos: []string{"och"}}
	tn, err := tunnel.NewYamux().Dial(ctx, px.TunnelAddr(), agentTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	srv := sshsrv.New(sshsrv.Config{UserCA: userCA, HostSigner: hostSigner, AllowEnv: nil, NodeID: nodeID})
	go agent.Serve(ctx, tn, agent.Config{SSH: srv})

	// wait until the proxy registered the agent by its host id
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ok := px.Lookup(nodeID); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("agent never registered")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// --- an ssh client via the proxy client listener ---
	upub, upriv, _ := ed25519.GenerateKey(rand.Reader)
	uSSHPub, _ := ssh.NewPublicKey(upub)
	uCert, _ := c.SignSSHUser(uSSHPub, "spiffe://example.test/user/tester", time.Hour)
	rawUser, _ := ssh.NewSignerFromKey(upriv)
	userSigner, _ := ssh.NewCertSigner(uCert, rawUser)

	clientConn, err := netDial(t, px.ClientAddr())
	if err != nil {
		t.Fatal(err)
	}
	if err := wire.WriteClientHello(clientConn, wire.ClientHello{Protocol: "ssh", Node: nodeID, RequestID: "r1"}); err != nil {
		t.Fatal(err)
	}
	cu := currentUsername(t)
	sc, chans, reqs, err := ssh.NewClientConn(clientConn, nodeID, &ssh.ClientConfig{
		User: cu, Auth: []ssh.AuthMethod{ssh.PublicKeys(userSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("ssh handshake through proxy: %v", err)
	}
	cl := ssh.NewClient(sc, chans, reqs)
	defer cl.Close()
	sess, _ := cl.NewSession()
	defer sess.Close()
	out, err := sess.Output("echo hi")
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if !strings.Contains(string(out), "hi") {
		t.Fatalf("output=%q", out)
	}
}

// netDial opens a plain TCP connection to the proxy's client listener.
func netDial(t *testing.T, addr string) (net.Conn, error) {
	t.Helper()
	return net.Dial("tcp", addr)
}

// currentUsername returns the current OS user's login name so hostid.Resolve
// on the agent succeeds against a real account.
func currentUsername(t *testing.T) string {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatalf("user.Current: %v", err)
	}
	return u.Username
}
