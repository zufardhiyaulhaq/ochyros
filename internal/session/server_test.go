package session

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"os/user"
	"strings"
	"testing"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
)

func TestServeExecEcho(t *testing.T) {
	serverTLS, clientTLS, _ := mtlsPair(t, "node-7")
	a, b := socketPair(t)
	go Serve(a, serverTLS, nil, nil, nil, "sess-1")

	tc := tls.Client(b, clientTLS)
	if err := tc.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	fw := newFrameWriter(tc)
	cu, _ := user.Current() // login must resolve on this host
	writeControl(fw, Control{Type: "start", Start: &StartMsg{Login: cu.Username, Command: []string{"echo hi"}, PTY: true, Term: "xterm", Cols: 80, Rows: 24}})

	var out strings.Builder
	status := -1
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		f, err := ReadFrame(tc)
		if err != nil {
			break
		}
		switch f.Tag {
		case TagStdout:
			out.WriteString(string(f.Payload))
		case TagControl:
			c, _ := parseControl(f.Payload)
			if c.Type == "exit" && c.Exit != nil {
				status = c.Exit.Status
			}
		}
		if status >= 0 {
			break
		}
	}
	if status != 0 {
		t.Fatalf("exit status=%d", status)
	}
	if !strings.Contains(out.String(), "hi") {
		t.Fatalf("stdout=%q", out.String())
	}
}

func TestServeRejectsWrongCAClient(t *testing.T) {
	serverTLS, _, _ := mtlsPair(t, "node-7")
	_, otherClient, _ := mtlsPair(t, "node-7") // a DIFFERENT CA's client cert
	a, b := socketPair(t)
	go Serve(a, serverTLS, nil, nil, nil, "sess-x")
	tc := tls.Client(b, otherClient)
	if err := tc.Handshake(); err == nil {
		t.Fatal("a client cert from an untrusted CA must fail the agent handshake")
	}
}

// TestServeRejectsHostCert proves the possession-model fix (D-04): a HOST cert from the
// SAME shared CA passes the mTLS handshake (it chains to the root that also anchors host
// certs) but must be rejected by Serve — only user identities may open a native session,
// so no shell runs for a host-cert holder (every agent, and the proxy's own host cert).
func TestServeRejectsHostCert(t *testing.T) {
	serverTLS, _, c := mtlsPair(t, "node-7")
	// a HOST client cert from the same CA
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	hb, _ := c.SignHost(ca.HostCertRequest{PublicKey: pub,
		ID: identity.SpiffeID{TrustDomain: "example.test", Kind: "host", ID: "attacker"}})
	hostClient := &tls.Config{MinVersion: tls.VersionTLS13,
		Certificates:       []tls.Certificate{leafKeyPair(t, hb.CertPEM, hb.ChainPEM, priv)},
		InsecureSkipVerify: true}
	a, b := socketPair(t)
	errc := make(chan error, 1)
	go func() { errc <- Serve(a, serverTLS, nil, nil, nil, "sess-h") }()
	tc := tls.Client(b, hostClient)
	_ = tc.Handshake() // host cert chains to root, so the TLS handshake itself succeeds
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("Serve must reject a host certificate as a session client")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return (host cert not rejected)")
	}
}
