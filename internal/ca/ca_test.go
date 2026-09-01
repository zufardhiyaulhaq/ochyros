// internal/ca/ca_test.go
package ca

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"testing"

	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
)

func TestTwoTierIssueAndVerify(t *testing.T) {
	ca, err := Open(t.TempDir(), "ochyros.acme.example")
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	id := identity.SpiffeID{TrustDomain: "ochyros.acme.example", Kind: "user", ID: "alice"}
	bundle, err := ca.SignUser(UserCertRequest{PublicKey: pub, ID: id, Roles: []string{"admin"}, Generation: 3})
	if err != nil {
		t.Fatal(err)
	}
	leaf := parsePEM(t, bundle.CertPEM)

	// chains to the root via the intermediate
	roots := x509.NewCertPool()
	for _, c := range ca.TrustBundle() {
		roots.AddCert(c)
	}
	inter := x509.NewCertPool()
	inter.AddCert(parsePEM(t, bundle.ChainPEM))
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("leaf did not chain to root: %v", err)
	}

	// SPIFFE ID present
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != id.String() {
		t.Fatalf("bad SPIFFE SAN: %v", leaf.URIs)
	}
	// generation parses back
	if g, ok := GenerationFromCert(leaf); !ok || g != 3 {
		t.Fatalf("generation not readable: %d %v", g, ok)
	}
}

func TestLeafCannotSign(t *testing.T) {
	ca, _ := Open(t.TempDir(), "ochyros.acme.example")
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	b, err := ca.SignHost(HostCertRequest{PublicKey: pub,
		ID: identity.SpiffeID{TrustDomain: "ochyros.acme.example", Kind: "agent", ID: "n1"}, Generation: 0})
	if err != nil {
		t.Fatal(err)
	}
	leaf := parsePEM(t, b.CertPEM)
	if leaf.IsCA {
		t.Fatal("leaf must not be a CA")
	}
	if !leaf.BasicConstraintsValid {
		t.Fatal("leaf must carry an explicit basic-constraints extension (cA=FALSE)")
	}
}

func TestHostLeafChainsAndCarriesDNS(t *testing.T) {
	ca, err := Open(t.TempDir(), "ochyros.acme.example")
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	id := identity.SpiffeID{TrustDomain: "ochyros.acme.example", Kind: "agent", ID: "auth-server"}
	bundle, err := ca.SignHost(HostCertRequest{PublicKey: pub, ID: id, DNSNames: []string{"localhost"}, Generation: 0})
	if err != nil {
		t.Fatal(err)
	}
	leaf := parsePEM(t, bundle.CertPEM)

	// chains to the root via the host intermediate
	roots := x509.NewCertPool()
	for _, c := range ca.TrustBundle() {
		roots.AddCert(c)
	}
	inter := x509.NewCertPool()
	inter.AddCert(parsePEM(t, bundle.ChainPEM))
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("host leaf did not chain to root: %v", err)
	}

	// host cert carries the requested DNS SAN
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "localhost" {
		t.Fatalf("host cert DNSNames = %v, want [localhost]", leaf.DNSNames)
	}

	// user certs must not carry any DNS SAN
	userID := identity.SpiffeID{TrustDomain: "ochyros.acme.example", Kind: "user", ID: "alice"}
	userBundle, err := ca.SignUser(UserCertRequest{PublicKey: pub, ID: userID, Generation: 0})
	if err != nil {
		t.Fatal(err)
	}
	userLeaf := parsePEM(t, userBundle.CertPEM)
	if len(userLeaf.DNSNames) != 0 {
		t.Fatalf("user cert DNSNames = %v, want none", userLeaf.DNSNames)
	}
}

func TestReopenLoadsSameCA(t *testing.T) {
	dir := t.TempDir()
	ca1, _ := Open(dir, "ochyros.acme.example")
	ca2, err := Open(dir, "ochyros.acme.example")
	if err != nil {
		t.Fatal(err)
	}
	if string(ca1.TrustBundlePEM()) != string(ca2.TrustBundlePEM()) {
		t.Fatal("reopening must load the SAME root, not regenerate")
	}
}

func parsePEM(t *testing.T, pemBytes []byte) *x509.Certificate {
	t.Helper()
	c, err := parseCertPEM(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
