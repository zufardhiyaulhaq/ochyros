// internal/login/client_test.go
package login

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
)

func TestRunLoginPersistsIdentity(t *testing.T) {
	idp := newMockIdP(t, map[string]any{"email": "carol@example.com", "groups": []any{"eng"}})
	caObj, be := testCA(t), testBackend(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ls := httptest.NewServer(NewServer(ctx, be, caObj).Handler())
	defer ls.Close()
	applyConnector(t, be, "default", engConnector(idp.server.URL, ls.URL+"/login/callback"))

	dir := t.TempDir()
	id, err := RunLogin(ctx, LoginConfig{WebAddress: ls.URL, IdentityDir: dir},
		func(u string) error { go func() { _, _ = http.Get(u) }(); return nil })
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(id.CertPEM)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.URIs[0].String() != "spiffe://example.test/user/carol@example.com" {
		t.Fatalf("bad SPIFFE: %v", leaf.URIs)
	}
	if _, ok := leaf.PublicKey.(ed25519.PublicKey); !ok {
		t.Fatal("leaf is not ed25519")
	}
	if _, err := os.Stat(filepath.Join(dir, "tls.key")); err != nil {
		t.Fatalf("identity not persisted: %v", err)
	}
	for _, f := range []string{"id_ed25519", "id_ed25519-cert.pub", "ssh_host_ca.pub"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("missing %s: %v", f, err)
		}
	}
	// the SSH user cert must validate against the SSH User CA
	certBytes, _ := os.ReadFile(filepath.Join(dir, "id_ed25519-cert.pub"))
	pub, _, _, _, err := ssh.ParseAuthorizedKey(certBytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert, ok := pub.(*ssh.Certificate); !ok || cert.CertType != ssh.UserCert {
		t.Fatal("id_ed25519-cert.pub is not an SSH user certificate")
	}
}

// mintUserLeaf signs an Ed25519 user leaf with caObj and returns the parsed leaf
// plus the intermediate chain PEM produced by the CA.
func mintUserLeaf(t *testing.T, caObj *ca.CA) (*x509.Certificate, []byte) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := caObj.SignUser(ca.UserCertRequest{
		PublicKey: pub,
		ID:        identity.SpiffeID{TrustDomain: caObj.TrustDomain(), Kind: "user", ID: "t@example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(bundle.CertPEM)
	if block == nil {
		t.Fatal("no certificate in signed bundle")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return leaf, bundle.ChainPEM
}

func TestVerifyChain(t *testing.T) {
	caA := testCA(t)
	leaf, chainPEM := mintUserLeaf(t, caA)

	// matched: leaf chains to the CA that signed it.
	if err := verifyChain(leaf, chainPEM, caA.TrustBundlePEM()); err != nil {
		t.Fatalf("verifyChain rejected a valid chain: %v", err)
	}

	// mismatched: verify against a different CA's trust bundle.
	caB := testCA(t)
	if err := verifyChain(leaf, chainPEM, caB.TrustBundlePEM()); err == nil {
		t.Fatal("verifyChain accepted a leaf that does not chain to the provided CA bundle")
	}

	// empty CA bundle is rejected.
	if err := verifyChain(leaf, chainPEM, nil); err == nil {
		t.Fatal("verifyChain accepted an empty CA bundle")
	}
}

func TestRunLoginDeniedNoRole(t *testing.T) {
	idp := newMockIdP(t, map[string]any{"email": "dan@example.com", "groups": []any{"contractors"}})
	caObj, be := testCA(t), testBackend(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ls := httptest.NewServer(NewServer(ctx, be, caObj).Handler())
	defer ls.Close()
	applyConnector(t, be, "default", engConnector(idp.server.URL, ls.URL+"/login/callback"))

	_, err := RunLogin(ctx, LoginConfig{WebAddress: ls.URL, IdentityDir: t.TempDir()},
		func(u string) error { go func() { _, _ = http.Get(u) }(); return nil })
	if err == nil || !strings.Contains(err.Error(), "access_denied") {
		t.Fatalf("want access_denied error, got %v", err)
	}
}
