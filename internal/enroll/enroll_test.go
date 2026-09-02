// internal/enroll/enroll_test.go
package enroll

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
)

// mustID builds a SpiffeID for test fixtures.
func mustID(td, kind, id string) identity.SpiffeID {
	return identity.SpiffeID{TrustDomain: td, Kind: kind, ID: id}
}

// pemBlock decodes the first PEM block in b, failing the test if none is found.
func pemBlock(t *testing.T, b []byte) *pem.Block {
	t.Helper()
	blk, _ := pem.Decode(b)
	if blk == nil {
		t.Fatalf("no PEM block found")
	}
	return blk
}

// derOf returns the DER bytes of the first PEM block in b.
func derOf(t *testing.T, b []byte) []byte {
	t.Helper()
	return pemBlock(t, b).Bytes
}

func pinOf(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestVerifyPinnedAcceptsRootRejectsForeign(t *testing.T) {
	caObj, err := ca.Open(t.TempDir(), "ochyros.acme.example")
	if err != nil {
		t.Fatal(err)
	}
	root := caObj.TrustBundle()[0]
	// Simulate the server presenting its full chain — leaf + intermediate + root —
	// which is what lets a CA-pin bootstrap find the pinned root in-band at all;
	// verifyPinned must still require an actual chain-of-trust Verify(), not just
	// "the pinned cert showed up somewhere in the presented list".
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	b, err := caObj.SignHost(ca.HostCertRequest{PublicKey: pub, ID: mustID("ochyros.acme.example", "host", "srv")})
	if err != nil {
		t.Fatal(err)
	}
	leaf := derOf(t, b.CertPEM)
	inter := derOf(t, b.ChainPEM)
	rawChain := [][]byte{leaf, inter, root.Raw}

	// correct pin (the root) accepts
	if err := verifyPinned([]string{pinOf(root)})(rawChain, nil); err != nil {
		t.Fatalf("correct pin rejected: %v", err)
	}
	// wrong pin rejects
	if err := verifyPinned([]string{"sha256:deadbeef"})(rawChain, nil); err == nil {
		t.Fatal("wrong pin accepted")
	}

	// A genuinely foreign CA — a real, validly self-signed chain, just not the
	// pinned one — must also be rejected. Presence of a matching root in the
	// chain is required; a different (unpinned) root is not enough.
	foreignCA, err := ca.Open(t.TempDir(), "foreign.acme.example")
	if err != nil {
		t.Fatal(err)
	}
	fpub, _, _ := ed25519.GenerateKey(rand.Reader)
	fb, err := foreignCA.SignHost(ca.HostCertRequest{PublicKey: fpub, ID: mustID("foreign.acme.example", "host", "srv")})
	if err != nil {
		t.Fatal(err)
	}
	foreignChain := [][]byte{derOf(t, fb.CertPEM), derOf(t, fb.ChainPEM), foreignCA.TrustBundle()[0].Raw}
	if err := verifyPinned([]string{pinOf(root)})(foreignChain, nil); err == nil {
		t.Fatal("foreign CA accepted")
	}
}

// TestVerifyPinnedRejectsUnchainedPinnedRoot targets defense (2) specifically:
// the pinned root's bytes being present in the presented chain (which alone
// satisfies the `len(roots.Subjects()) == 0` early-reject guard, defense (1))
// must NOT be enough on its own. verifyPinned must still require the leaf to
// actually chain to that root via Verify(); a leaf issued by a different CA,
// with the real pinned root merely stapled onto the end of the chain, must be
// rejected. If Verify() were ever dropped in favor of "pinned cert present ⇒
// accept", this is the test that would catch it — none of the other reject
// cases exercise defense (2), since they never get roots past defense (1).
func TestVerifyPinnedRejectsUnchainedPinnedRoot(t *testing.T) {
	orig, err := ca.Open(t.TempDir(), "ochyros.acme.example")
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := ca.Open(t.TempDir(), "foreign.acme.example")
	if err != nil {
		t.Fatal(err)
	}
	origRoot := orig.TrustBundle()[0]

	// A real, key-matched leaf+intermediate issued by the FOREIGN CA.
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	fb, err := foreign.SignHost(ca.HostCertRequest{PublicKey: pub, ID: mustID("foreign.acme.example", "host", "x")})
	if err != nil {
		t.Fatal(err)
	}
	foreignLeaf := derOf(t, fb.CertPEM)
	foreignInter := derOf(t, fb.ChainPEM)

	// Staple the ORIGINAL root onto the foreign chain; pin the ORIGINAL root.
	// roots ends up non-empty (defense 1 passes), but foreignLeaf was never
	// signed by origRoot, so Verify() must reject it (defense 2).
	rawCerts := [][]byte{foreignLeaf, foreignInter, origRoot.Raw}
	if err := verifyPinned([]string{pinOf(origRoot)})(rawCerts, nil); err == nil {
		t.Fatal("must reject: pinned root is present but the leaf does not chain to it")
	}
}

func TestIdentityRoundTrip(t *testing.T) {
	caObj, err := ca.Open(t.TempDir(), "ochyros.acme.example")
	if err != nil {
		t.Fatal(err)
	}
	// Generate a CSR; its keyPEM is the private key we'll persist as tls.key.
	csrDER, keyPEM, err := generateCSR("n1")
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	// Sign the CSR's public key so the issued cert and keyPEM correspond.
	b, err := caObj.SignHost(ca.HostCertRequest{PublicKey: csr.PublicKey, ID: mustID("ochyros.acme.example", "host", "n1")})
	if err != nil {
		t.Fatal(err)
	}
	certChain := append(append([]byte{}, b.CertPEM...), b.ChainPEM...)

	dir := t.TempDir()
	if err := WriteIdentity(dir, certChain, keyPEM, caObj.TrustBundlePEM(), nil, nil); err != nil {
		t.Fatal(err)
	}
	id, err := LoadIdentity(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if id.TLS.Certificate == nil {
		t.Fatal("loaded identity has no TLS cert")
	}
	fi, err := os.Stat(filepath.Join(dir, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("tls.key perms = %v, want 0600", fi.Mode().Perm())
	}
}
