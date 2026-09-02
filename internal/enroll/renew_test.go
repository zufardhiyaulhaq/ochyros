// internal/enroll/renew_test.go
package enroll

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
)

// mustParseCSR parses a PKCS#10 CSR DER, failing the test on error.
func mustParseCSR(t *testing.T, der []byte) *x509.CertificateRequest {
	t.Helper()
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	return csr
}

// helper: a valid, key-matched identity (cert chain + key PEM) from a fresh CA.
func freshIdentity(t *testing.T, host string) (certChain, keyPEM, caPEM []byte) {
	t.Helper()
	caObj, err := ca.Open(t.TempDir(), "ochyros.acme.example")
	if err != nil {
		t.Fatal(err)
	}
	csrDER, keyPEM, err := generateCSR(host)
	if err != nil {
		t.Fatal(err)
	}
	csr := mustParseCSR(t, csrDER)
	b, err := caObj.SignHost(ca.HostCertRequest{PublicKey: csr.PublicKey, ID: mustID("ochyros.acme.example", "host", host)})
	if err != nil {
		t.Fatal(err)
	}
	return append(append([]byte{}, b.CertPEM...), b.ChainPEM...), keyPEM, caObj.TrustBundlePEM()
}

func TestReplaceIdentityAtomic(t *testing.T) {
	dir := t.TempDir()
	c1, k1, ca1 := freshIdentity(t, "n1")
	if err := WriteIdentity(dir, c1, k1, ca1, nil, nil); err != nil {
		t.Fatal(err)
	}
	// a mismatched cert/key must be REFUSED, leaving the old identity intact
	c2, _, ca2 := freshIdentity(t, "n1")
	_, badKey, _ := freshIdentity(t, "n1") // a different, non-matching key
	if err := ReplaceIdentity(dir, c2, badKey, ca2, nil, nil); err == nil {
		t.Fatal("ReplaceIdentity accepted a mismatched cert/key")
	}
	if _, err := LoadIdentity(dir); err != nil {
		t.Fatalf("old identity must remain loadable after a refused replace: %v", err)
	}
	// a valid replace swaps in the new identity and it loads
	c3, k3, ca3 := freshIdentity(t, "n1")
	if err := ReplaceIdentity(dir, c3, k3, ca3, nil, nil); err != nil {
		t.Fatal(err)
	}
	id, err := LoadIdentity(dir)
	if err != nil || id.TLS.Certificate == nil {
		t.Fatalf("new identity not loadable: %v", err)
	}
	// no leftover staging/backup dirs
	for _, suffix := range []string{".new", ".old"} {
		if _, err := os.Stat(dir + suffix); !os.IsNotExist(err) {
			t.Fatalf("leftover %s dir after replace", suffix)
		}
	}
}

func TestRenewAtJitterBounds(t *testing.T) {
	nb := time.Unix(0, 0)
	ttl := 24 * time.Hour
	na := nb.Add(ttl)
	for i := 0; i < 1000; i++ {
		at := renewAt(nb, na)
		frac := float64(at.Sub(nb)) / float64(ttl)
		if frac < 0.5 || frac >= 0.7 {
			t.Fatalf("renewAt fraction %.3f out of [0.5,0.7)", frac)
		}
	}
}

func TestRecoverIdentityCrashWindows(t *testing.T) {
	// Window A: crash between the two renames — dir absent, both dir.new and dir.old present.
	// recoverIdentity must adopt dir.new (the fully-verified new identity), and clean up dir.old.
	dirA := filepath.Join(t.TempDir(), "id")
	cNew, kNew, caNew := freshIdentity(t, "newone")
	cOld, kOld, caOld := freshIdentity(t, "oldone")
	if err := WriteIdentity(dirA+".new", cNew, kNew, caNew, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := WriteIdentity(dirA+".old", cOld, kOld, caOld, nil, nil); err != nil {
		t.Fatal(err)
	}
	id, err := LoadIdentity(dirA) // triggers recoverIdentity → adopt dir.new
	if err != nil {
		t.Fatalf("recover(dir.new): %v", err)
	}
	if string(id.CertPEM) != string(cNew) {
		t.Fatal("Window A must adopt dir.new (the new identity)")
	}
	if _, err := os.Stat(dirA + ".new"); !os.IsNotExist(err) {
		t.Fatal("dir.new not consumed")
	}
	if _, err := os.Stat(dirA + ".old"); !os.IsNotExist(err) {
		t.Fatal("stale dir.old not cleaned up")
	}

	// Window B: only dir.old present, dir absent (crash before the new dir was staged/renamed).
	// recoverIdentity must adopt dir.old.
	dirB := filepath.Join(t.TempDir(), "id")
	c2, k2, ca2 := freshIdentity(t, "onlyold")
	if err := WriteIdentity(dirB+".old", c2, k2, ca2, nil, nil); err != nil {
		t.Fatal(err)
	}
	id2, err := LoadIdentity(dirB) // triggers recoverIdentity → adopt dir.old
	if err != nil {
		t.Fatalf("recover(dir.old): %v", err)
	}
	if string(id2.CertPEM) != string(c2) {
		t.Fatal("Window B must adopt dir.old")
	}
}
