// internal/join/server_test.go
package join

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"testing"
	"time"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/gen"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"github.com/zufardhiyaulhaq/ochyros/internal/token"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func fixtures(t *testing.T) (*server, backend.Backend, *ca.CA) {
	t.Helper()
	caObj, err := ca.Open(t.TempDir(), "ochyros.acme.example")
	if err != nil {
		t.Fatal(err)
	}
	b, err := backend.OpenSQLite("file::memory:?cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return &server{b: b, ca: caObj}, b, caObj
}

func makeCSR(t *testing.T, cn string) []byte {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}, priv)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func storeToken(t *testing.T, b backend.Backend) string {
	t.Helper()
	full, name, spec, _ := token.Generate([]string{"host"}, time.Hour, 1)
	if _, err := b.Apply(context.Background(), backend.Resource{Kind: token.Kind, Name: name, Spec: spec}, 0); err != nil {
		t.Fatal(err)
	}
	return full
}

func TestJoinIssuesVerifiableHostCert(t *testing.T) {
	s, b, caObj := fixtures(t)
	full := storeToken(t, b)
	resp, err := s.Join(context.Background(), &apiv1.JoinRequest{Token: full, Csr: makeCSR(t, "n1"), HostId: "n1"})
	if err != nil {
		t.Fatal(err)
	}
	leaf := parseLeaf(t, resp.CertPem)
	// chains to root via chain
	roots := x509.NewCertPool()
	for _, c := range caObj.TrustBundle() {
		roots.AddCert(c)
	}
	inter := x509.NewCertPool()
	inter.AddCert(parseLeaf(t, resp.ChainPem))
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("issued cert does not chain: %v", err)
	}
	want := identity.SpiffeID{TrustDomain: "ochyros.acme.example", Kind: "host", ID: "n1"}
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != want.String() {
		t.Fatalf("bad SPIFFE SAN: %v", leaf.URIs)
	}
}

func TestJoinCreatesGenerationRecordAtZero(t *testing.T) {
	s, b, _ := fixtures(t) // existing helper: server + backend + ca
	full := storeToken(t, b)
	resp, err := s.Join(context.Background(), &apiv1.JoinRequest{Token: full, Csr: makeCSR(t, "n1"), HostId: "n1"})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp
	// the join must have created a generation record at 0 for spiffe://<td>/host/n1
	sid := identity.SpiffeID{TrustDomain: "ochyros.acme.example", Kind: "host", ID: "n1"}
	r, err := b.Get(context.Background(), gen.Kind, sid.String())
	if err != nil {
		t.Fatalf("no generation record after join: %v", err)
	}
	var rec gen.Record
	if err := json.Unmarshal(r.Spec, &rec); err != nil || rec.Generation != 0 {
		t.Fatalf("join generation record = %+v %v, want {0}", rec, err)
	}
}

func TestJoinBadTokenIsGeneric(t *testing.T) {
	s, _, _ := fixtures(t)
	_, err := s.Join(context.Background(), &apiv1.JoinRequest{Token: "no.token", Csr: makeCSR(t, "n1"), HostId: "n1"})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("want PermissionDenied, got %v", err)
	}
}

func TestJoinBadCSRSignature(t *testing.T) {
	s, b, _ := fixtures(t)
	full := storeToken(t, b)
	csr := makeCSR(t, "n1")
	csr[len(csr)-1] ^= 0xff // corrupt the signature
	_, err := s.Join(context.Background(), &apiv1.JoinRequest{Token: full, Csr: csr, HostId: "n1"})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("want InvalidArgument, got %v", err)
	}
}

func TestJoinBadHostID(t *testing.T) {
	s, b, _ := fixtures(t)
	full := storeToken(t, b)
	_, err := s.Join(context.Background(), &apiv1.JoinRequest{Token: full, Csr: makeCSR(t, "x"), HostId: "Bad/ID"})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("want InvalidArgument, got %v", err)
	}
}

func parseLeaf(t *testing.T, pemBytes []byte) *x509.Certificate {
	t.Helper()
	blk, _ := pemDecode(pemBytes)
	c, err := x509.ParseCertificate(blk)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func pemDecode(b []byte) ([]byte, []byte) {
	blk, _ := pem.Decode(b)
	return blk.Bytes, nil
}

// TestServerTLSPresentsRoot proves the join listener's TLS chain presents the
// CA root, not just leaf+intermediate: an agent that pins the root (ochctl's
// ca-pin, computed from TrustBundlePEM) can only anchor on a pinned cert that
// is actually present in the server's presented chain — it has only the hash,
// not the root cert itself.
func TestServerTLSPresentsRoot(t *testing.T) {
	caObj, err := ca.Open(t.TempDir(), "ochyros.acme.example")
	if err != nil {
		t.Fatal(err)
	}
	// Mint a server-style leaf cert + matching key so tls.X509KeyPair succeeds.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := caObj.SignHost(ca.HostCertRequest{
		PublicKey: pub,
		ID:        identity.SpiffeID{TrustDomain: "ochyros.acme.example", Kind: "auth", ID: "server-0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	cfg, err := ServerTLS(caObj, bundle.CertPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Certificates) != 1 {
		t.Fatalf("want 1 tls.Certificate, got %d", len(cfg.Certificates))
	}
	chain := cfg.Certificates[0].Certificate
	if len(chain) < 2 {
		t.Fatalf("want presented chain to include leaf + root (len >= 2), got %d", len(chain))
	}
	root := caObj.TrustBundle()[0]
	if !bytes.Equal(chain[len(chain)-1], root.Raw) {
		t.Fatalf("presented chain's last entry is not the CA root")
	}
}

// TestJoinIssuesSSHHostCert asserts Join returns an SSH host certificate that
// chains to the SSH Host CA, plus the SSH User CA public key.
func TestJoinIssuesSSHHostCert(t *testing.T) {
	s, b, caObj := fixtures(t)
	full := storeToken(t, b)
	resp, err := s.Join(context.Background(), &apiv1.JoinRequest{Token: full, Csr: makeCSR(t, "node-7"), HostId: "node-7"})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.SshHostCert) == 0 || len(resp.SshUserCa) == 0 {
		t.Fatal("join must return ssh_host_cert and ssh_user_ca")
	}
	hostPub, _, _, _, err := ssh.ParseAuthorizedKey(resp.SshHostCert)
	if err != nil {
		t.Fatalf("ssh_host_cert not an authorized key: %v", err)
	}
	cert, ok := hostPub.(*ssh.Certificate)
	if !ok || cert.CertType != ssh.HostCert {
		t.Fatal("ssh_host_cert is not a host certificate")
	}
	caAuth, _ := caObj.SSHHostCAAuthorizedKey()
	caPub, _, _, _, _ := ssh.ParseAuthorizedKey(caAuth)
	checker := &ssh.CertChecker{IsHostAuthority: func(a ssh.PublicKey, _ string) bool {
		return bytes.Equal(a.Marshal(), caPub.Marshal())
	}}
	if err := checker.CheckHostKey("node-7:22", nil, cert); err != nil {
		t.Fatalf("ssh host cert does not chain to the SSH Host CA: %v", err)
	}
}
