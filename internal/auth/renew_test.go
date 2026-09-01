// internal/auth/renew_test.go
package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"strings"
	"testing"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/gen"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

const td = "ochyros.acme.example"

// pemFirst returns the DER bytes of the first PEM block in b.
func pemFirst(b []byte) ([]byte, []byte) {
	blk, _ := pem.Decode(b)
	return blk.Bytes, nil
}

func renewFixtures(t *testing.T) (*renewSvc, backend.Backend, *ca.CA) {
	t.Helper()
	caObj, err := ca.Open(t.TempDir(), td)
	if err != nil {
		t.Fatal(err)
	}
	b, err := backend.OpenSQLite("file::memory:?cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return &renewSvc{b: b, ca: caObj}, b, caObj
}

// mintRenewLeaf issues a host (or user) cert at generation g and returns the parsed leaf.
func mintRenewLeaf(t *testing.T, caObj *ca.CA, kind, id string, g int64) *x509.Certificate {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sid := identity.SpiffeID{TrustDomain: td, Kind: kind, ID: id}
	var b *ca.Bundle
	var err error
	if kind == "user" {
		b, err = caObj.SignUser(ca.UserCertRequest{PublicKey: pub, ID: sid, Generation: g})
	} else {
		b, err = caObj.SignHost(ca.HostCertRequest{PublicKey: pub, ID: sid, Generation: g})
	}
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pemFirst(b.CertPEM)
	c, err := x509.ParseCertificate(blk)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func peerCtx(leaf *x509.Certificate) context.Context {
	return peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{
		State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf}}}}})
}

func makeCSR(t *testing.T, cn string) []byte {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}, priv)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestRenewIssuesNextGeneration(t *testing.T) {
	s, b, caObj := renewFixtures(t)
	sid := identity.SpiffeID{TrustDomain: td, Kind: "host", ID: "n1"}
	if err := gen.Reset(context.Background(), b, sid.String()); err != nil {
		t.Fatal(err)
	}
	leaf := mintRenewLeaf(t, caObj, "host", "n1", 0)
	resp, err := s.Renew(peerCtx(leaf), &apiv1.RenewRequest{Csr: makeCSR(t, "n1")})
	if err != nil {
		t.Fatal(err)
	}
	newBlk, _ := pemFirst(resp.CertPem)
	newLeaf, _ := x509.ParseCertificate(newBlk)
	if g, ok := ca.GenerationFromCert(newLeaf); !ok || g != 1 {
		t.Fatalf("renewed cert generation = %d ok=%v, want 1", g, ok)
	}
	if len(newLeaf.URIs) != 1 || newLeaf.URIs[0].String() != sid.String() {
		t.Fatalf("renewed SPIFFE ID changed: %v", newLeaf.URIs)
	}
}

func TestRenewReplayRejected(t *testing.T) {
	s, b, caObj := renewFixtures(t)
	sid := identity.SpiffeID{TrustDomain: td, Kind: "host", ID: "n1"}
	gen.Reset(context.Background(), b, sid.String())
	leaf0 := mintRenewLeaf(t, caObj, "host", "n1", 0)
	if _, err := s.Renew(peerCtx(leaf0), &apiv1.RenewRequest{Csr: makeCSR(t, "n1")}); err != nil {
		t.Fatal(err) // 0→1, record=1
	}
	// the SAME gen-0 cert renewing again → replay (presented 0 < stored 1)
	_, err := s.Renew(peerCtx(leaf0), &apiv1.RenewRequest{Csr: makeCSR(t, "n1")})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("replay must be PermissionDenied, got %v", err)
	}
}

func TestRenewRejectsUser(t *testing.T) {
	s, _, caObj := renewFixtures(t)
	leaf := mintRenewLeaf(t, caObj, "user", "alice", 0)
	_, err := s.Renew(peerCtx(leaf), &apiv1.RenewRequest{Csr: makeCSR(t, "alice")})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("user caller must be PermissionDenied, got %v", err)
	}
}

func TestRenewBadCSR(t *testing.T) {
	s, b, caObj := renewFixtures(t)
	sid := identity.SpiffeID{TrustDomain: td, Kind: "host", ID: "n1"}
	gen.Reset(context.Background(), b, sid.String())
	leaf := mintRenewLeaf(t, caObj, "host", "n1", 0)
	csr := makeCSR(t, "n1")
	csr[len(csr)-1] ^= 0xff
	_, err := s.Renew(peerCtx(leaf), &apiv1.RenewRequest{Csr: csr})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("bad CSR must be InvalidArgument, got %v", err)
	}
	// AND the generation must NOT have advanced (bad CSR is rejected before the bump)
	if n, err := gen.Bump(context.Background(), b, sid.String(), 0); err != nil || n != 1 {
		t.Fatalf("counter advanced by a bad CSR: bump→%d %v (want 1)", n, err)
	}
}

// TestRenewDenialMessageParity pins the "no oracle about which check failed"
// invariant: a REPLAY denial and an ANOMALY denial must be indistinguishable to
// the caller — same gRPC code AND byte-identical grpc-message. Otherwise a
// stale-cert caller could read the trailer to learn whether it was flagged as a
// replay vs anomalous.
func TestRenewDenialMessageParity(t *testing.T) {
	// Replay: advance the record to 1 (0→1), then renew again with the same
	// gen-0 cert → presented 0 < stored 1 → ErrReplay.
	sr, br, caObjR := renewFixtures(t)
	sidR := identity.SpiffeID{TrustDomain: td, Kind: "host", ID: "n1"}
	gen.Reset(context.Background(), br, sidR.String())
	leaf0 := mintRenewLeaf(t, caObjR, "host", "n1", 0)
	if _, err := sr.Renew(peerCtx(leaf0), &apiv1.RenewRequest{Csr: makeCSR(t, "n1")}); err != nil {
		t.Fatal(err)
	}
	errReplay := func() error {
		_, err := sr.Renew(peerCtx(leaf0), &apiv1.RenewRequest{Csr: makeCSR(t, "n1")})
		return err
	}()

	// Anomaly: record at 0, present a gen-5 cert → presented 5 > stored 0 → ErrAnomaly.
	sa, ba, caObjA := renewFixtures(t)
	sidA := identity.SpiffeID{TrustDomain: td, Kind: "host", ID: "n2"}
	gen.Reset(context.Background(), ba, sidA.String())
	leaf5 := mintRenewLeaf(t, caObjA, "host", "n2", 5)
	errAnomaly := func() error {
		_, err := sa.Renew(peerCtx(leaf5), &apiv1.RenewRequest{Csr: makeCSR(t, "n2")})
		return err
	}()

	if status.Code(errReplay) != codes.PermissionDenied {
		t.Fatalf("replay must be PermissionDenied, got %v", errReplay)
	}
	if status.Code(errAnomaly) != codes.PermissionDenied {
		t.Fatalf("anomaly must be PermissionDenied, got %v", errAnomaly)
	}
	mReplay := status.Convert(errReplay).Message()
	mAnomaly := status.Convert(errAnomaly).Message()
	if mReplay != mAnomaly {
		t.Fatalf("denial oracle: replay message %q != anomaly message %q", mReplay, mAnomaly)
	}
	if strings.Contains(mReplay, "replay") {
		t.Fatalf("client-facing denial message must not reveal 'replay': %q", mReplay)
	}
}
