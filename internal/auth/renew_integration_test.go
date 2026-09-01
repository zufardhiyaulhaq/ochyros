// internal/auth/renew_integration_test.go
package auth_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/zufardhiyaulhaq/ochyros/internal/auth"
	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
	"github.com/zufardhiyaulhaq/ochyros/internal/enroll"
	"github.com/zufardhiyaulhaq/ochyros/internal/join"
	"github.com/zufardhiyaulhaq/ochyros/internal/token"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

// TestRenewEndToEnd is the M2c acceptance demo, as code. It bootstraps the CA +
// server credential, stands up both listeners on real sockets (the mTLS control
// plane — which now also serves RenewService — and the token-authenticated join
// listener), enrolls a fresh agent (creating its generation record at 0), then
// renews twice (0→1, save a copy of the gen-1 identity, 1→2). It proves the
// current gen-2 identity still authenticates an mTLS ResourceService.List call,
// then proves the negative: the SAVED gen-1 identity replaying a Renew now
// (stored generation = 2) is refused with codes.PermissionDenied — a snapshot
// restore / stale cert cannot rewind the counter.
func TestRenewEndToEnd(t *testing.T) {
	dir := t.TempDir()
	caObj, err := auth.RunBootstrap(auth.Bootstrap{
		CADir: filepath.Join(dir, "ca"), OutDir: filepath.Join(dir, "out"), TrustDomain: "ochyros.acme.example"})
	if err != nil {
		t.Fatal(err)
	}
	be, err := backend.OpenSQLite("file::memory:?cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	sc, err := os.ReadFile(filepath.Join(dir, "out", "server.crt"))
	if err != nil {
		t.Fatal(err)
	}
	sk, err := os.ReadFile(filepath.Join(dir, "out", "server.key"))
	if err != nil {
		t.Fatal(err)
	}

	// mTLS control-plane listener (also serves RenewService)
	mtlsTLS, err := auth.ServerTLS(caObj, sc, sk)
	if err != nil {
		t.Fatal(err)
	}
	mtlsSrv := auth.New(be, caObj, mtlsTLS)
	mtlsLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go mtlsSrv.Serve(mtlsLis)
	defer mtlsSrv.GracefulStop()

	// join listener
	joinTLS, err := join.ServerTLS(caObj, sc, sk)
	if err != nil {
		t.Fatal(err)
	}
	joinSrv := join.New(be, caObj, joinTLS)
	joinLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go joinSrv.Serve(joinLis)
	defer joinSrv.GracefulStop()

	// enroll (creates the generation record = 0, identity = gen-0 cert)
	full, name, spec, err := token.Generate([]string{"host"}, time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := be.Apply(context.Background(), backend.Resource{Kind: token.Kind, Name: name, Spec: spec}, 0); err != nil {
		t.Fatal(err)
	}
	pin := caPin(t, caObj.TrustBundlePEM())
	idDir := filepath.Join(dir, "agent")
	if _, err := enroll.EnsureIdentity(context.Background(), enroll.Config{
		Address: joinLis.Addr().String(), CAPins: []string{pin}, Token: full, HostID: "n1", IdentityDir: idDir}); err != nil {
		t.Fatalf("enroll: %v", err)
	}

	renewCfg := enroll.RenewConfig{IdentityDir: idDir, AuthAddress: mtlsLis.Addr().String()}

	// renew 0→1, then save a copy of the gen-1 identity, then renew 1→2
	if g, err := enroll.RenewOnce(context.Background(), renewCfg); err != nil || g != 1 {
		t.Fatalf("first renew → %d %v, want 1", g, err)
	}
	saved := filepath.Join(dir, "agent-gen1")
	copyDir(t, idDir, saved)
	if g, err := enroll.RenewOnce(context.Background(), renewCfg); err != nil || g != 2 {
		t.Fatalf("second renew → %d %v, want 2", g, err)
	}

	// the current (gen-2) identity still authenticates an mTLS ResourceService call
	cur, err := enroll.LoadIdentity(idDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := listWith(mtlsLis.Addr().String(), cur); err != nil {
		t.Fatalf("gen-2 identity rejected by mTLS: %v", err)
	}

	// REPLAY: the saved gen-1 identity renewing now (stored generation = 2) must be rejected
	old, err := enroll.LoadIdentity(saved)
	if err != nil {
		t.Fatal(err)
	}
	err = renewWith(mtlsLis.Addr().String(), old)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("replayed gen-1 renew must be PermissionDenied, got %v", err)
	}
}

// caPin computes the "sha256:"+hex(RawSubjectPublicKeyInfo) pin for the CA root
// cert in caPEM — the same value `ochctl tokens add` prints and an agent passes
// as --ca-pin. Re-declared here (auth_test) alongside the M2b join-package copy.
func caPin(t *testing.T, caPEM []byte) string {
	t.Helper()
	blk, _ := pem.Decode(caPEM)
	if blk == nil {
		t.Fatal("caPin: no PEM block")
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// copyDir copies the three identity files (tls.crt/tls.key/ca.crt) from src to
// dst, so the gen-1 identity can be replayed after the on-disk one advances.
func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	if err := os.MkdirAll(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"tls.crt", "tls.key", "ca.crt"} {
		b, err := os.ReadFile(filepath.Join(src, f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// listWith dials the mTLS listener with id and makes a ResourceService.List
// call — the acceptance proof that the identity authenticates.
func listWith(addr string, id *enroll.Identity) (*apiv1.ListResponse, error) {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(id.CABundlePEM)
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{id.TLS}, RootCAs: pool,
		ServerName: "localhost", CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return apiv1.NewResourceServiceClient(conn).List(context.Background(), &apiv1.ListRequest{Kind: token.Kind})
}

// renewWith dials the mTLS listener with id and calls RenewService.Renew,
// presenting a throwaway ed25519 CSR. It returns the RPC error so the caller can
// assert the replay is refused.
func renewWith(addr string, id *enroll.Identity) error {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(id.CABundlePEM)
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{id.TLS}, RootCAs: pool,
		ServerName: "localhost", CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})))
	if err != nil {
		return err
	}
	defer conn.Close()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: "replay"}}, priv)
	if err != nil {
		return err
	}
	_, err = apiv1.NewRenewServiceClient(conn).Renew(context.Background(), &apiv1.RenewRequest{Csr: csrDER})
	return err
}
