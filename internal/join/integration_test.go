// internal/join/integration_test.go
package join_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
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
	"google.golang.org/grpc/credentials"
)

// TestEnrollEndToEnd is the M2b acceptance demo, as code: bootstrap the CA +
// auth server credential, stand up BOTH the mTLS control-plane listener and
// the (unauthenticated-transport, token-authenticated) join listener on real
// TCP sockets, mint a single-use join token the way `ochctl tokens add`
// does, join as a real agent over the pinned join listener, persist the
// resulting identity to disk, and prove that identity authenticates on the
// mTLS listener. Then prove the negatives: a replayed single-use token is
// refused, and a wrong CA pin makes the agent refuse to join at all.
func TestEnrollEndToEnd(t *testing.T) {
	dir := t.TempDir()
	caObj, err := auth.RunBootstrap(auth.Bootstrap{
		CADir: filepath.Join(dir, "ca"), OutDir: filepath.Join(dir, "out"), TrustDomain: "ochyros.acme.example"})
	if err != nil {
		t.Fatal(err)
	}
	be, _ := backend.OpenSQLite("file::memory:?cache=shared")
	defer be.Close()

	// create + store a single-use token (what `ochctl tokens add` does)
	full, name, spec, err := token.Generate([]string{"host"}, time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := be.Apply(context.Background(), backend.Resource{Kind: token.Kind, Name: name, Spec: spec}, 0); err != nil {
		t.Fatal(err)
	}

	sc, err := os.ReadFile(filepath.Join(dir, "out", "server.crt"))
	if err != nil {
		t.Fatal(err)
	}
	sk, err := os.ReadFile(filepath.Join(dir, "out", "server.key"))
	if err != nil {
		t.Fatal(err)
	}

	// mTLS listener (:8444 role)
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

	// join listener (:8443 role)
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

	pin := caPin(t, caObj.TrustBundlePEM())
	idDir := filepath.Join(dir, "agent-identity")

	// AGENT: enroll with only {address, pin, token, host_id}
	id, err := enroll.EnsureIdentity(context.Background(), enroll.Config{
		Address: joinLis.Addr().String(), CAPins: []string{pin}, Token: full, HostID: "n1", IdentityDir: idDir})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if _, err := os.Stat(filepath.Join(idDir, "tls.crt")); err != nil {
		t.Fatal("identity not persisted")
	}

	// PROOF: the new identity authenticates on the mTLS listener
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(id.CABundlePEM)
	conn, err := grpc.NewClient(mtlsLis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{id.TLS}, RootCAs: pool,
		ServerName: "localhost", CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := apiv1.NewResourceServiceClient(conn).List(context.Background(), &apiv1.ListRequest{Kind: token.Kind}); err != nil {
		t.Fatalf("mTLS proof call failed: %v", err)
	}

	// NEGATIVE 1: the single-use token is spent — a fresh join with it fails
	if _, err := enroll.EnsureIdentity(context.Background(), enroll.Config{
		Address: joinLis.Addr().String(), CAPins: []string{pin}, Token: full, HostID: "n2",
		IdentityDir: filepath.Join(dir, "agent2")}); err == nil {
		t.Fatal("replayed single-use token must fail")
	}

	// NEGATIVE 2: a wrong CA pin makes the agent refuse to join
	full2, name2, spec2, err := token.Generate([]string{"host"}, time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := be.Apply(context.Background(), backend.Resource{Kind: token.Kind, Name: name2, Spec: spec2}, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := enroll.EnsureIdentity(context.Background(), enroll.Config{
		Address: joinLis.Addr().String(), CAPins: []string{"sha256:deadbeef"}, Token: full2, HostID: "n3",
		IdentityDir: filepath.Join(dir, "agent3")}); err == nil {
		t.Fatal("wrong CA pin must make the agent refuse to join")
	}
}

// caPin computes the "sha256:"+hex(RawSubjectPublicKeyInfo) pin for the CA
// root cert in caPEM — the same value `ochctl tokens add` prints and an
// agent passes as --ca-pin.
func caPin(t *testing.T, caPEM []byte) string {
	t.Helper()
	der, _ := pemBlk(caPEM)
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// pemBlk decodes the first PEM block in b, returning its DER bytes and the
// remainder of b after that block.
func pemBlk(b []byte) (der []byte, rest []byte) {
	blk, rest := pem.Decode(b)
	if blk == nil {
		return nil, rest
	}
	return blk.Bytes, rest
}
