// internal/auth/server_test.go
package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// mustLeaf parses the first PEM block (the leaf certificate) out of a
// cert-chain file (leaf + intermediate, as written by bootstrap).
func mustLeaf(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	blk, _ := pem.Decode(certPEM)
	if blk == nil {
		t.Fatal("no PEM block found")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// mustServerTLS loads server.crt/server.key from outDir and builds the
// server-side TLS config via ServerTLS.
func mustServerTLS(t *testing.T, caObj *ca.CA, outDir string) *tls.Config {
	t.Helper()
	certPEM, err := os.ReadFile(filepath.Join(outDir, "server.crt"))
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(outDir, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	tc, err := ServerTLS(caObj, certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return tc
}

// mustDial loads the admin credential from outDir and dials addr with mTLS,
// trusting the CA's trust bundle and verifying the server's "localhost" DNS SAN.
func mustDial(t *testing.T, addr string, caObj *ca.CA, outDir string) *grpc.ClientConn {
	t.Helper()
	certPEM, err := os.ReadFile(filepath.Join(outDir, "admin.crt"))
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(outDir, "admin.key"))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	for _, c := range caObj.TrustBundle() {
		pool.AddCert(c)
	}
	tc := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert},
		RootCAs:          pool,
		ServerName:       "localhost",
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(tc)))
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func TestBootstrapMintsVerifiableAdminCert(t *testing.T) {
	dir := t.TempDir()
	caObj, err := RunBootstrap(Bootstrap{
		CADir: filepath.Join(dir, "ca"), OutDir: filepath.Join(dir, "out"),
		TrustDomain: "ochyros.acme.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	// admin cert exists and carries spiffe://.../user/admin
	adminPEM, _ := os.ReadFile(filepath.Join(dir, "out", "admin.crt"))
	leaf := mustLeaf(t, adminPEM)
	if len(leaf.URIs) != 1 {
		t.Fatal("admin cert missing SPIFFE SAN")
	}
	id, err := identity.ParseSpiffeID(leaf.URIs[0])
	if err != nil || id.Kind != "user" || id.ID != "admin" {
		t.Fatalf("unexpected admin identity: %+v %v", id, err)
	}
	_ = caObj

	// re-running bootstrap must NOT change the CA (idempotent)
	caObj2, err := RunBootstrap(Bootstrap{
		CADir: filepath.Join(dir, "ca"), OutDir: filepath.Join(dir, "out"),
		TrustDomain: "ochyros.acme.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(caObj.TrustBundlePEM()) != string(caObj2.TrustBundlePEM()) {
		t.Fatal("bootstrap must be idempotent")
	}

	// the admin cert on disk must also be untouched by the second run
	adminPEM2, _ := os.ReadFile(filepath.Join(dir, "out", "admin.crt"))
	if string(adminPEM) != string(adminPEM2) {
		t.Fatal("bootstrap must not re-mint the admin cert")
	}
}

func TestApplyAndWatchOverMTLS(t *testing.T) {
	dir := t.TempDir()
	caObj, err := RunBootstrap(Bootstrap{
		CADir: filepath.Join(dir, "ca"), OutDir: filepath.Join(dir, "out"),
		TrustDomain: "ochyros.acme.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	be, _ := backend.OpenSQLite("file::memory:?cache=shared")
	defer be.Close()

	serverTLS := mustServerTLS(t, caObj, filepath.Join(dir, "out"))
	srv := New(be, caObj, serverTLS)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(lis)
	defer srv.Stop()

	conn := mustDial(t, lis.Addr().String(), caObj, filepath.Join(dir, "out"))
	defer conn.Close()
	rc := apiv1.NewResourceServiceClient(conn)
	wc := apiv1.NewWatchServiceClient(conn)

	// watch, then apply, then assert the change arrives over the wire
	ws, err := wc.Watch(context.Background(), &apiv1.WatchRequest{Kinds: []string{"role"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ws.Header(); err != nil { // block until the server has subscribed (cursor fixed)
		t.Fatal(err)
	}
	if _, err := rc.Apply(context.Background(), &apiv1.ApplyRequest{
		Resource: &apiv1.Resource{Kind: "role", Name: "dev", Spec: []byte("a")}}); err != nil {
		t.Fatal(err)
	}
	ev, err := ws.Recv()
	if err != nil || ev.Change.Name != "dev" || string(ev.Change.Value) != "a" {
		t.Fatalf("watch over mTLS failed: %+v err=%v", ev, err)
	}
}

// TestUnauthenticatedClientRejected verifies the server REQUIRES a client
// certificate that chains to the trust bundle: a client presenting no
// certificate at all must be rejected by the mTLS handshake.
func TestUnauthenticatedClientRejected(t *testing.T) {
	dir := t.TempDir()
	caObj, err := RunBootstrap(Bootstrap{
		CADir: filepath.Join(dir, "ca"), OutDir: filepath.Join(dir, "out"),
		TrustDomain: "ochyros.acme.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	be, _ := backend.OpenSQLite("file::memory:?cache=shared")
	defer be.Close()

	serverTLS := mustServerTLS(t, caObj, filepath.Join(dir, "out"))
	srv := New(be, caObj, serverTLS)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(lis)
	defer srv.Stop()

	pool := x509.NewCertPool()
	for _, c := range caObj.TrustBundle() {
		pool.AddCert(c)
	}
	// no client certificate presented
	tc := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		RootCAs:          pool,
		ServerName:       "localhost",
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(tc)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	rc := apiv1.NewResourceServiceClient(conn)
	if _, err := rc.List(context.Background(), &apiv1.ListRequest{Kind: "role"}); err == nil {
		t.Fatal("expected mTLS handshake to fail for a client with no certificate")
	}
}
