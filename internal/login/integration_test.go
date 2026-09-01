// internal/login/integration_test.go
package login

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/zufardhiyaulhaq/ochyros/internal/auth"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func TestLoginThenMTLSProof(t *testing.T) {
	idp := newMockIdP(t, map[string]any{"email": "eve@example.com", "groups": []any{"eng"}})

	caDir, bootOut := t.TempDir(), t.TempDir()
	caObj, err := auth.RunBootstrap(auth.Bootstrap{CADir: caDir, OutDir: bootOut, TrustDomain: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	be := testBackend(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ls := httptest.NewServer(NewServer(ctx, be, caObj).Handler())
	defer ls.Close()
	applyConnector(t, be, "default", engConnector(idp.server.URL, ls.URL+"/login/callback"))

	serverCert, err := os.ReadFile(filepath.Join(bootOut, "server.crt"))
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := os.ReadFile(filepath.Join(bootOut, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := auth.ServerTLS(caObj, serverCert, serverKey)
	if err != nil {
		t.Fatal(err)
	}
	authSrv := auth.New(be, caObj, tlsCfg)
	mtlsLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = authSrv.Serve(mtlsLis) }()
	defer authSrv.Stop()

	dir := t.TempDir()
	id, err := RunLogin(ctx, LoginConfig{WebAddress: ls.URL, IdentityDir: dir},
		func(u string) error { go func() { _, _ = http.Get(u) }(); return nil })
	if err != nil {
		t.Fatalf("login: %v", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(id.CABundlePEM) {
		t.Fatal("no CA bundle")
	}
	tc := &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{id.TLS}, RootCAs: pool,
		ServerName: "localhost", CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
	conn, err := grpc.NewClient(mtlsLis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(tc)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := apiv1.NewResourceServiceClient(conn).List(ctx, &apiv1.ListRequest{Kind: Kind}); err != nil {
		t.Fatalf("mTLS proof with the login-issued user cert failed: %v", err)
	}
}
