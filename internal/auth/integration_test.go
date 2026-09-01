// internal/auth/integration_test.go
package auth_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/zufardhiyaulhaq/ochyros/internal/auth"
	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// TestControlPlaneEndToEnd is the M2a acceptance demo, as code: bootstrap the
// CA + operator credential, stand up the mTLS control-plane server on a real
// TCP listener, dial it as a real gRPC client with the minted admin cert, and
// prove apply/get/watch round-trip — including that a watch which resumes
// from an earlier revision (after dropping its stream mid-flight) still
// receives, gap-free, the change that was made while nobody was watching.
func TestControlPlaneEndToEnd(t *testing.T) {
	dir := t.TempDir()
	caObj, err := auth.RunBootstrap(auth.Bootstrap{
		CADir: filepath.Join(dir, "ca"), OutDir: filepath.Join(dir, "out"), TrustDomain: "ochyros.acme.example"})
	if err != nil {
		t.Fatal(err)
	}
	be, _ := backend.OpenSQLite("file::memory:?cache=shared")
	defer be.Close()

	sc, _ := os.ReadFile(filepath.Join(dir, "out", "server.crt"))
	sk, _ := os.ReadFile(filepath.Join(dir, "out", "server.key"))
	serverTLS, _ := auth.ServerTLS(caObj, sc, sk)
	srv := auth.New(be, caObj, serverTLS)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(lis)
	defer srv.GracefulStop()

	conn := dialClient(t, lis.Addr().String(), filepath.Join(dir, "out"))
	defer conn.Close()
	rc := apiv1.NewResourceServiceClient(conn)
	wc := apiv1.NewWatchServiceClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Watch (since=0) must start BEFORE "a" is applied: the server only
	// streams the live channel (the WatchService handler discards the
	// initial snapshot slice — see server.go's watchSvc.Watch), and
	// backend.Watch's since=0 path snapshots "current state as of now" as
	// its cursor. So a watch opened AFTER "a" already committed would treat
	// "a" as already-known and never emit it. Opening the watch here is
	// what makes the "a" apply arrive as a live event; waiting on
	// ws.Header() below blocks until the server has actually subscribed to
	// the backend (fixing the cursor), so the ordering is deterministic
	// rather than a race the client usually wins.
	wctx, wcancel := context.WithCancel(ctx)
	ws, err := wc.Watch(wctx, &apiv1.WatchRequest{Kinds: []string{"role"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ws.Header(); err != nil { // block until the server has subscribed (cursor fixed)
		t.Fatal(err)
	}

	// apply → get
	if _, err := rc.Apply(ctx, &apiv1.ApplyRequest{Resource: &apiv1.Resource{Kind: "role", Name: "a", Spec: []byte("1")}}); err != nil {
		t.Fatal(err)
	}
	got, err := rc.Get(ctx, &apiv1.GetRequest{Kind: "role", Name: "a"})
	if err != nil || string(got.Resource.Spec) != "1" {
		t.Fatalf("get: %+v %v", got, err)
	}
	firstRev := got.Resource.Revision

	// the watch (started before "a" was applied) must deliver "a" live, then
	// gets dropped — simulating a client that disconnects
	ev, err := ws.Recv()
	if err != nil || ev.Change.Name != "a" || ev.Change.Revision != firstRev {
		t.Fatalf("initial watch recv: %+v %v", ev, err)
	}
	wcancel()

	// mutate during the gap
	r2, err := rc.Apply(ctx, &apiv1.ApplyRequest{Resource: &apiv1.Resource{Kind: "role", Name: "b", Spec: []byte("2")}})
	if err != nil {
		t.Fatal(err)
	}

	// resume since firstRev → must deliver the missed "b"
	ws2, err := wc.Watch(ctx, &apiv1.WatchRequest{Kinds: []string{"role"}, SinceRevision: firstRev})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan *apiv1.WatchEvent, 1)
	go func() { ev, _ := ws2.Recv(); done <- ev }()
	select {
	case ev := <-done:
		if ev == nil || ev.Change.Name != "b" || ev.Change.Revision != r2.Resource.Revision {
			t.Fatalf("resume did not deliver missed change: %+v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("resume timed out — gap not delivered")
	}
}

func dialClient(t *testing.T, addr, credDir string) *grpc.ClientConn {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(filepath.Join(credDir, "admin.crt"), filepath.Join(credDir, "admin.key"))
	if err != nil {
		t.Fatal(err)
	}
	caPEM, _ := os.ReadFile(filepath.Join(credDir, "ca.crt"))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	tc := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		RootCAs: pool, ServerName: "localhost", CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(tc)))
	if err != nil {
		t.Fatal(err)
	}
	return conn
}
