// internal/sshsrv/server_test.go
package sshsrv

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"net"
	"os"
	"os/user"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/crypto/ssh"

	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/hostid"
	"github.com/zufardhiyaulhaq/ochyros/internal/telemetry"
)

func testCA(t *testing.T) *ca.CA {
	t.Helper()
	c, err := ca.Open(t.TempDir(), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func userCAPub(t *testing.T, c *ca.CA) ssh.PublicKey {
	t.Helper()
	b, _ := c.SSHUserCAAuthorizedKey()
	pub, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func hostSigner(t *testing.T, c *ca.CA) ssh.Signer {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	cert, err := c.SignSSHHost(sshPub, "node-7", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := ssh.NewSignerFromKey(priv)
	cs, err := ssh.NewCertSigner(cert, raw)
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

// userCertSigner returns an ssh.Signer presenting a user cert signed by c's SSH User CA.
func userCertSigner(t *testing.T, c *ca.CA) ssh.Signer {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	cert, err := c.SignSSHUser(sshPub, "spiffe://example.test/user/tester", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := ssh.NewSignerFromKey(priv)
	cs, err := ssh.NewCertSigner(cert, raw)
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

// socketPair returns a connected pair of loopback TCP sockets. A real socketpair (not
// net.Pipe) is required: net.Pipe is unbuffered, so the SSH version exchange — each side
// writes its banner in full before reading the peer's — deadlocks over it. x/crypto's own
// handshake tests use a loopback pair for the same reason.
func socketPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		ch <- c
	}()
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return c1, <-ch
}

// dialServer runs the server on one end of a socket pair and returns a connected ssh client.
func dialServer(t *testing.T, srv *Server, auth ssh.AuthMethod, login string) (*ssh.Client, error) {
	t.Helper()
	c1, c2 := socketPair(t)
	go srv.Serve(c2, "sess-1")
	cfg := &ssh.ClientConfig{
		User: login, Auth: []ssh.AuthMethod{auth},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	}
	conn, chans, reqs, err := ssh.NewClientConn(c1, "node-7", cfg)
	if err != nil {
		return nil, err
	}
	return ssh.NewClient(conn, chans, reqs), nil
}

func newTestServer(t *testing.T, c *ca.CA, allowEnv []string) *Server {
	return New(Config{UserCA: userCAPub(t, c), HostSigner: hostSigner(t, c), AllowEnv: allowEnv, NodeID: "node-7"})
}

func TestExecEchoExitZero(t *testing.T) {
	c := testCA(t)
	cu, _ := user.Current() // login must resolve on this host (require mode)
	cl, err := dialServer(t, newTestServer(t, c, nil), ssh.PublicKeys(userCertSigner(t, c)), cu.Username)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer cl.Close()
	sess, _ := cl.NewSession()
	defer sess.Close()
	out, err := sess.Output("echo hi")
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if !strings.Contains(string(out), "hi") {
		t.Fatalf("output=%q", out)
	}
}

// eventually polls f until it reports want or the deadline passes; returns the last value.
func eventually(f func() float64, want float64) float64 {
	deadline := time.Now().Add(2 * time.Second)
	var got float64
	for {
		got = f()
		if got == want || time.Now().After(deadline) {
			return got
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSSHSessionMetrics(t *testing.T) {
	c := testCA(t)
	m := telemetry.NewMetrics(prometheus.NewRegistry())
	srv := New(Config{
		UserCA:     userCAPub(t, c),
		HostSigner: hostSigner(t, c),
		NodeID:     "node-7",
		Metrics:    m,
	})

	// ok: a resolvable OS login runs an exec session to completion.
	cu, _ := user.Current()
	cl, err := dialServer(t, srv, ssh.PublicKeys(userCertSigner(t, c)), cu.Username)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	sess, _ := cl.NewSession()
	if _, err := sess.Output("echo hi"); err != nil {
		t.Fatalf("exec: %v", err)
	}
	sess.Close()
	cl.Close()
	if got := eventually(func() float64 {
		return testutil.ToFloat64(m.SSHSessions.WithLabelValues("ok"))
	}, 1); got != 1 {
		t.Fatalf("ssh_sessions_total{result=ok} = %v, want 1", got)
	}

	// denied: a non-existent OS login handshakes (empty cert principals) but
	// hostid.Resolve denies it before any session starts.
	cl2, err := dialServer(t, srv, ssh.PublicKeys(userCertSigner(t, c)), "ochyros_nouser_zzz")
	if err != nil {
		t.Fatalf("dial (denied login): %v", err)
	}
	sess2, _ := cl2.NewSession()
	_, _ = sess2.Output("echo hi") // exits non-zero: access denied
	sess2.Close()
	cl2.Close()
	if got := eventually(func() float64 {
		return testutil.ToFloat64(m.SSHSessions.WithLabelValues("denied"))
	}, 1); got != 1 {
		t.Fatalf("ssh_sessions_total{result=denied} = %v, want 1", got)
	}
}

func TestNonCertKeyRejected(t *testing.T) {
	c := testCA(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	raw, _ := ssh.NewSignerFromKey(priv) // a bare key, not a cert
	cu, _ := user.Current()
	if _, err := dialServer(t, newTestServer(t, c, nil), ssh.PublicKeys(raw), cu.Username); err == nil {
		t.Fatal("a non-certificate key must be rejected")
	}
}

func TestWrongCACertRejected(t *testing.T) {
	c := testCA(t)
	other := testCA(t) // a different CA
	cu, _ := user.Current()
	if _, err := dialServer(t, newTestServer(t, c, nil), ssh.PublicKeys(userCertSigner(t, other)), cu.Username); err == nil {
		t.Fatal("a cert from an untrusted CA must be rejected")
	}
}

func TestNonSessionChannelRejected(t *testing.T) {
	c := testCA(t)
	cu, _ := user.Current()
	cl, err := dialServer(t, newTestServer(t, c, nil), ssh.PublicKeys(userCertSigner(t, c)), cu.Username)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if _, _, err := cl.OpenChannel("direct-tcpip", nil); err == nil {
		t.Fatal("non-session channel must be rejected")
	}
}

type denyLauncher struct{ de *hostid.DenyError }

func (d denyLauncher) Launch(u *hostid.User, s hostid.SessionSpec, allowEnv []string, out io.Writer) (*os.File, func() (int, error), func(cols, rows uint16) error, error) {
	return nil, nil, nil, d.de
}

func TestSSHSessionPAMDeny(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(old)

	c := testCA(t)
	srv := New(Config{
		UserCA: userCAPub(t, c), HostSigner: hostSigner(t, c), NodeID: "node-7",
		Launcher: denyLauncher{de: &hostid.DenyError{Stage: "acct_mgmt", Reason: "expired", Code: 13}},
	})
	cu, _ := user.Current() // resolves; deny happens at Launch
	cl, err := dialServer(t, srv, ssh.PublicKeys(userCertSigner(t, c)), cu.Username)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer cl.Close()
	sess, _ := cl.NewSession()
	defer sess.Close()
	out, err := sess.Output("echo hi")
	if err == nil {
		t.Fatal("PAM deny must fail the exec (non-zero exit)")
	}
	if strings.Contains(string(out), "hi") {
		t.Fatal("no shell output on deny")
	}
	if !strings.Contains(buf.String(), "session.denied") || !strings.Contains(buf.String(), "acct_mgmt") {
		t.Fatalf("missing session.denied audit: %s", buf.String())
	}
}

func TestEnvAllowlist(t *testing.T) {
	c := testCA(t)
	cu, _ := user.Current()
	cl, err := dialServer(t, newTestServer(t, c, []string{"LANG"}), ssh.PublicKeys(userCertSigner(t, c)), cu.Username)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	sess, _ := cl.NewSession()
	defer sess.Close()
	_ = sess.Setenv("FOO", "bar") // not in the allowlist → must be dropped
	out, _ := sess.Output("echo x${FOO}x")
	if strings.Contains(string(out), "xbarx") {
		t.Fatalf("disallowed env leaked: %q", out)
	}
}
