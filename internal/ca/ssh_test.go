// internal/ca/ssh_test.go
package ca

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// fakeConnMeta is a minimal ssh.ConnMetadata for driving CertChecker.Authenticate
// in tests. Only User() is consulted by the user-cert validation path.
type fakeConnMeta struct{ user string }

func (f fakeConnMeta) User() string          { return f.user }
func (f fakeConnMeta) SessionID() []byte     { return nil }
func (f fakeConnMeta) ClientVersion() []byte { return nil }
func (f fakeConnMeta) ServerVersion() []byte { return nil }
func (f fakeConnMeta) RemoteAddr() net.Addr  { return nil }
func (f fakeConnMeta) LocalAddr() net.Addr   { return nil }

func openTestCA(t *testing.T) *CA {
	t.Helper()
	c, err := Open(t.TempDir(), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func sshPubOf(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

func TestSignSSHUserValidates(t *testing.T) {
	c := openTestCA(t)
	cert, err := c.SignSSHUser(sshPubOf(t), "spiffe://example.test/user/alice@x", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caAuth, err := c.SSHUserCAAuthorizedKey()
	if err != nil {
		t.Fatal(err)
	}
	caPub, _, _, _, err := ssh.ParseAuthorizedKey(caAuth)
	if err != nil {
		t.Fatal(err)
	}
	checker := &ssh.CertChecker{IsUserAuthority: func(a ssh.PublicKey) bool {
		return bytes.Equal(a.Marshal(), caPub.Marshal())
	}}
	// empty principals ⇒ valid for any login
	if err := checker.CheckCert("anylogin", cert); err != nil {
		t.Fatalf("valid user cert rejected: %v", err)
	}
}

func TestSignSSHHostValidates(t *testing.T) {
	c := openTestCA(t)
	cert, err := c.SignSSHHost(sshPubOf(t), "node-7", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caAuth, _ := c.SSHHostCAAuthorizedKey()
	caPub, _, _, _, _ := ssh.ParseAuthorizedKey(caAuth)
	checker := &ssh.CertChecker{IsHostAuthority: func(a ssh.PublicKey, _ string) bool {
		return bytes.Equal(a.Marshal(), caPub.Marshal())
	}}
	if err := checker.CheckHostKey("node-7:22", nil, cert); err != nil {
		t.Fatalf("valid host cert rejected: %v", err)
	}
}

func TestSSHUserCertWrongCARejected(t *testing.T) {
	c := openTestCA(t)
	cert, _ := c.SignSSHUser(sshPubOf(t), "kid", time.Hour)
	checker := &ssh.CertChecker{IsUserAuthority: func(ssh.PublicKey) bool { return false }}
	// In x/crypto/ssh, the user-authority trust check is enforced by
	// Authenticate; CheckCert only validates the embedded signature and
	// timestamps. A cert whose signing CA is not recognized must be rejected.
	if _, err := checker.Authenticate(fakeConnMeta{user: "x"}, cert); err == nil {
		t.Fatal("cert from an untrusted CA must be rejected")
	}
}

func TestSSHUserCertExpiredRejected(t *testing.T) {
	c := openTestCA(t)
	signer, err := c.sshUserSigner() // in-package access
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &ssh.Certificate{
		Key: sshPubOf(t), CertType: ssh.UserCert, KeyId: "kid",
		ValidAfter: uint64(now.Add(-2 * time.Hour).Unix()), ValidBefore: uint64(now.Add(-time.Hour).Unix()),
	}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	caAuth, _ := c.SSHUserCAAuthorizedKey()
	caPub, _, _, _, _ := ssh.ParseAuthorizedKey(caAuth)
	checker := &ssh.CertChecker{IsUserAuthority: func(a ssh.PublicKey) bool {
		return bytes.Equal(a.Marshal(), caPub.Marshal())
	}}
	if err := checker.CheckCert("x", cert); err == nil {
		t.Fatal("expired cert must be rejected")
	}
}
