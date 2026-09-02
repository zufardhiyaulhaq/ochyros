package enroll

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"golang.org/x/crypto/ssh"
)

func TestSSHHostSignerAndUserCA(t *testing.T) {
	c, _ := ca.Open(t.TempDir(), "example.test")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	hostCert, _ := c.SignSSHHost(sshPub, "node-7", time.Hour)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	userCA, _ := c.SSHUserCAAuthorizedKey()
	id := &Identity{KeyPEM: keyPEM, SSHHostCert: ssh.MarshalAuthorizedKey(hostCert), SSHUserCA: userCA}

	if _, err := SSHHostSigner(id); err != nil {
		t.Fatalf("SSHHostSigner: %v", err)
	}
	if _, err := SSHUserCA(id); err != nil {
		t.Fatalf("SSHUserCA: %v", err)
	}
}
