// internal/enroll/enroll.go
package enroll

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"time"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

type Config struct {
	Address     string
	CAPins      []string
	Token       string
	HostID      string
	IdentityDir string
}

type Identity struct {
	CertPEM, KeyPEM, CABundlePEM []byte
	SSHHostCert, SSHUserCA       []byte
	TLS                          tls.Certificate
}

// generateCSR makes an Ed25519 key and a self-signed PKCS#10 CSR (proof of possession).
func generateCSR(hostID string) (csrDER, keyPEM []byte, err error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csrDER, err = x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: hostID}}, priv)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	return csrDER, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

func WriteIdentity(dir string, certPEM, keyPEM, caPEM, sshHostCert, sshUserCA []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "tls.crt"), certPEM, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "tls.key"), keyPEM, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), caPEM, 0o644); err != nil {
		return err
	}
	if len(sshHostCert) > 0 {
		if err := os.WriteFile(filepath.Join(dir, "ssh_host_cert.pub"), sshHostCert, 0o644); err != nil {
			return err
		}
	}
	if len(sshUserCA) > 0 {
		if err := os.WriteFile(filepath.Join(dir, "ssh_user_ca.pub"), sshUserCA, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func LoadIdentity(dir string) (*Identity, error) {
	recoverIdentity(dir)
	certPEM, err := os.ReadFile(filepath.Join(dir, "tls.crt"))
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, "tls.key"))
	if err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return nil, err
	}
	tc, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	sshHostCert, err := os.ReadFile(filepath.Join(dir, "ssh_host_cert.pub"))
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	sshUserCA, err := os.ReadFile(filepath.Join(dir, "ssh_user_ca.pub"))
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return &Identity{
		CertPEM: certPEM, KeyPEM: keyPEM, CABundlePEM: caPEM,
		SSHHostCert: sshHostCert, SSHUserCA: sshUserCA, TLS: tc,
	}, nil
}

// EnsureIdentity loads the persisted identity, or joins to obtain one.
func EnsureIdentity(ctx context.Context, cfg Config) (*Identity, error) {
	if _, err := os.Stat(filepath.Join(cfg.IdentityDir, "tls.crt")); err == nil {
		return LoadIdentity(cfg.IdentityDir)
	}
	csrDER, keyPEM, err := generateCSR(cfg.HostID)
	if err != nil {
		return nil, err
	}
	tc := &tls.Config{
		MinVersion:            tls.VersionTLS13,
		InsecureSkipVerify:    true, // default verification off; verifyPinned below is the check
		VerifyPeerCertificate: verifyPinned(cfg.CAPins),
		ServerName:            "localhost",
		CurvePreferences:      []tls.CurveID{tls.X25519MLKEM768},
	}
	conn, err := grpc.NewClient(cfg.Address, grpc.WithTransportCredentials(credentials.NewTLS(tc)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	resp, err := apiv1.NewJoinServiceClient(conn).Join(ctx, &apiv1.JoinRequest{
		Token: cfg.Token, Csr: csrDER, HostId: cfg.HostID})
	if err != nil {
		return nil, err
	}
	certChain := append(append([]byte{}, resp.CertPem...), resp.ChainPem...)
	if err := WriteIdentity(cfg.IdentityDir, certChain, keyPEM, resp.CaBundlePem, resp.SshHostCert, resp.SshUserCa); err != nil {
		return nil, err
	}
	return LoadIdentity(cfg.IdentityDir)
}

// recoverIdentity completes an interrupted ReplaceIdentity swap (crash between the
// two renames leaves dir absent but a complete identity in dir.new or dir.old).
func recoverIdentity(dir string) {
	if _, err := os.Stat(dir); err == nil {
		return
	}
	if _, err := os.Stat(dir + ".new"); err == nil {
		_ = os.Rename(dir+".new", dir)
		_ = os.RemoveAll(dir + ".old") // sweep the stale backup left by the interrupted swap
		return
	}
	if _, err := os.Stat(dir + ".old"); err == nil {
		_ = os.Rename(dir+".old", dir)
	}
}

// ReplaceIdentity persists a new identity crash-safely: it refuses an unloadable
// pair, stages the full identity in dir.new, verifies it, then swaps it into place
// (dir→dir.old, dir.new→dir, remove backup). The previous identity stays loadable
// on any failure.
func ReplaceIdentity(dir string, certPEM, keyPEM, caPEM, sshHostCert, sshUserCA []byte) error {
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return fmt.Errorf("enroll: refusing to persist unloadable identity: %w", err)
	}
	stage := dir + ".new"
	if err := os.RemoveAll(stage); err != nil {
		return err
	}
	if err := WriteIdentity(stage, certPEM, keyPEM, caPEM, sshHostCert, sshUserCA); err != nil {
		return err
	}
	if _, err := LoadIdentity(stage); err != nil {
		return fmt.Errorf("enroll: staged identity unloadable: %w", err)
	}
	backup := dir + ".old"
	_ = os.RemoveAll(backup)
	if _, err := os.Stat(dir); err == nil {
		if err := os.Rename(dir, backup); err != nil {
			return err
		}
	}
	if err := os.Rename(stage, dir); err != nil {
		_ = os.Rename(backup, dir) // best-effort rollback
		return err
	}
	_ = os.RemoveAll(backup)
	return nil
}

type RenewConfig struct {
	IdentityDir string
	AuthAddress string
}

// renewAt returns when to renew: 50–70% of the way through the cert's TTL, jittered.
func renewAt(notBefore, notAfter time.Time) time.Time {
	ttl := notAfter.Sub(notBefore)
	return notBefore.Add(time.Duration(float64(ttl) * (0.5 + mrand.Float64()*0.2)))
}

func leafOf(id *Identity) (*x509.Certificate, error) {
	if len(id.TLS.Certificate) == 0 {
		return nil, fmt.Errorf("enroll: identity has no certificate")
	}
	return x509.ParseCertificate(id.TLS.Certificate[0])
}

// CurrentGeneration reads the generation of the identity's current leaf cert.
func CurrentGeneration(dir string) (int64, error) {
	id, err := LoadIdentity(dir)
	if err != nil {
		return 0, err
	}
	leaf, err := leafOf(id)
	if err != nil {
		return 0, err
	}
	g, _ := ca.GenerationFromCert(leaf)
	return g, nil
}

// RenewOnce renews the identity once (new keypair + CSR, mTLS Renew, atomic replace),
// returning the new generation.
func RenewOnce(ctx context.Context, cfg RenewConfig) (int64, error) {
	id, err := LoadIdentity(cfg.IdentityDir)
	if err != nil {
		return 0, err
	}
	leaf, err := leafOf(id)
	if err != nil {
		return 0, err
	}
	if len(leaf.URIs) != 1 {
		return 0, fmt.Errorf("enroll: current cert has no SPIFFE SAN")
	}
	sid, err := identity.ParseSpiffeID(leaf.URIs[0])
	if err != nil {
		return 0, err
	}
	csrDER, keyPEM, err := generateCSR(sid.ID)
	if err != nil {
		return 0, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(id.CABundlePEM)
	tc := &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{id.TLS}, RootCAs: pool,
		ServerName: "localhost", CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
	conn, err := grpc.NewClient(cfg.AuthAddress, grpc.WithTransportCredentials(credentials.NewTLS(tc)))
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	resp, err := apiv1.NewRenewServiceClient(conn).Renew(ctx, &apiv1.RenewRequest{Csr: csrDER})
	if err != nil {
		return 0, err
	}
	certChain := append(append([]byte{}, resp.CertPem...), resp.ChainPem...)
	if err := ReplaceIdentity(cfg.IdentityDir, certChain, keyPEM, resp.CaBundlePem, resp.SshHostCert, resp.SshUserCa); err != nil {
		return 0, err
	}
	return CurrentGeneration(cfg.IdentityDir)
}

// SSHHostSigner builds the agent's SSH host cert signer from its Ed25519 host key + host cert.
func SSHHostSigner(id *Identity) (ssh.Signer, error) {
	signer, err := ssh.ParsePrivateKey(id.KeyPEM) // Ed25519 PKCS8 → ssh.Signer
	if err != nil {
		return nil, err
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(id.SSHHostCert)
	if err != nil {
		return nil, err
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		return nil, fmt.Errorf("enroll: ssh_host_cert is not a certificate")
	}
	return ssh.NewCertSigner(cert, signer)
}

// SSHUserCA parses the distributed SSH User CA public key.
func SSHUserCA(id *Identity) (ssh.PublicKey, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey(id.SSHUserCA)
	return pub, err
}

// RenewLoop renews on a jittered schedule, retrying with backoff+alarm until expiry.
func RenewLoop(ctx context.Context, cfg RenewConfig) error {
	for {
		id, err := LoadIdentity(cfg.IdentityDir)
		if err != nil {
			return err
		}
		leaf, err := leafOf(id)
		if err != nil {
			return err
		}
		if wait := time.Until(renewAt(leaf.NotBefore, leaf.NotAfter)); wait > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		}
		backoff := time.Second
		for {
			if _, err := RenewOnce(ctx, cfg); err == nil {
				break
			} else if time.Now().After(leaf.NotAfter) {
				return fmt.Errorf("enroll: certificate expired before renewal succeeded; re-join required: %w", err)
			} else {
				log.Printf("renew failed, retrying in %s (ALARM): %v", backoff, err)
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(backoff):
			}
			if backoff < time.Minute {
				backoff *= 2
			}
		}
	}
}
