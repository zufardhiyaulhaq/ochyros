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
	"os"
	"path/filepath"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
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

func WriteIdentity(dir string, certPEM, keyPEM, caPEM []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "tls.crt"), certPEM, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "tls.key"), keyPEM, 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "ca.crt"), caPEM, 0o644)
}

func LoadIdentity(dir string) (*Identity, error) {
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
	return &Identity{CertPEM: certPEM, KeyPEM: keyPEM, CABundlePEM: caPEM, TLS: tc}, nil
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
	if err := WriteIdentity(cfg.IdentityDir, certChain, keyPEM, resp.CaBundlePem); err != nil {
		return nil, err
	}
	return LoadIdentity(cfg.IdentityDir)
}
