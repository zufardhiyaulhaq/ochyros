// internal/auth/bootstrap.go
package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"

	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
)

// Bootstrap describes the on-disk layout for a self-minting CA + control-plane
// credential bootstrap.
type Bootstrap struct {
	CADir       string
	OutDir      string
	TrustDomain string
}

// RunBootstrap opens (or creates) the CA at b.CADir and, if b.OutDir does not
// already hold an admin credential, mints the auth server's host cert and the
// admin user cert and writes admin.crt/admin.key/server.crt/server.key/ca.crt.
// It is idempotent: once an admin credential exists, RunBootstrap never
// re-mints it (or the server cert), it only re-opens the existing CA and
// fills in ca.crt if that alone happens to be missing.
func RunBootstrap(b Bootstrap) (*ca.CA, error) {
	caObj, err := ca.Open(b.CADir, b.TrustDomain) // idempotent: loads existing keys/certs
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(b.OutDir, 0o700); err != nil {
		return nil, err
	}
	// already bootstrapped? leave it (do not re-mint over existing creds)
	if _, err := os.Stat(filepath.Join(b.OutDir, "admin.crt")); err == nil {
		writeIfAbsent(filepath.Join(b.OutDir, "ca.crt"), caObj.TrustBundlePEM(), 0o644)
		return caObj, nil
	}
	// server identity (auth server cert): DNS SAN "localhost" so standard TLS
	// hostname verification succeeds for local mTLS dials in M2a; the SPIFFE
	// URI remains the actual identity.
	if err := mintLeaf(caObj, b.OutDir, "server",
		identity.SpiffeID{TrustDomain: b.TrustDomain, Kind: "auth", ID: "server-0"}, true); err != nil {
		return nil, err
	}
	// admin identity
	if err := mintLeaf(caObj, b.OutDir, "admin",
		identity.SpiffeID{TrustDomain: b.TrustDomain, Kind: "user", ID: "admin"}, false); err != nil {
		return nil, err
	}
	writeIfAbsent(filepath.Join(b.OutDir, "ca.crt"), caObj.TrustBundlePEM(), 0o644)
	return caObj, nil
}

// mintLeaf mints a fresh Ed25519 keypair and a leaf certificate for it: a
// host cert (with DNSNames ["localhost"]) when host is true, or a user cert
// with the "admin" role otherwise. It writes <dir>/<name>.crt (leaf +
// intermediate chain PEM) and <dir>/<name>.key (PKCS8 PEM, 0600).
func mintLeaf(caObj *ca.CA, dir, name string, id identity.SpiffeID, host bool) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	var bundle *ca.Bundle
	if host {
		// RULING R5: only the auth server's host cert gets the localhost DNS
		// SAN; real agent host certs later pass no DNSNames.
		bundle, err = caObj.SignHost(ca.HostCertRequest{PublicKey: pub, ID: id, DNSNames: []string{"localhost"}})
	} else {
		bundle, err = caObj.SignUser(ca.UserCertRequest{PublicKey: pub, ID: id, Roles: []string{"admin"}})
	}
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	// cert file = leaf + intermediate (a chain the peer can present)
	certChain := append(append([]byte{}, bundle.CertPEM...), bundle.ChainPEM...)
	if err := os.WriteFile(filepath.Join(dir, name+".crt"), certChain, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, name+".key"),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
}

func writeIfAbsent(path string, data []byte, mode os.FileMode) {
	if _, err := os.Stat(path); err != nil {
		_ = os.WriteFile(path, data, mode)
	}
}
