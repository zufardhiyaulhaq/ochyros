// internal/ca/custody.go
package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
)

// loadOrGenECDSA returns a P-384 signer, generating+persisting it at path if absent.
func loadOrGenECDSA(path string) (*ecdsa.PrivateKey, bool, error) {
	if b, err := os.ReadFile(path); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, false, fmt.Errorf("ca: bad key PEM at %s", path)
		}
		k, err := x509.ParseECPrivateKey(blk.Bytes)
		return k, false, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, false, err
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, false, err
	}
	return k, true, nil
}

var _ crypto.Signer = (*ecdsa.PrivateKey)(nil) // custody is any crypto.Signer; file-backed here
