// internal/enroll/pin.go
package enroll

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"slices"
)

// verifyPinned is a tls.Config.VerifyPeerCertificate that trusts ONLY the pinned
// CA: it builds a root pool from pinned certs found in the presented chain and
// requires the leaf to actually chain to one. "Present in the chain" is not enough.
func verifyPinned(pins []string) func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		var chain []*x509.Certificate
		for _, der := range rawCerts {
			c, err := x509.ParseCertificate(der)
			if err != nil {
				return err
			}
			chain = append(chain, c)
		}
		if len(chain) == 0 {
			return fmt.Errorf("enroll: server presented no certificate")
		}
		roots := x509.NewCertPool()
		for _, c := range chain {
			sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
			if slices.Contains(pins, "sha256:"+hex.EncodeToString(sum[:])) {
				roots.AddCert(c)
			}
		}
		if len(roots.Subjects()) == 0 {
			return fmt.Errorf("enroll: no pinned CA in presented chain — refusing to join")
		}
		inter := x509.NewCertPool()
		for _, c := range chain[1:] {
			inter.AddCert(c)
		}
		if _, err := chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter}); err != nil {
			return fmt.Errorf("enroll: server cert does not chain to a pinned CA: %w", err)
		}
		return nil
	}
}
