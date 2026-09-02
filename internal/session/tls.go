package session

import (
	"crypto/x509"
	"fmt"
)

// verifyAgent returns a tls.Config.VerifyPeerCertificate that (a) verifies the presented
// chain against roots and (b) checks the leaf's single SPIFFE URI == spiffe://<td>/host/<node>.
// Used with InsecureSkipVerify because agent host certs carry no matching DNS SAN — the
// SPIFFE-id check IS the node-identity check.
func verifyAgent(roots *x509.CertPool, td, node string) func([][]byte, [][]*x509.Certificate) error {
	want := "spiffe://" + td + "/host/" + node
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return fmt.Errorf("session: agent presented no certificate")
		}
		var chain []*x509.Certificate
		for _, raw := range rawCerts {
			c, err := x509.ParseCertificate(raw)
			if err != nil {
				return err
			}
			chain = append(chain, c)
		}
		inter := x509.NewCertPool()
		for _, c := range chain[1:] {
			inter.AddCert(c)
		}
		if _, err := chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter}); err != nil {
			return fmt.Errorf("session: agent cert does not chain to CA: %w", err)
		}
		if len(chain[0].URIs) != 1 || chain[0].URIs[0].String() != want {
			return fmt.Errorf("session: agent identity mismatch (want %s)", want)
		}
		return nil
	}
}
