// internal/ca/ca.go
package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
)

// OIDGeneration is the private-arc OID carrying the cert generation counter.
// 1.3.6.1.4.1.<PEN>.1.4 — placeholder PEN 55555 until a real IANA PEN is assigned.
var OIDGeneration = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1, 4}

type Bundle struct{ CertPEM, ChainPEM []byte }

type HostCertRequest struct {
	PublicKey  crypto.PublicKey
	ID         identity.SpiffeID
	DNSNames   []string
	Generation int64
}
type UserCertRequest struct {
	PublicKey  crypto.PublicKey
	ID         identity.SpiffeID
	Roles      []string
	Generation int64
}

type tier struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	pem  []byte
}

type CA struct {
	trustDomain string
	root        tier
	host        tier
	user        tier
}

func serial() (*big.Int, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(b), nil
}

func Open(dir, trustDomain string) (*CA, error) {
	if err := identity.ValidateTrustDomain(trustDomain); err != nil {
		return nil, err
	}
	rootKey, _, err := loadOrGenECDSA(filepath.Join(dir, "root.key"))
	if err != nil {
		return nil, err
	}
	root, err := loadOrMakeCA(filepath.Join(dir, "root.crt"), rootKey, nil, "ochyros-root")
	if err != nil {
		return nil, err
	}
	hostKey, _, err := loadOrGenECDSA(filepath.Join(dir, "host-int.key"))
	if err != nil {
		return nil, err
	}
	host, err := loadOrMakeCA(filepath.Join(dir, "host-int.crt"), hostKey, &root, "ochyros-host-intermediate")
	if err != nil {
		return nil, err
	}
	userKey, _, err := loadOrGenECDSA(filepath.Join(dir, "user-int.key"))
	if err != nil {
		return nil, err
	}
	user, err := loadOrMakeCA(filepath.Join(dir, "user-int.crt"), userKey, &root, "ochyros-user-intermediate")
	if err != nil {
		return nil, err
	}
	return &CA{trustDomain: trustDomain, root: root, host: host, user: user}, nil
}

// loadOrMakeCA loads a CA cert from path, or creates one signed by `parent`
// (nil parent = self-signed root) and persists it.
func loadOrMakeCA(path string, key *ecdsa.PrivateKey, parent *tier, cn string) (tier, error) {
	if b, err := os.ReadFile(path); err == nil {
		c, err := parseCertPEM(b)
		return tier{key: key, cert: c, pem: b}, err
	}
	sn, err := serial()
	if err != nil {
		return tier{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: sn, Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: parent != nil,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	var der []byte
	if parent == nil {
		der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	} else {
		der, err = x509.CreateCertificate(rand.Reader, tmpl, parent.cert, key.Public(), parent.key)
	}
	if err != nil {
		return tier{}, err
	}
	p := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, p, 0o644); err != nil {
		return tier{}, err
	}
	c, err := x509.ParseCertificate(der)
	return tier{key: key, cert: c, pem: p}, err
}

func (ca *CA) TrustBundle() []*x509.Certificate { return []*x509.Certificate{ca.root.cert} }
func (ca *CA) TrustBundlePEM() []byte           { return ca.root.pem }

// TrustDomain returns the CA's trust domain (the DNS-format name set at Open).
func (ca *CA) TrustDomain() string { return ca.trustDomain }

func (ca *CA) SignHost(req HostCertRequest) (*Bundle, error) {
	return ca.signLeaf(ca.host, req.PublicKey, req.ID, req.Generation, 24*time.Hour, req.DNSNames)
}
func (ca *CA) SignUser(req UserCertRequest) (*Bundle, error) {
	return ca.signLeaf(ca.user, req.PublicKey, req.ID, req.Generation, 12*time.Hour, nil)
}

func (ca *CA) signLeaf(t tier, pub crypto.PublicKey, id identity.SpiffeID, gen int64, ttl time.Duration, dnsNames []string) (*Bundle, error) {
	if id.TrustDomain != ca.trustDomain {
		return nil, fmt.Errorf("ca: id trust domain %q != CA %q", id.TrustDomain, ca.trustDomain)
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	genDER, err := asn1.Marshal(gen)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: id.ID},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		URIs:                  []*url.URL{id.URI()},
		DNSNames:              dnsNames,
		ExtraExtensions:       []pkix.Extension{{Id: OIDGeneration, Value: genDER}},
	}
	// take ONLY the public key from the caller; every field above is ours (D-23c)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, t.cert, pub, t.key)
	if err != nil {
		return nil, err
	}
	return &Bundle{
		CertPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		ChainPEM: t.pem,
	}, nil
}

func GenerationFromCert(c *x509.Certificate) (int64, bool) {
	for _, e := range c.Extensions {
		if e.Id.Equal(OIDGeneration) {
			var g int64
			if _, err := asn1.Unmarshal(e.Value, &g); err == nil {
				return g, true
			}
		}
	}
	return 0, false
}

func parseCertPEM(b []byte) (*x509.Certificate, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("ca: bad certificate PEM")
	}
	return x509.ParseCertificate(blk.Bytes)
}
