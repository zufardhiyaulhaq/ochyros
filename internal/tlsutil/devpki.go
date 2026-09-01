// internal/tlsutil/devpki.go
package tlsutil

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// DevPKI holds throwaway self-signed material for M1 only. There is no CA
// service; a single dev CA signs a proxy and an agent leaf.
type DevPKI struct {
	CAPEM        []byte
	ProxyCertPEM []byte
	ProxyKeyPEM  []byte
	AgentCertPEM []byte
	AgentKeyPEM  []byte
}

func serial() *big.Int {
	b := make([]byte, 16)
	rand.Read(b)
	return new(big.Int).SetBytes(b)
}

// GenerateDevPKI creates an ECDSA P-256 CA that signs Ed25519 proxy and agent
// leaves — mirroring the eventual algorithm split (leaves Ed25519, CA ECDSA).
func GenerateDevPKI() (*DevPKI, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "ochyros-dev-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		return nil, err
	}
	caCert, _ := x509.ParseCertificate(caDER)

	leaf := func(cn string) (certPEM, keyPEM []byte, err error) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		tmpl := &x509.Certificate{
			SerialNumber: serial(),
			Subject:      pkix.Name{CommonName: cn},
			DNSNames:     []string{cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
		if err != nil {
			return nil, nil, err
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return nil, nil, err
		}
		certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
		return certPEM, keyPEM, nil
	}

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	proxyCert, proxyKey, err := leaf("proxy")
	if err != nil {
		return nil, err
	}
	agentCert, agentKey, err := leaf("agent")
	if err != nil {
		return nil, err
	}
	return &DevPKI{caPEM, proxyCert, proxyKey, agentCert, agentKey}, nil
}

func (p *DevPKI) pool() (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(p.CAPEM) {
		return nil, fmt.Errorf("tlsutil: bad CA PEM")
	}
	return pool, nil
}

func base(minTLS uint16) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:       []string{"ochyros-tunnel"},
	}
}

// ServerTLS is the proxy side: presents the proxy leaf, requires+verifies the
// agent's client cert.
func (p *DevPKI) ServerTLS() (*tls.Config, error) {
	cert, err := tls.X509KeyPair(p.ProxyCertPEM, p.ProxyKeyPEM)
	if err != nil {
		return nil, err
	}
	pool, err := p.pool()
	if err != nil {
		return nil, err
	}
	cfg := base(tls.VersionTLS13)
	cfg.Certificates = []tls.Certificate{cert}
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	cfg.ClientCAs = pool
	return cfg, nil
}

// ClientTLS is the agent side: presents the agent leaf, verifies the proxy leaf.
func (p *DevPKI) ClientTLS() (*tls.Config, error) {
	cert, err := tls.X509KeyPair(p.AgentCertPEM, p.AgentKeyPEM)
	if err != nil {
		return nil, err
	}
	pool, err := p.pool()
	if err != nil {
		return nil, err
	}
	cfg := base(tls.VersionTLS13)
	cfg.Certificates = []tls.Certificate{cert}
	cfg.RootCAs = pool
	return cfg, nil
}

// Write persists the dev PKI material to dir as PEM files: ca.pem,
// proxy.pem/proxy-key.pem, agent.pem/agent-key.pem. dir is created if
// missing. Key files are written 0600; everything else 0644.
func (p *DevPKI) Write(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	files := map[string][]byte{
		"ca.pem":        p.CAPEM,
		"proxy.pem":     p.ProxyCertPEM,
		"proxy-key.pem": p.ProxyKeyPEM,
		"agent.pem":     p.AgentCertPEM,
		"agent-key.pem": p.AgentKeyPEM,
	}
	for name, data := range files {
		mode := os.FileMode(0o644)
		if name == "proxy-key.pem" || name == "agent-key.pem" {
			mode = 0o600
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, mode); err != nil {
			return err
		}
	}
	return nil
}

func loadPool(dir string) (*x509.CertPool, error) {
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("tlsutil: bad CA PEM in %s", dir)
	}
	return pool, nil
}

// LoadServerTLS reads a dev PKI written by DevPKI.Write and builds the proxy
// (server) side TLS config: presents the proxy leaf, requires+verifies the
// agent's client cert.
func LoadServerTLS(dir string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "proxy.pem"), filepath.Join(dir, "proxy-key.pem"))
	if err != nil {
		return nil, err
	}
	pool, err := loadPool(dir)
	if err != nil {
		return nil, err
	}
	cfg := base(tls.VersionTLS13)
	cfg.Certificates = []tls.Certificate{cert}
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	cfg.ClientCAs = pool
	return cfg, nil
}

// LoadClientTLS reads a dev PKI written by DevPKI.Write and builds the agent
// (client) side TLS config: presents the agent leaf, verifies the proxy leaf.
// Callers must set ServerName (the dev leaves use CN "proxy").
func LoadClientTLS(dir string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "agent.pem"), filepath.Join(dir, "agent-key.pem"))
	if err != nil {
		return nil, err
	}
	pool, err := loadPool(dir)
	if err != nil {
		return nil, err
	}
	cfg := base(tls.VersionTLS13)
	cfg.Certificates = []tls.Certificate{cert}
	cfg.RootCAs = pool
	return cfg, nil
}
