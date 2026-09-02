// internal/login/client.go
package login

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/zufardhiyaulhaq/ochyros/internal/enroll"
	"github.com/zufardhiyaulhaq/ochyros/internal/seal"
)

type LoginConfig struct {
	WebAddress  string
	Connector   string
	IdentityDir string
	Timeout     time.Duration
}

type callbackResult struct{ sealed, errStr string }

// RunLogin drives an interactive OIDC login and persists the resulting user identity.
// It generates an Ed25519 identity key + an X25519 seal key, binds a loopback callback,
// calls open(startURL) (browser in prod; an HTTP driver in tests), waits for the sealed
// cert, unseals it, verifies the returned leaf's public key is the identity key it
// generated, and ReplaceIdentity-persists it. Returns the loaded identity.
func RunLogin(ctx context.Context, cfg LoginConfig, open func(url string) error) (*enroll.Identity, error) {
	if cfg.Connector == "" {
		cfg.Connector = "default"
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 3 * time.Minute
	}

	idPub, idPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	sealPub, sealPriv, err := seal.GenerateKeys()
	if err != nil {
		return nil, err
	}
	cliState, err := randToken()
	if err != nil {
		return nil, err
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	resultCh := make(chan callbackResult, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("state") != cliState {
			http.Error(w, "state mismatch", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>Login complete. You may close this tab.</body></html>"))
		select {
		case resultCh <- callbackResult{sealed: q.Get("sealed"), errStr: q.Get("error")}:
		default:
		}
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(lis) }()
	defer func() { _ = srv.Shutdown(context.Background()) }()

	port := lis.Addr().(*net.TCPAddr).Port
	redirect := fmt.Sprintf("http://127.0.0.1:%d/callback", port)
	startURL := cfg.WebAddress + "/login/start?" + url.Values{
		"redirect":  {redirect},
		"seal_key":  {base64.RawURLEncoding.EncodeToString(sealPub[:])},
		"pubkey":    {base64.RawURLEncoding.EncodeToString(idPub)},
		"state":     {cliState},
		"connector": {cfg.Connector},
	}.Encode()

	if err := open(startURL); err != nil {
		return nil, fmt.Errorf("login: opening browser: %w", err)
	}

	var res callbackResult
	select {
	case res = <-resultCh:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(cfg.Timeout):
		return nil, fmt.Errorf("login: timed out waiting for callback")
	}
	if res.errStr != "" {
		return nil, fmt.Errorf("login: denied by control plane: %s", res.errStr)
	}

	sealedB, err := base64.RawURLEncoding.DecodeString(res.sealed)
	if err != nil {
		return nil, fmt.Errorf("login: bad sealed payload: %w", err)
	}
	payload, ok := seal.Open(sealedB, sealPub, sealPriv)
	if !ok {
		return nil, fmt.Errorf("login: could not decrypt credential")
	}
	var pl sealedPayload
	if err := json.Unmarshal(payload, &pl); err != nil {
		return nil, err
	}

	block, _ := pem.Decode(pl.CertPEM)
	if block == nil {
		return nil, fmt.Errorf("login: no certificate in response")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	leafPub, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok || !leafPub.Equal(idPub) {
		return nil, fmt.Errorf("login: returned certificate is for a different key")
	}
	if err := verifyChain(leaf, pl.ChainPEM, pl.CABundlePEM); err != nil {
		return nil, err
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(idPriv)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certChain := append(append([]byte{}, pl.CertPEM...), pl.ChainPEM...)
	if err := enroll.ReplaceIdentity(cfg.IdentityDir, certChain, keyPEM, pl.CABundlePEM, nil, nil); err != nil {
		return nil, err
	}

	// OpenSSH-format private key for `ssh -i` / IdentityFile
	blk, err := ssh.MarshalPrivateKey(idPriv, "ochyros")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(cfg.IdentityDir, "id_ed25519"), pem.EncodeToMemory(blk), 0o600); err != nil {
		return nil, err
	}
	if len(pl.SSHCert) > 0 {
		if err := os.WriteFile(filepath.Join(cfg.IdentityDir, "id_ed25519-cert.pub"), pl.SSHCert, 0o644); err != nil {
			return nil, err
		}
	}
	if len(pl.SSHHostCA) > 0 {
		if err := os.WriteFile(filepath.Join(cfg.IdentityDir, "ssh_host_ca.pub"), pl.SSHHostCA, 0o644); err != nil {
			return nil, err
		}
	}
	return enroll.LoadIdentity(cfg.IdentityDir)
}

// verifyChain checks that leaf chains to the CA bundle in caPEM (used as roots),
// using chainPEM as intermediates and requiring the ClientAuth EKU. The sealed box
// gives confidentiality but not authenticity of the sealer, so login must not persist
// an unverified CA bundle as its mTLS trust root.
func verifyChain(leaf *x509.Certificate, chainPEM, caPEM []byte) error {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return fmt.Errorf("login: response contained no CA bundle")
	}
	inter := x509.NewCertPool()
	inter.AppendCertsFromPEM(chainPEM) // ok if empty
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return fmt.Errorf("login: issued certificate does not chain to the returned CA bundle: %w", err)
	}
	return nil
}
