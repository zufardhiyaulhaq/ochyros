// internal/login/testsupport_test.go
package login

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// signRS256 hand-rolls a compact RS256 JWT (no external JWT dep).
func signRS256(key *rsa.PrivateKey, kid string, claims map[string]any) (string, error) {
	hb, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
	cb, _ := json.Marshal(claims)
	signingInput := b64(hb) + "." + b64(cb)
	sum := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signingInput + "." + b64(sig), nil
}

func jwksDoc(pub *rsa.PublicKey, kid string) map[string]any {
	return map[string]any{"keys": []map[string]any{{
		"kty": "RSA", "alg": "RS256", "use": "sig", "kid": kid,
		"n": b64(pub.N.Bytes()),
		"e": b64(big.NewInt(int64(pub.E)).Bytes()),
	}}}
}

type codeData struct{ nonce, challenge string }

// mockIdP is an in-process OIDC provider: discovery + JWKS + auto-approving
// /authorize + a PKCE-checking /token that mints an RS256 ID token carrying the
// configured extra claims (e.g. email, groups) plus iss/aud/sub/exp/iat/nonce.
type mockIdP struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	kid    string
	claims map[string]any
	mu     sync.Mutex
	codes  map[string]codeData
}

func newMockIdP(t *testing.T, claims map[string]any) *mockIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	m := &mockIdP{key: key, kid: "test-key", claims: claims, codes: map[string]codeData{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		iss := m.server.URL
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                iss,
			"authorization_endpoint":                iss + "/authorize",
			"token_endpoint":                        iss + "/token",
			"jwks_uri":                              iss + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jwksDoc(&m.key.PublicKey, m.kid))
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		code := make([]byte, 16)
		_, _ = rand.Read(code)
		codeStr := b64(code)
		m.mu.Lock()
		m.codes[codeStr] = codeData{nonce: q.Get("nonce"), challenge: q.Get("code_challenge")}
		m.mu.Unlock()
		u, _ := url.Parse(q.Get("redirect_uri"))
		v := u.Query()
		v.Set("code", codeStr)
		v.Set("state", q.Get("state"))
		u.RawQuery = v.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		m.mu.Lock()
		cd, ok := m.codes[r.Form.Get("code")]
		delete(m.codes, r.Form.Get("code"))
		m.mu.Unlock()
		if !ok {
			http.Error(w, "bad code", http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if b64(sum[:]) != cd.challenge {
			http.Error(w, "pkce mismatch", http.StatusBadRequest)
			return
		}
		clientID := r.Form.Get("client_id")
		if clientID == "" {
			clientID, _, _ = r.BasicAuth()
		}
		now := time.Now()
		claims := map[string]any{
			"iss": m.server.URL, "aud": clientID, "sub": "subject-123",
			"exp": now.Add(time.Hour).Unix(), "iat": now.Unix(), "nonce": cd.nonce,
		}
		for k, v := range m.claims {
			claims[k] = v
		}
		idToken, err := signRS256(m.key, m.kid, claims)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "dummy", "token_type": "Bearer",
			"id_token": idToken, "expires_in": 3600,
		})
	})
	m.server = httptest.NewServer(mux)
	t.Cleanup(m.server.Close)
	return m
}

func testCA(t *testing.T) *ca.CA {
	t.Helper()
	c, err := ca.Open(t.TempDir(), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func testBackend(t *testing.T) backend.Backend {
	t.Helper()
	b, err := backend.OpenSQLite(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b
}

func applyConnector(t *testing.T, b backend.Backend, name string, c Connector) {
	t.Helper()
	spec, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Apply(context.Background(), backend.Resource{Kind: Kind, Name: name, Spec: spec}, 0); err != nil {
		t.Fatal(err)
	}
}
