# M2d — `och login` (SSO / OIDC) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let a human run `och login`, authenticate to an external OIDC provider in the browser, and receive a short-lived user certificate (`spiffe://<td>/user/<username>`, 12h) persisted locally — delivered by a sealed-box localhost-callback flow so the credential is never readable by the browser or the IdP.

**Architecture:** A plain-HTTP login listener on the control plane (`ochyros auth --web-listen`) serves `/login/start` + `/login/callback` using go-oidc/v3 + x/oauth2 with PKCE(S256)+state+nonce. The CLI holds an Ed25519 identity key and an ephemeral X25519 seal key; the browser only ferries opaque values. On success the control plane mints a user cert bound to the CLI's public key, seals it (NaCl `crypto_box_seal`) to the CLI's X25519 key, and redirects it to the CLI's loopback callback. Claims map to roles as a deny-gate (no matching role → login refused).

**Tech Stack:** Go 1.25; `github.com/coreos/go-oidc/v3` + `golang.org/x/oauth2` (new, pure-Go); `golang.org/x/crypto/nacl/box` (already indirect → direct); stdlib `crypto/ed25519`/`crypto/rsa`/`crypto/x509`/`net/http`; `spf13/cobra`. No new gRPC/proto.

**Spec:** `docs/superpowers/specs/2026-09-01-m2d-oidc-login-design.md` (read it alongside this plan).

## Global Constraints

- **DO NOT run `git commit` or `git add`.** Every task ends with a **Checkpoint** (stop for review), not a commit.
- **Module:** `github.com/zufardhiyaulhaq/ochyros`, **go 1.25**. `CGO_ENABLED=0` must build (all new deps are pure-Go).
- **Every package has unit tests; `go test -race ./...` stays green; `gofmt -l .` empty; `go vet ./...` clean.**
- **New external deps are limited to** `github.com/coreos/go-oidc/v3` + `golang.org/x/oauth2` (with `golang.org/x/crypto` promoted to direct and `go-jose/v4` transitive). Pin whatever `go get …@latest` resolves; run `go mod tidy`.
- **No proto / no new gRPC service.** The login endpoints are plain HTTP; `SignUser`/`ResourceService` are reused unchanged.
- **Security invariants (spec §10):** the issued cert is sealed to the CLI's X25519 key; the CLI verifies the returned leaf's public key equals its own Ed25519 key before persisting; PKCE(S256)+state+nonce on every flow; go-oidc validates the ID token (JWKS sig, `iss`, `aud`, `exp`); `redirect` must be loopback (`127.0.0.1`/`[::1]`); no matching claim → deny (D-14); sessions single-use, ≤3 min; the username is one validated SPIFFE path segment; identity persisted with M2c's crash-safe `ReplaceIdentity`.
- **Roles are gated, not embedded** (spec §7): `ClaimsToRoles` empty → deny; `Roles` is passed to `SignUser` but the cert embeds none (RBAC is M4). Do not flag the unused `Roles` as a defect.
- **Reuse unchanged:** `ca.SignUser`/`ca.CA.TrustDomain`/`ca.CA.TrustBundlePEM`, `identity.SpiffeID`, `backend.Backend` (Apply/Get/List), `enroll.Identity`/`ReplaceIdentity`/`LoadIdentity`, `auth.New`/`auth.ServerTLS`/`auth.RunBootstrap`.

---

## File Structure

| File | Responsibility |
|---|---|
| `internal/seal/seal.go` | NaCl sealed box: `GenerateKeys`, `Seal`, `Open` |
| `internal/seal/seal_test.go` | seal unit tests |
| `internal/login/connector.go` | `oidc_connector` model (`Kind`, `Connector`, `ClaimRule`) + `ClaimsToRoles` |
| `internal/login/connector_test.go` | `ClaimsToRoles` unit tests |
| `internal/login/server.go` | login HTTP server: session store, `StartHandler`/`CallbackHandler`, provider cache, `NewServer`/`Handler` |
| `internal/login/testsupport_test.go` | shared test helpers: mock OIDC IdP, `testCA`, `testBackend`, `applyConnector` |
| `internal/login/server_test.go` | server handler tests (happy path + deny + bad state) |
| `internal/login/client.go` | `RunLogin` (bind loopback, drive browser, unseal, verify-pubkey, persist) |
| `internal/login/client_test.go` | `RunLogin` end-to-end (mock IdP) + deny path |
| `internal/login/integration_test.go` | full flow: login → user cert → mTLS `ResourceService.List` proof |
| `cmd/ochyros/auth.go` | add `--web-listen` (start login HTTP server alongside gRPC) |
| `cmd/ochyros/auth_weblisten_test.go` | boot `auth --web-listen`, assert `/login/start` routes |
| `cmd/ochctl/connectors.go` | `ochctl connectors add`/`ls` + `parseClaimRule`/`buildConnector` |
| `cmd/ochctl/connectors_test.go` | `parseClaimRule`/`buildConnector` unit tests |
| `cmd/ochctl/main.go` | register `newConnectorsCmd(...)` |
| `cmd/och/main.go` | `och` root command |
| `cmd/och/login.go` | `och login` subcommand |
| `cmd/och/browser.go` | platform browser opener |
| `Makefile` | add `bin/och` to the `build` target |
| `docs/demo/m2d-login.md` | manual demo |

---

## Task 1: `internal/seal` — NaCl sealed box

**Files:** Create `internal/seal/seal.go`, `internal/seal/seal_test.go`

**Interfaces:**
- Consumes: `golang.org/x/crypto/nacl/box` (already an indirect dep at v0.55.0), `crypto/rand`.
- Produces: `func GenerateKeys() (pub, priv *[32]byte, err error)`; `func Seal(msg []byte, recipientPub *[32]byte) ([]byte, error)`; `func Open(sealed []byte, pub, priv *[32]byte) (msg []byte, ok bool)`.

- [ ] **Step 1: Write the failing tests**

```go
// internal/seal/seal_test.go
package seal

import (
	"bytes"
	"testing"
)

func TestSealOpenRoundTrip(t *testing.T) {
	pub, priv, err := GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("top secret credential")
	sealed, err := Seal(msg, pub)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := Open(sealed, pub, priv)
	if !ok || !bytes.Equal(got, msg) {
		t.Fatalf("round-trip failed: ok=%v got=%q", ok, got)
	}
}

func TestOpenTamperedFails(t *testing.T) {
	pub, priv, _ := GenerateKeys()
	sealed, _ := Seal([]byte("x"), pub)
	sealed[len(sealed)-1] ^= 0xff
	if _, ok := Open(sealed, pub, priv); ok {
		t.Fatal("tampered ciphertext must not open")
	}
}

func TestOpenWrongKeyFails(t *testing.T) {
	pub, _, _ := GenerateKeys()
	otherPub, otherPriv, _ := GenerateKeys()
	sealed, _ := Seal([]byte("x"), pub)
	if _, ok := Open(sealed, otherPub, otherPriv); ok {
		t.Fatal("wrong keypair must not open")
	}
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./internal/seal/`
Expected: FAIL — `undefined: GenerateKeys` (etc.).

- [ ] **Step 3: Write the implementation**

```go
// internal/seal/seal.go
package seal

import (
	"crypto/rand"

	"golang.org/x/crypto/nacl/box"
)

// GenerateKeys returns a fresh X25519 keypair for receiving an anonymous sealed box.
func GenerateKeys() (pub, priv *[32]byte, err error) {
	return box.GenerateKey(rand.Reader)
}

// Seal encrypts msg to recipientPub as an anonymous sealed box (NaCl crypto_box_seal).
// The ephemeral sender key is generated internally, so the ciphertext carries no sender
// identity and reveals nothing without recipientPub's private key.
func Seal(msg []byte, recipientPub *[32]byte) ([]byte, error) {
	return box.SealAnonymous(nil, msg, recipientPub, rand.Reader)
}

// Open decrypts a sealed box addressed to (pub, priv). ok is false on any failure
// (wrong recipient, tampered ciphertext, truncation).
func Open(sealed []byte, pub, priv *[32]byte) (msg []byte, ok bool) {
	return box.OpenAnonymous(nil, sealed, pub, priv)
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test -race ./internal/seal/`
Expected: PASS.

- [ ] **Step 5: Reclassify `golang.org/x/crypto` to a direct dependency**

Run: `go mod tidy`
Expected: `go.mod` moves `golang.org/x/crypto` out of the `// indirect` block (now imported directly). No other module changes.

- [ ] **Step 6: Checkpoint**

Run `gofmt -l internal/seal/`, `go vet ./internal/seal/`, `go build ./...`. All clean. **Stop for review — do not commit.**

---

## Task 2: `internal/login` — connector model + claims→roles

**Files:** Create `internal/login/connector.go`, `internal/login/connector_test.go`

**Interfaces:**
- Consumes: nothing outside stdlib.
- Produces: `const Kind = "oidc_connector"`; `type ClaimRule struct { Claim, Value string; Roles []string }`; `type Connector struct { Issuer, ClientID, ClientSecret, RedirectURL string; Scopes []string; UsernameClaim string; ClaimsToRoles []ClaimRule }` (all JSON-tagged); `func ClaimsToRoles(claims map[string]any, rules []ClaimRule) []string`.

- [ ] **Step 1: Write the failing tests**

```go
// internal/login/connector_test.go
package login

import (
	"reflect"
	"testing"
)

func TestClaimsToRolesListMatch(t *testing.T) {
	claims := map[string]any{"groups": []any{"eng-platform", "all"}}
	rules := []ClaimRule{{Claim: "groups", Value: "eng-platform", Roles: []string{"developer"}}}
	if got := ClaimsToRoles(claims, rules); !reflect.DeepEqual(got, []string{"developer"}) {
		t.Fatalf("got %v", got)
	}
}

func TestClaimsToRolesScalarMatch(t *testing.T) {
	claims := map[string]any{"email": "a@x.com"}
	rules := []ClaimRule{{Claim: "email", Value: "a@x.com", Roles: []string{"admin"}}}
	if got := ClaimsToRoles(claims, rules); !reflect.DeepEqual(got, []string{"admin"}) {
		t.Fatalf("got %v", got)
	}
}

func TestClaimsToRolesUnionDedupe(t *testing.T) {
	claims := map[string]any{"groups": []any{"a", "b"}}
	rules := []ClaimRule{
		{Claim: "groups", Value: "a", Roles: []string{"dev", "ops"}},
		{Claim: "groups", Value: "b", Roles: []string{"ops", "sre"}},
	}
	want := []string{"dev", "ops", "sre"}
	if got := ClaimsToRoles(claims, rules); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestClaimsToRolesNoMatchEmpty(t *testing.T) {
	claims := map[string]any{"groups": []any{"x"}}
	rules := []ClaimRule{{Claim: "groups", Value: "y", Roles: []string{"dev"}}}
	if got := ClaimsToRoles(claims, rules); len(got) != 0 {
		t.Fatalf("no match must be empty, got %v", got)
	}
}

func TestClaimsToRolesMissingClaimEmpty(t *testing.T) {
	rules := []ClaimRule{{Claim: "groups", Value: "y", Roles: []string{"dev"}}}
	if got := ClaimsToRoles(map[string]any{}, rules); len(got) != 0 {
		t.Fatalf("missing claim must be empty, got %v", got)
	}
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./internal/login/`
Expected: FAIL — `undefined: ClaimsToRoles` / `undefined: ClaimRule`.

- [ ] **Step 3: Write the implementation**

```go
// internal/login/connector.go
package login

// Kind is the backend resource kind for an OIDC connector.
const Kind = "oidc_connector"

type ClaimRule struct {
	Claim string   `json:"claim"`
	Value string   `json:"value"`
	Roles []string `json:"roles"`
}

type Connector struct {
	Issuer        string      `json:"issuer"`
	ClientID      string      `json:"client_id"`
	ClientSecret  string      `json:"client_secret"`
	RedirectURL   string      `json:"redirect_url"`
	Scopes        []string    `json:"scopes"`
	UsernameClaim string      `json:"username_claim"`
	ClaimsToRoles []ClaimRule `json:"claims_to_roles"`
}

// ClaimsToRoles returns the union (deduped, first-seen order) of roles whose rule's
// Claim contains Value. A claim value may be a string or a list ([]string / []any);
// both are matched. An empty result means DENY — the caller must reject the login.
func ClaimsToRoles(claims map[string]any, rules []ClaimRule) []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range rules {
		if !claimContains(claims[r.Claim], r.Value) {
			continue
		}
		for _, role := range r.Roles {
			if !seen[role] {
				seen[role] = true
				out = append(out, role)
			}
		}
	}
	return out
}

func claimContains(claim any, value string) bool {
	switch v := claim.(type) {
	case string:
		return v == value
	case []string:
		for _, s := range v {
			if s == value {
				return true
			}
		}
	case []any:
		for _, e := range v {
			if s, ok := e.(string); ok && s == value {
				return true
			}
		}
	}
	return false
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test -race ./internal/login/`
Expected: PASS.

- [ ] **Step 5: Checkpoint**

Run `gofmt -l internal/login/`, `go vet ./internal/login/`. Clean. **Stop for review — do not commit.**

---

## Task 3: `internal/login` — OIDC login server (session store + handlers + mock IdP + tests)

This is the security-critical task. It adds the two HTTP handlers, the in-memory session store, the per-connector provider cache, a stdlib mock OIDC provider for tests, and the server handler tests.

**Files:** Create `internal/login/server.go`, `internal/login/testsupport_test.go`, `internal/login/server_test.go`. Modify `go.mod`/`go.sum` (via `go get`).

**Interfaces:**
- Consumes: `internal/backend` (`Backend`, `Resource`, `Apply`/`Get`), `internal/ca` (`CA`, `SignUser`, `UserCertRequest`, `TrustDomain`, `TrustBundlePEM`), `internal/identity` (`SpiffeID`), `internal/seal` (`Seal`, `GenerateKeys`, `Open`), `Connector`/`ClaimRule`/`ClaimsToRoles`/`Kind` (Task 2), `github.com/coreos/go-oidc/v3/oidc`, `golang.org/x/oauth2`.
- Produces (used by Tasks 4/6/7): `func NewServer(ctx context.Context, b backend.Backend, caObj *ca.CA) *Server`; `func (s *Server) Handler() http.Handler`; the unexported `sealedPayload` struct and `randToken()` helper (reused by `client.go` in the same package); test helpers `newMockIdP`, `testCA`, `testBackend`, `applyConnector`.

- [ ] **Step 1: Add the new dependencies**

Run:
```bash
go get github.com/coreos/go-oidc/v3@latest
go get golang.org/x/oauth2@latest
go mod tidy
```
Expected: `go.mod` gains `github.com/coreos/go-oidc/v3` and `golang.org/x/oauth2` as direct deps; `github.com/go-jose/go-jose/v4` appears (transitive). `go build ./...` still succeeds.

- [ ] **Step 2: Write the mock OIDC provider + shared test helpers**

```go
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
```

- [ ] **Step 3: Write the failing server tests**

```go
// internal/login/server_test.go
package login

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/seal"
)

// driveLogin runs a full browser leg with a redirect-following client and returns
// the query the control plane finally redirected to the CLI's loopback callback.
func driveLogin(t *testing.T, lsURL string, sealPub *[32]byte, idPub ed25519.PublicKey) url.Values {
	t.Helper()
	captured := make(chan url.Values, 1)
	cb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case captured <- r.URL.Query():
		default:
		}
	}))
	t.Cleanup(cb.Close)
	start := lsURL + "/login/start?" + url.Values{
		"redirect":  {cb.URL + "/callback"},
		"seal_key":  {base64.RawURLEncoding.EncodeToString(sealPub[:])},
		"pubkey":    {base64.RawURLEncoding.EncodeToString(idPub)},
		"state":     {"cli-state-xyz"},
		"connector": {"default"},
	}.Encode()
	resp, err := http.Get(start) // default client follows all redirects to loopback
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	select {
	case q := <-captured:
		return q
	case <-time.After(5 * time.Second):
		t.Fatal("no loopback callback received")
		return nil
	}
}

func engConnector(issuer, redirectURL string) Connector {
	return Connector{
		Issuer: issuer, ClientID: "client-1", ClientSecret: "secret-1",
		RedirectURL: redirectURL, Scopes: []string{"openid", "email", "groups"},
		UsernameClaim: "email",
		ClaimsToRoles: []ClaimRule{{Claim: "groups", Value: "eng", Roles: []string{"developer"}}},
	}
}

func TestLoginServerIssuesSealedCert(t *testing.T) {
	idp := newMockIdP(t, map[string]any{"email": "alice@example.com", "groups": []any{"eng"}})
	caObj, be := testCA(t), testBackend(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ls := httptest.NewServer(NewServer(ctx, be, caObj).Handler())
	defer ls.Close()
	applyConnector(t, be, "default", engConnector(idp.server.URL, ls.URL+"/login/callback"))

	sealPub, sealPriv, _ := seal.GenerateKeys()
	idPub, _, _ := ed25519.GenerateKey(rand.Reader)
	q := driveLogin(t, ls.URL, sealPub, idPub)

	if q.Get("state") != "cli-state-xyz" {
		t.Fatalf("state mismatch: %q", q.Get("state"))
	}
	if e := q.Get("error"); e != "" {
		t.Fatalf("unexpected login error: %s", e)
	}
	sealedB, err := base64.RawURLEncoding.DecodeString(q.Get("sealed"))
	if err != nil {
		t.Fatal(err)
	}
	payload, ok := seal.Open(sealedB, sealPub, sealPriv)
	if !ok {
		t.Fatal("could not unseal payload")
	}
	var pl sealedPayload
	if err := json.Unmarshal(payload, &pl); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pl.CertPEM)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	want := "spiffe://example.test/user/alice@example.com"
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != want {
		t.Fatalf("bad SPIFFE SAN: %v", leaf.URIs)
	}
	if lp, ok := leaf.PublicKey.(ed25519.PublicKey); !ok || !lp.Equal(idPub) {
		t.Fatal("issued cert not bound to the CLI public key")
	}
	// chains to the CA root
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pl.CABundlePEM) {
		t.Fatal("no CA bundle")
	}
	inter := x509.NewCertPool()
	if b, _ := pem.Decode(pl.ChainPEM); b != nil {
		ic, _ := x509.ParseCertificate(b.Bytes)
		inter.AddCert(ic)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("issued cert does not chain to CA: %v", err)
	}
}

func TestLoginServerDeniesNoRole(t *testing.T) {
	idp := newMockIdP(t, map[string]any{"email": "bob@example.com", "groups": []any{"contractors"}})
	caObj, be := testCA(t), testBackend(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ls := httptest.NewServer(NewServer(ctx, be, caObj).Handler())
	defer ls.Close()
	applyConnector(t, be, "default", engConnector(idp.server.URL, ls.URL+"/login/callback"))

	sealPub, _, _ := seal.GenerateKeys()
	idPub, _, _ := ed25519.GenerateKey(rand.Reader)
	q := driveLogin(t, ls.URL, sealPub, idPub)
	if q.Get("error") != "access_denied" {
		t.Fatalf("want error=access_denied, got %q (sealed=%q)", q.Get("error"), q.Get("sealed"))
	}
	if q.Get("sealed") != "" {
		t.Fatal("denied login must not return a sealed cert")
	}
}

func TestStartRejectsNonLoopbackRedirect(t *testing.T) {
	caObj, be := testCA(t), testBackend(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ls := httptest.NewServer(NewServer(ctx, be, caObj).Handler())
	defer ls.Close()
	sealPub, _, _ := seal.GenerateKeys()
	idPub, _, _ := ed25519.GenerateKey(rand.Reader)
	start := ls.URL + "/login/start?" + url.Values{
		"redirect": {"http://evil.example.com/callback"},
		"seal_key": {base64.RawURLEncoding.EncodeToString(sealPub[:])},
		"pubkey":   {base64.RawURLEncoding.EncodeToString(idPub)},
		"state":    {"s"},
	}.Encode()
	// don't follow redirects; we expect a 400, not a 302
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(start)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("non-loopback redirect must be 400, got %d", resp.StatusCode)
	}
}

func TestCallbackUnknownStateRejected(t *testing.T) {
	caObj, be := testCA(t), testBackend(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ls := httptest.NewServer(NewServer(ctx, be, caObj).Handler())
	defer ls.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(ls.URL + "/login/callback?state=never-issued&code=x")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown state must be 400, got %d", resp.StatusCode)
	}
}
```

- [ ] **Step 4: Run the tests to verify they fail**

Run: `go test ./internal/login/ -run TestLoginServer`
Expected: FAIL — `undefined: NewServer` / `undefined: sealedPayload`.

- [ ] **Step 5: Write `server.go`**

```go
// internal/login/server.go
package login

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"github.com/zufardhiyaulhaq/ochyros/internal/seal"
)

// usernameRe keeps the username a single safe SPIFFE path segment (permits email /
// preferred_username shapes; forbids '/', whitespace, control chars).
var usernameRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9._@+-]{0,253}[a-zA-Z0-9])?$`)

const sessionTTL = 3 * time.Minute

// sealedPayload is the JSON the control plane seals to the CLI's X25519 key.
type sealedPayload struct {
	CertPEM     []byte `json:"cert_pem"`
	ChainPEM    []byte `json:"chain_pem"`
	CABundlePEM []byte `json:"ca_bundle_pem"`
}

type session struct {
	cliRedirect  string
	sealPub      *[32]byte
	cliPubKey    ed25519.PublicKey
	cliState     string
	connector    string
	pkceVerifier string
	nonce        string
	expires      time.Time
}

type sessionStore struct {
	mu sync.Mutex
	m  map[string]*session
}

func newSessionStore() *sessionStore { return &sessionStore{m: map[string]*session{}} }

func (s *sessionStore) put(state string, sess *session) {
	s.mu.Lock()
	s.m[state] = sess
	s.mu.Unlock()
}

// take removes and returns the session for state, but only if present and unexpired
// (single-use; a replayed or stale state fails closed).
func (s *sessionStore) take(state string) (*session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.m[state]
	if !ok {
		return nil, false
	}
	delete(s.m, state)
	if time.Now().After(sess.expires) {
		return nil, false
	}
	return sess, true
}

func (s *sessionStore) sweep(now time.Time) {
	s.mu.Lock()
	for k, v := range s.m {
		if now.After(v.expires) {
			delete(s.m, k)
		}
	}
	s.mu.Unlock()
}

// oidcConn is a connector's resolved provider + oauth2 config (cached per name).
type oidcConn struct {
	conn     Connector
	provider *oidc.Provider
	cfg      oauth2.Config
}

type Server struct {
	baseCtx  context.Context
	b        backend.Backend
	ca       *ca.CA
	td       string
	sessions *sessionStore

	mu    sync.Mutex
	cache map[string]*oidcConn
}

// NewServer builds the login HTTP server. It runs a background sweep of expired login
// sessions that stops when ctx is cancelled; ctx is also the long-lived context used
// for OIDC discovery and JWKS key fetches, so it must outlive served requests.
func NewServer(ctx context.Context, b backend.Backend, caObj *ca.CA) *Server {
	s := &Server{
		baseCtx: ctx, b: b, ca: caObj, td: caObj.TrustDomain(),
		sessions: newSessionStore(), cache: map[string]*oidcConn{},
	}
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				s.sessions.sweep(now)
			}
		}
	}()
	return s
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/login/start", s.startHandler)
	mux.HandleFunc("/login/callback", s.callbackHandler)
	return mux
}

// resolve loads a connector (cached), running OIDC discovery once per name. The cache
// is process-lifetime; changing a connector needs a control-plane restart in M2d.
func (s *Server) resolve(name string) (*oidcConn, error) {
	s.mu.Lock()
	oc, ok := s.cache[name]
	s.mu.Unlock()
	if ok {
		return oc, nil
	}
	r, err := s.b.Get(s.baseCtx, Kind, name)
	if err != nil {
		return nil, err
	}
	var c Connector
	if err := json.Unmarshal(r.Spec, &c); err != nil {
		return nil, err
	}
	provider, err := oidc.NewProvider(s.baseCtx, c.Issuer)
	if err != nil {
		return nil, err
	}
	oc = &oidcConn{conn: c, provider: provider, cfg: oauth2.Config{
		ClientID: c.ClientID, ClientSecret: c.ClientSecret,
		Endpoint: provider.Endpoint(), RedirectURL: c.RedirectURL, Scopes: c.Scopes,
	}}
	s.mu.Lock()
	s.cache[name] = oc
	s.mu.Unlock()
	return oc, nil
}

func (s *Server) startHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if !isLoopback(q.Get("redirect")) {
		http.Error(w, "redirect must be loopback", http.StatusBadRequest)
		return
	}
	sealPub, err := decodeKey32(q.Get("seal_key"))
	if err != nil {
		http.Error(w, "bad seal_key", http.StatusBadRequest)
		return
	}
	pubBytes, err := base64.RawURLEncoding.DecodeString(q.Get("pubkey"))
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		http.Error(w, "bad pubkey", http.StatusBadRequest)
		return
	}
	cliState := q.Get("state")
	if cliState == "" {
		http.Error(w, "missing state", http.StatusBadRequest)
		return
	}
	name := q.Get("connector")
	if name == "" {
		name = "default"
	}
	oc, err := s.resolve(name)
	if err != nil {
		http.Error(w, "unknown connector", http.StatusBadRequest)
		return
	}
	oidcState, err := randToken()
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	nonce, err := randToken()
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	verifier := oauth2.GenerateVerifier()
	s.sessions.put(oidcState, &session{
		cliRedirect: q.Get("redirect"), sealPub: sealPub,
		cliPubKey: ed25519.PublicKey(pubBytes), cliState: cliState, connector: name,
		pkceVerifier: verifier, nonce: nonce, expires: time.Now().Add(sessionTTL),
	})
	authURL := oc.cfg.AuthCodeURL(oidcState, oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce))
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) callbackHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	sess, ok := s.sessions.take(q.Get("state"))
	if !ok {
		http.Error(w, "unknown or expired login", http.StatusBadRequest)
		return
	}
	fail := func(reason string) {
		u, _ := url.Parse(sess.cliRedirect)
		v := u.Query()
		v.Set("error", reason)
		v.Set("state", sess.cliState)
		u.RawQuery = v.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	}
	if e := q.Get("error"); e != "" {
		fail(e)
		return
	}
	oc, err := s.resolve(sess.connector)
	if err != nil {
		fail("server_error")
		return
	}
	tok, err := oc.cfg.Exchange(r.Context(), q.Get("code"), oauth2.VerifierOption(sess.pkceVerifier))
	if err != nil {
		fail("exchange_failed")
		return
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok || raw == "" {
		fail("no_id_token")
		return
	}
	idTok, err := oc.provider.Verifier(&oidc.Config{ClientID: oc.conn.ClientID}).Verify(r.Context(), raw)
	if err != nil {
		fail("invalid_token")
		return
	}
	if idTok.Nonce != sess.nonce {
		fail("bad_nonce")
		return
	}
	var claims map[string]any
	if err := idTok.Claims(&claims); err != nil {
		fail("bad_claims")
		return
	}
	username, _ := claims[oc.conn.UsernameClaim].(string)
	if !usernameRe.MatchString(username) {
		fail("bad_username")
		return
	}
	roles := ClaimsToRoles(claims, oc.conn.ClaimsToRoles)
	if len(roles) == 0 {
		log.Printf("login result=denied user=%q reason=no_role", username)
		fail("access_denied")
		return
	}
	id := identity.SpiffeID{TrustDomain: s.td, Kind: "user", ID: username}
	bundle, err := s.ca.SignUser(ca.UserCertRequest{PublicKey: sess.cliPubKey, ID: id, Roles: roles, Generation: 0})
	if err != nil {
		fail("issue_failed")
		return
	}
	payload, err := json.Marshal(sealedPayload{CertPEM: bundle.CertPEM, ChainPEM: bundle.ChainPEM, CABundlePEM: s.ca.TrustBundlePEM()})
	if err != nil {
		fail("server_error")
		return
	}
	sealed, err := seal.Seal(payload, sess.sealPub)
	if err != nil {
		fail("server_error")
		return
	}
	log.Printf("login result=ok user=%q roles=%v spiffe=%s", username, roles, id.String())
	u, _ := url.Parse(sess.cliRedirect)
	v := u.Query()
	v.Set("sealed", base64.RawURLEncoding.EncodeToString(sealed))
	v.Set("state", sess.cliState)
	u.RawQuery = v.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func isLoopback(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" {
		return false
	}
	h := u.Hostname()
	return h == "127.0.0.1" || h == "::1"
}

func decodeKey32(s string) (*[32]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("login: key must be 32 bytes")
	}
	var k [32]byte
	copy(k[:], b)
	return &k, nil
}

func randToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
```

- [ ] **Step 6: Run the tests to verify they pass**

Run: `go test -race ./internal/login/`
Expected: PASS (all connector + server tests: sealed cert issued & bound to the CLI key & chains to the CA; no-role → `access_denied`; non-loopback redirect → 400; unknown state → 400).

- [ ] **Step 7: Checkpoint**

Run `gofmt -l internal/login/`, `go vet ./internal/login/`, `go build ./...`. Clean. **Stop for review — do not commit.**

---

## Task 4: `ochyros auth --web-listen` — start the login server

**Files:** Modify `cmd/ochyros/auth.go`; Create `cmd/ochyros/auth_weblisten_test.go`

**Interfaces:**
- Consumes: `login.NewServer(ctx, be, caObj) *login.Server` + `(*login.Server).Handler() http.Handler` (Task 3), existing `serveGRPC`.
- Produces: a `--web-listen` flag (default `127.0.0.1:8080`, empty disables) + a `serveHTTP` helper.

- [ ] **Step 1: Write the failing integration test**

```go
// cmd/ochyros/auth_weblisten_test.go
package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

func TestAuthWebListenServesLoginStart(t *testing.T) {
	dir := t.TempDir()
	mtls, join, web := freePort(t), freePort(t), freePort(t)
	cmd := newAuthCmd()
	cmd.SetArgs([]string{
		"--trust-domain", "example.test",
		"--data", filepath.Join(dir, "d.db"),
		"--ca-dir", filepath.Join(dir, "ca"),
		"--bootstrap-out", filepath.Join(dir, "boot"),
		"--listen", mtls,
		"--join-listen", join,
		"--web-listen", web,
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- cmd.ExecuteContext(ctx) }()

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var resp *http.Response
	var err error
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		if resp, err = client.Get("http://" + web + "/login/start"); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		cancel()
		t.Fatalf("web listener never came up: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		cancel()
		t.Fatalf("GET /login/start (no params) want 400, got %d", resp.StatusCode)
	}
	cancel()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("auth returned error: %v", err)
	}
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `go test ./cmd/ochyros/ -run TestAuthWebListen`
Expected: FAIL — `--web-listen` is an unknown flag (`unknown flag: --web-listen`).

- [ ] **Step 3: Add the imports**

In `cmd/ochyros/auth.go`, extend the import block to add `context`, `net/http`, and the login package:

```go
import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"google.golang.org/grpc"

	"github.com/zufardhiyaulhaq/ochyros/internal/auth"
	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
	"github.com/zufardhiyaulhaq/ochyros/internal/join"
	"github.com/zufardhiyaulhaq/ochyros/internal/login"
)
```

- [ ] **Step 4: Add the `webListen` variable + flag**

Change the var line at the top of `newAuthCmd`:

```go
	var listen, joinListen, dataDir, caDir, outDir, trustDomain string
```
to:
```go
	var listen, joinListen, webListen, dataDir, caDir, outDir, trustDomain string
```

And register the flag alongside the others (near `--join-listen`):
```go
	cmd.Flags().StringVar(&webListen, "web-listen", "127.0.0.1:8080", "plain-HTTP login listener (empty to disable)")
```

- [ ] **Step 5: Start the login HTTP server as a third listener**

Replace this block:
```go
			joinLis, err := net.Listen("tcp", joinListen)
			if err != nil {
				mtlsLis.Close()
				return err
			}
			go func() {
				<-cmd.Context().Done()
				mtlsSrv.GracefulStop()
				joinSrv.GracefulStop()
			}()
			errc := make(chan error, 2)
			go func() { errc <- serveGRPC(mtlsSrv, mtlsLis) }()
			go func() { errc <- serveGRPC(joinSrv, joinLis) }()
			if err := <-errc; err != nil {
				return err
			}
			return nil
```
with:
```go
			joinLis, err := net.Listen("tcp", joinListen)
			if err != nil {
				mtlsLis.Close()
				return err
			}

			var httpSrv *http.Server
			var webLis net.Listener
			if webListen != "" {
				loginSrv := login.NewServer(cmd.Context(), be, caObj)
				httpSrv = &http.Server{Handler: loginSrv.Handler()}
				webLis, err = net.Listen("tcp", webListen)
				if err != nil {
					mtlsLis.Close()
					joinLis.Close()
					return err
				}
			}

			go func() {
				<-cmd.Context().Done()
				mtlsSrv.GracefulStop()
				joinSrv.GracefulStop()
				if httpSrv != nil {
					_ = httpSrv.Shutdown(context.Background())
				}
			}()
			errc := make(chan error, 3)
			go func() { errc <- serveGRPC(mtlsSrv, mtlsLis) }()
			go func() { errc <- serveGRPC(joinSrv, joinLis) }()
			if httpSrv != nil {
				go func() { errc <- serveHTTP(httpSrv, webLis) }()
			}
			if err := <-errc; err != nil {
				return err
			}
			return nil
```

- [ ] **Step 6: Add the `serveHTTP` helper**

Below the existing `serveGRPC` function in `cmd/ochyros/auth.go`:
```go
// serveHTTP runs s.Serve(lis), treating http.ErrServerClosed (returned after a
// graceful Shutdown) as a clean stop rather than an error.
func serveHTTP(s *http.Server, lis net.Listener) error {
	if err := s.Serve(lis); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
```

- [ ] **Step 7: Run to verify it passes**

Run: `go test -race ./cmd/ochyros/ -run TestAuthWebListen`
Expected: PASS (the web listener comes up and `/login/start` with no params returns 400).

- [ ] **Step 8: Checkpoint**

Run `gofmt -l cmd/ochyros/`, `go vet ./cmd/ochyros/`, `go build ./...`. Clean. **Stop for review — do not commit.**

---

## Task 5: `ochctl connectors` — create/list OIDC connectors

**Files:** Create `cmd/ochctl/connectors.go`, `cmd/ochctl/connectors_test.go`; Modify `cmd/ochctl/main.go`

**Interfaces:**
- Consumes: `login.Connector`/`login.ClaimRule`/`login.Kind` (Task 2), existing `dial`/`resourceClient` (`cmd/ochctl/client.go`), `apiv1`.
- Produces: `parseClaimRule(s string) (login.ClaimRule, error)`; `buildConnector(...) (login.Connector, error)`; `newConnectorsCmd(addr, credDir, serverName *string) *cobra.Command`.

- [ ] **Step 1: Write the failing tests**

```go
// cmd/ochctl/connectors_test.go
package main

import (
	"reflect"
	"testing"
)

func TestParseClaimRule(t *testing.T) {
	r, err := parseClaimRule("groups=eng-platform:developer,ops")
	if err != nil {
		t.Fatal(err)
	}
	if r.Claim != "groups" || r.Value != "eng-platform" || !reflect.DeepEqual(r.Roles, []string{"developer", "ops"}) {
		t.Fatalf("got %+v", r)
	}
}

func TestParseClaimRuleBad(t *testing.T) {
	for _, s := range []string{"", "novalue", "a=b", "a=:x", "=b:x", "a=b:"} {
		if _, err := parseClaimRule(s); err == nil {
			t.Fatalf("expected error for %q", s)
		}
	}
}

func TestBuildConnector(t *testing.T) {
	c, err := buildConnector("https://idp", "cid", "sec", "http://127.0.0.1:8080/login/callback",
		[]string{"openid", "groups"}, "email", []string{"groups=eng:dev"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Issuer != "https://idp" || c.UsernameClaim != "email" || len(c.ClaimsToRoles) != 1 {
		t.Fatalf("got %+v", c)
	}
	if c.ClaimsToRoles[0].Roles[0] != "dev" {
		t.Fatalf("bad rule %+v", c.ClaimsToRoles[0])
	}
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `go test ./cmd/ochctl/ -run 'ClaimRule|BuildConnector'`
Expected: FAIL — `undefined: parseClaimRule` / `undefined: buildConnector`.

- [ ] **Step 3: Write `connectors.go`**

```go
// cmd/ochctl/connectors.go
package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/zufardhiyaulhaq/ochyros/internal/login"
)

// parseClaimRule parses "claim=value:role1,role2". value must not contain ':'.
func parseClaimRule(s string) (login.ClaimRule, error) {
	eq := strings.IndexByte(s, '=')
	colon := strings.IndexByte(s, ':')
	if eq <= 0 || colon <= eq+1 || colon == len(s)-1 {
		return login.ClaimRule{}, fmt.Errorf("claim rule must be claim=value:role1,role2: %q", s)
	}
	return login.ClaimRule{Claim: s[:eq], Value: s[eq+1 : colon], Roles: strings.Split(s[colon+1:], ",")}, nil
}

func buildConnector(issuer, clientID, clientSecret, redirectURL string, scopes []string, usernameClaim string, claimRules []string) (login.Connector, error) {
	c := login.Connector{
		Issuer: issuer, ClientID: clientID, ClientSecret: clientSecret,
		RedirectURL: redirectURL, Scopes: scopes, UsernameClaim: usernameClaim,
	}
	for _, cr := range claimRules {
		r, err := parseClaimRule(cr)
		if err != nil {
			return login.Connector{}, err
		}
		c.ClaimsToRoles = append(c.ClaimsToRoles, r)
	}
	return c, nil
}

func newConnectorsCmd(addr, credDir, serverName *string) *cobra.Command {
	connectors := &cobra.Command{Use: "connectors", Short: "Manage OIDC connectors"}

	var name, issuer, clientID, clientSecret, redirectURL, usernameClaim string
	var scopes, claimRules []string
	add := &cobra.Command{Use: "add", Short: "Create or update an OIDC connector", RunE: func(cmd *cobra.Command, _ []string) error {
		conn, err := buildConnector(issuer, clientID, clientSecret, redirectURL, scopes, usernameClaim, claimRules)
		if err != nil {
			return err
		}
		spec, err := json.Marshal(conn)
		if err != nil {
			return err
		}
		c, err := dial(*addr, *credDir, *serverName)
		if err != nil {
			return err
		}
		defer c.Close()
		if _, err := resourceClient(c).Apply(cmd.Context(), &apiv1.ApplyRequest{
			Resource: &apiv1.Resource{Kind: login.Kind, Name: name, Spec: spec}}); err != nil {
			return err
		}
		fmt.Printf("connector %s applied (issuer=%s)\n", name, issuer)
		return nil
	}}
	add.Flags().StringVar(&name, "name", "default", "connector name")
	add.Flags().StringVar(&issuer, "issuer", "", "OIDC issuer URL")
	add.Flags().StringVar(&clientID, "client-id", "", "OAuth client id")
	add.Flags().StringVar(&clientSecret, "client-secret", "", "OAuth client secret")
	add.Flags().StringVar(&redirectURL, "redirect-url", "http://127.0.0.1:8080/login/callback", "control-plane callback URL")
	add.Flags().StringSliceVar(&scopes, "scopes", []string{"openid", "email", "profile", "groups"}, "OIDC scopes")
	add.Flags().StringVar(&usernameClaim, "username-claim", "email", "claim used as the username")
	add.Flags().StringArrayVar(&claimRules, "claim-to-role", nil, "claim=value:role1,role2 (repeatable)")
	_ = add.MarkFlagRequired("issuer")
	_ = add.MarkFlagRequired("client-id")

	ls := &cobra.Command{Use: "ls", Short: "List OIDC connectors", RunE: func(cmd *cobra.Command, _ []string) error {
		c, err := dial(*addr, *credDir, *serverName)
		if err != nil {
			return err
		}
		defer c.Close()
		resp, err := resourceClient(c).List(cmd.Context(), &apiv1.ListRequest{Kind: login.Kind})
		if err != nil {
			return err
		}
		for _, r := range resp.Resources {
			var conn login.Connector
			_ = json.Unmarshal(r.Spec, &conn)
			fmt.Printf("%s\tissuer=%s\tclient_id=%s\n", r.Name, conn.Issuer, conn.ClientID)
		}
		return nil
	}}

	connectors.AddCommand(add, ls)
	return connectors
}
```

- [ ] **Step 4: Register the command in `main.go`**

In `cmd/ochctl/main.go`, change:
```go
	root.AddCommand(apply, get, list, watch, newTokensCmd(&addr, &credDir, &serverName), newCAPinCmd(&credDir))
```
to:
```go
	root.AddCommand(apply, get, list, watch, newTokensCmd(&addr, &credDir, &serverName), newCAPinCmd(&credDir), newConnectorsCmd(&addr, &credDir, &serverName))
```

- [ ] **Step 5: Run to verify tests pass + it builds**

Run: `go test -race ./cmd/ochctl/ && go build ./cmd/ochctl/`
Expected: PASS + build clean. Manual sanity: `go run ./cmd/ochctl connectors add --help` lists the flags.

- [ ] **Step 6: Checkpoint**

Run `gofmt -l cmd/ochctl/`, `go vet ./cmd/ochctl/`. Clean. **Stop for review — do not commit.**

---

## Task 6: `internal/login` client (`RunLogin`) + `cmd/och` (`och login`)

**Files:** Create `internal/login/client.go`, `internal/login/client_test.go`, `cmd/och/main.go`, `cmd/och/login.go`, `cmd/och/browser.go`; Modify `Makefile`

**Interfaces:**
- Consumes: `internal/enroll` (`Identity`, `ReplaceIdentity`, `LoadIdentity`), `internal/seal` (`GenerateKeys`, `Open`), same-package `sealedPayload`/`randToken` (Task 3), the login server (Task 3), test helpers (Task 3), `engConnector` (Task 3 `server_test.go`).
- Produces: `type LoginConfig struct { WebAddress, Connector, IdentityDir string; Timeout time.Duration }`; `func RunLogin(ctx context.Context, cfg LoginConfig, open func(url string) error) (*enroll.Identity, error)`; `och login` binary.

- [ ] **Step 1: Write the failing client tests**

```go
// internal/login/client_test.go
package login

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunLoginPersistsIdentity(t *testing.T) {
	idp := newMockIdP(t, map[string]any{"email": "carol@example.com", "groups": []any{"eng"}})
	caObj, be := testCA(t), testBackend(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ls := httptest.NewServer(NewServer(ctx, be, caObj).Handler())
	defer ls.Close()
	applyConnector(t, be, "default", engConnector(idp.server.URL, ls.URL+"/login/callback"))

	dir := t.TempDir()
	id, err := RunLogin(ctx, LoginConfig{WebAddress: ls.URL, IdentityDir: dir},
		func(u string) error { go func() { _, _ = http.Get(u) }(); return nil })
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(id.CertPEM)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.URIs[0].String() != "spiffe://example.test/user/carol@example.com" {
		t.Fatalf("bad SPIFFE: %v", leaf.URIs)
	}
	if _, ok := leaf.PublicKey.(ed25519.PublicKey); !ok {
		t.Fatal("leaf is not ed25519")
	}
	if _, err := os.Stat(filepath.Join(dir, "tls.key")); err != nil {
		t.Fatalf("identity not persisted: %v", err)
	}
}

func TestRunLoginDeniedNoRole(t *testing.T) {
	idp := newMockIdP(t, map[string]any{"email": "dan@example.com", "groups": []any{"contractors"}})
	caObj, be := testCA(t), testBackend(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ls := httptest.NewServer(NewServer(ctx, be, caObj).Handler())
	defer ls.Close()
	applyConnector(t, be, "default", engConnector(idp.server.URL, ls.URL+"/login/callback"))

	_, err := RunLogin(ctx, LoginConfig{WebAddress: ls.URL, IdentityDir: t.TempDir()},
		func(u string) error { go func() { _, _ = http.Get(u) }(); return nil })
	if err == nil || !strings.Contains(err.Error(), "access_denied") {
		t.Fatalf("want access_denied error, got %v", err)
	}
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `go test ./internal/login/ -run TestRunLogin`
Expected: FAIL — `undefined: RunLogin` / `undefined: LoginConfig`.

- [ ] **Step 3: Write `client.go`**

```go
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
	"time"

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

	keyDER, err := x509.MarshalPKCS8PrivateKey(idPriv)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certChain := append(append([]byte{}, pl.CertPEM...), pl.ChainPEM...)
	if err := enroll.ReplaceIdentity(cfg.IdentityDir, certChain, keyPEM, pl.CABundlePEM); err != nil {
		return nil, err
	}
	return enroll.LoadIdentity(cfg.IdentityDir)
}
```

- [ ] **Step 4: Run to verify the client tests pass**

Run: `go test -race ./internal/login/ -run TestRunLogin`
Expected: PASS (identity persisted with a SPIFFE user SAN + leaf bound to the generated key; no-role → `access_denied` error).

- [ ] **Step 5: Write the `och` binary**

```go
// cmd/och/main.go
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
)

func newRootCmd() *cobra.Command {
	root := &cobra.Command{Use: "och", Short: "Ochyros user CLI"}
	root.SilenceUsage, root.SilenceErrors = true, true
	root.AddCommand(newLoginCmd())
	return root
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := newRootCmd().ExecuteContext(ctx); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
```

```go
// cmd/och/login.go
package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"time"

	"github.com/spf13/cobra"
	"github.com/zufardhiyaulhaq/ochyros/internal/login"
)

func newLoginCmd() *cobra.Command {
	var cfg login.LoginConfig
	var noBrowser bool
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Authenticate via SSO and obtain a user certificate",
		RunE: func(cmd *cobra.Command, _ []string) error {
			open := openBrowser
			if noBrowser {
				open = func(u string) error {
					fmt.Printf("Open this URL to log in:\n\n  %s\n\n", u)
					return nil
				}
			}
			id, err := login.RunLogin(cmd.Context(), cfg, open)
			if err != nil {
				return err
			}
			block, _ := pem.Decode(id.CertPEM)
			leaf, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return err
			}
			fmt.Printf("logged in as %s (expires %s)\n", leaf.URIs[0], leaf.NotAfter.Format(time.RFC3339))
			return nil
		},
	}
	cmd.Flags().StringVar(&cfg.WebAddress, "web-address", "http://127.0.0.1:8080", "control-plane login server")
	cmd.Flags().StringVar(&cfg.Connector, "connector", "default", "oidc connector name")
	cmd.Flags().StringVar(&cfg.IdentityDir, "identity-dir", "./user-identity", "where to persist the user identity")
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "print the URL instead of opening a browser")
	return cmd
}
```

```go
// cmd/och/browser.go
package main

import (
	"os/exec"
	"runtime"
)

// openBrowser opens url in the platform default browser.
func openBrowser(url string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", url).Start()
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	default:
		return exec.Command("xdg-open", url).Start()
	}
}
```

- [ ] **Step 6: Add `och` to the Makefile build target**

In `Makefile`, change the `build` target:
```make
build:
	go build -o bin/ochyros ./cmd/ochyros
	go build -o bin/ochctl ./cmd/ochctl
```
to:
```make
build:
	go build -o bin/ochyros ./cmd/ochyros
	go build -o bin/ochctl ./cmd/ochctl
	go build -o bin/och ./cmd/och
```

- [ ] **Step 7: Build everything**

Run: `go build ./... && make build`
Expected: `bin/och` produced; all packages build.

- [ ] **Step 8: Checkpoint**

Run `gofmt -l internal/login/ cmd/och/`, `go vet ./internal/login/ ./cmd/och/`. Clean. **Stop for review — do not commit.**

---

## Task 7: End-to-end integration + demo doc

**Files:** Create `internal/login/integration_test.go`, `docs/demo/m2d-login.md`

**Interfaces:**
- Consumes: `RunLogin` (Task 6), `NewServer` (Task 3), test helpers + `engConnector` (Task 3), `internal/auth` (`RunBootstrap`, `Bootstrap`, `ServerTLS`, `New`), `apiv1` (`ResourceServiceClient`), `grpc`/`credentials`.
- Produces: proof that a login-issued user cert authenticates an mTLS `ResourceService` call; a manual demo doc.

- [ ] **Step 1: Write the failing integration test**

```go
// internal/login/integration_test.go
package login

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/zufardhiyaulhaq/ochyros/internal/auth"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func TestLoginThenMTLSProof(t *testing.T) {
	idp := newMockIdP(t, map[string]any{"email": "eve@example.com", "groups": []any{"eng"}})

	caDir, bootOut := t.TempDir(), t.TempDir()
	caObj, err := auth.RunBootstrap(auth.Bootstrap{CADir: caDir, OutDir: bootOut, TrustDomain: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	be := testBackend(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ls := httptest.NewServer(NewServer(ctx, be, caObj).Handler())
	defer ls.Close()
	applyConnector(t, be, "default", engConnector(idp.server.URL, ls.URL+"/login/callback"))

	serverCert, err := os.ReadFile(filepath.Join(bootOut, "server.crt"))
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := os.ReadFile(filepath.Join(bootOut, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := auth.ServerTLS(caObj, serverCert, serverKey)
	if err != nil {
		t.Fatal(err)
	}
	authSrv := auth.New(be, caObj, tlsCfg)
	mtlsLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = authSrv.Serve(mtlsLis) }()
	defer authSrv.Stop()

	dir := t.TempDir()
	id, err := RunLogin(ctx, LoginConfig{WebAddress: ls.URL, IdentityDir: dir},
		func(u string) error { go func() { _, _ = http.Get(u) }(); return nil })
	if err != nil {
		t.Fatalf("login: %v", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(id.CABundlePEM) {
		t.Fatal("no CA bundle")
	}
	tc := &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{id.TLS}, RootCAs: pool,
		ServerName: "localhost", CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
	conn, err := grpc.NewClient(mtlsLis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(tc)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := apiv1.NewResourceServiceClient(conn).List(ctx, &apiv1.ListRequest{Kind: Kind}); err != nil {
		t.Fatalf("mTLS proof with the login-issued user cert failed: %v", err)
	}
}
```

- [ ] **Step 2: Run to verify it fails, then passes**

Run: `go test -race ./internal/login/ -run TestLoginThenMTLSProof`
Expected: it compiles and PASSES against the code from Tasks 1–6 (no new production code — this task is the acceptance test). If it fails, the failure is a real integration defect to fix before proceeding.

- [ ] **Step 3: Write the demo doc**

Create `docs/demo/m2d-login.md` with this content:

```
# Demo — M2d: `och login` (SSO / OIDC)

A human logs in via an external OIDC provider and receives a short-lived user
certificate, delivered by a sealed-box localhost callback (the browser only ever
carries ciphertext).

Needs an OIDC provider you control (Google, Okta, Keycloak, Dex, ...). Register an
application with redirect URI `http://127.0.0.1:8080/login/callback`, and note its
issuer URL, client id, client secret, and the claim carrying group membership.

## 1. Build

    make build      # bin/ochyros, bin/ochctl, bin/och

## 2. Start the control plane (with the login listener)

    bin/ochyros auth --trust-domain example.test --web-listen 127.0.0.1:8080

Bootstrap writes ./bootstrap/{admin.crt,admin.key,ca.crt}; auth listens on :8444
(mTLS), :8443 (join), :8080 (login HTTP).

## 3. Register the OIDC connector (admin)

    bin/ochctl connectors add \
      --name default \
      --issuer https://YOUR-IDP/ \
      --client-id YOUR_CLIENT_ID \
      --client-secret YOUR_CLIENT_SECRET \
      --redirect-url http://127.0.0.1:8080/login/callback \
      --username-claim email \
      --claim-to-role 'groups=engineering:developer'

    bin/ochctl connectors ls

## 4. Log in (human)

    bin/och login --web-address http://127.0.0.1:8080 --no-browser

Open the printed URL and authenticate at the IdP. On success:

    logged in as spiffe://example.test/user/you@example.com (expires 2026-...T...Z)

The identity is written to ./user-identity/{tls.crt,tls.key,ca.crt}. A user whose
claims match no --claim-to-role rule is denied:

    login: denied by control plane: access_denied

## What to notice

- The certificate is sealed to the CLI's ephemeral X25519 key; the browser only ever
  carries ciphertext.
- The CLI verifies the returned cert's public key equals the key it generated before
  persisting.
- The 12h user cert then authenticates mTLS calls to the control plane (:8444).

## In-repo end-to-end (no external IdP)

The integration test runs the whole flow against an in-process mock OIDC provider:

    go test -race ./internal/login/ -run TestLoginThenMTLSProof
```

- [ ] **Step 4: Final verification**

Run: `go test -race ./... && gofmt -l . && go vet ./... && make build`
Expected: all tests PASS; `gofmt -l .` empty; `go vet` clean; `bin/och` built.

- [ ] **Step 5: Checkpoint**

**Stop for review — do not commit.** M2d is complete: `internal/seal`, `internal/login` (connector + server + client), `ochyros auth --web-listen`, `ochctl connectors`, and `och login`, with the full sealed-box OIDC login flow tested end-to-end against a mock IdP.

---

## Notes for the executor

- **NO COMMIT.** Every checkpoint is a stop-for-review, not a `git commit`.
- **No proto/buf regeneration** — M2d adds no gRPC service.
- **Dep pinning:** after Task 3's `go get`, record the resolved versions of `github.com/coreos/go-oidc/v3` and `golang.org/x/oauth2` in the checkpoint note; do not bump other modules.
- **go-oidc gotcha:** pass the long-lived `NewServer` context (not a per-request context) to `oidc.NewProvider` — the provider's remote JWKS key set reuses it for background key fetches. This is why `resolve` uses `s.baseCtx`.
- **oauth2 client auth:** `Exchange` sends the client id/secret via HTTP Basic by default; the mock IdP's `/token` reads `client_id` from the form or Basic auth, so `aud` matches the verifier's expected client id.
