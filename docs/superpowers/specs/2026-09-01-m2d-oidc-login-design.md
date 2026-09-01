# M2d — `och login` (SSO / OIDC) Design

**Status:** approved (brainstorm), not yet implemented.
**Milestone:** M2d — the human-login slice of M2 (see `docs/MILESTONE.md`, M2). Builds on M2a (control plane, two-tier CA, `SignUser`), M2b (enrollment, on-disk identity + crash-safe persistence), M2c (`ReplaceIdentity`, generation record — host-only).
**Architecture references:** decisions D-07 (humans re-authenticate, they do not renew), D-14 (no matching claim → deny), D-23c (the CA takes only the caller's public key), D-25a (trust domain immutable). Credential-lifecycle doc `docs/architecture/05-credential-lifecycle.md`.

## 1. Goal & scope

Let a human run **`och login`**, authenticate to an external **OIDC** identity provider in their browser, and receive a short-lived **user certificate** (`spiffe://<td>/user/<username>`, 12h) persisted locally — the counterpart to M2b/M2c's *machine* identity. This is the "identity-aware" leg of the platform: a person proves who they are to an IdP the operator already trusts, and the control plane's CA mints a cert for that person.

The transport is a **sealed-box localhost-callback** flow (the pattern `tsh`/`kubectl oidc` use, hardened): the CLI holds the private key, the browser only ever carries a **ciphertext** sealed to the CLI's ephemeral public key, so the issued credential cannot be read by the browser, the IdP, or anything watching the redirect.

**In scope (this slice — an OIDC-only walking skeleton):**
- A backend **`oidc_connector`** resource (issuer, client id/secret, redirect, scopes, claim→role rules, username claim) created by `ochctl connectors add`.
- A plain-HTTP **login web listener** on the control plane (`ochyros auth --web-listen`) serving `/login/start` and `/login/callback`, using **go-oidc/v3 + x/oauth2** with **PKCE (S256) + state + nonce** and full ID-token validation.
- `internal/seal` — NaCl `crypto_box_seal` (anonymous sealed box) helpers.
- Client **`och login`** (`cmd/och`) + `login.RunLogin`: bind a localhost callback, open the browser, receive+unseal the sealed cert, **verify the returned cert's public key is our own**, persist the user identity (reusing M2b/M2c's crash-safe writer).
- Claims → roles mapping (`ClaimsToRoles`), **deny when no rule matches** (D-14).
- Tests against an **in-process mock OIDC provider**; a demo doc.

**Explicitly out of scope (later increments):**
- **SAML** and any non-OIDC connector (D-07 lists SSO generally; M2d ships OIDC only).
- **Proxy-fronting / HTTPS** for the web listener — M2d serves plain HTTP on loopback; TLS termination + the public proxy are a later milestone. The callback and start endpoints are loopback-only in M2d.
- **RBAC / role embedding.** Roles are computed and used as a **gate** (no matching role → login denied), but are **not embedded in the issued cert** — `ca.SignUser` currently ignores `Roles` (see §7). Cert-embedded roles + enforcement are M4.
- **Client-secret encryption at rest.** The `oidc_connector` stores `client_secret` in the backend spec in plaintext for M2d (same trust level as the existing token secret-hash / CA keys on the control-plane host). Encryption-at-rest / external secret refs are deferred. Noted as a known limitation.
- OS keychain / platform credential stores (M2d writes files, like the agent), `kube login` / app-specific creds, WebAuthn/MFA step-up (the IdP handles MFA), device-code flow for headless hosts, refresh tokens (humans re-login; D-07), a real audit sink (M2d logs to stdout).

## 2. Architecture

One new listener (plain HTTP) on the control plane and one new client binary. The mTLS `:8444` and join `:8443` listeners are untouched. The CLI keypair never leaves the CLI; the browser only ferries opaque values.

```
  och login (CLI)                     browser            control plane :8080 (HTTP)         IdP (OIDC)
  ─ gen Ed25519 identity key
  ─ gen X25519 seal key (pub Sp)
  ─ bind 127.0.0.1:<port>/callback
  ─ open ─────────────────────────▶  GET /login/start?redirect=127.0.0.1:<port>
                                        &seal_key=Sp&pubkey=IDpub&state=CS&connector=default
                                                     │  validate redirect is loopback
                                                     │  load oidc_connector; build provider+PKCE+nonce
                                                     │  store session[OS]={CS,Sp,IDpub,verifier,nonce,…}
                                     ◀── 302 ────────┘  → IdP /authorize?...&state=OS&code_challenge&nonce
      user authenticates at IdP ───▶ (IdP) ───────────────────────────────────────────────▶ /authorize
                                     ◀── 302 (code, state=OS) ───────────────────────────────┘
                                        GET /login/callback?code&state=OS ──▶ control plane
                                                     │  take session[OS] (single-use, ≤3min)
                                                     │  Exchange(code, PKCE verifier)  ──▶ IdP /token
                                                     │  Verify id_token (JWKS, aud, exp) ─▶ IdP /jwks
                                                     │  check nonce; username claim; ClaimsToRoles
                                                     │  no role → 302 …/callback?error=access_denied
                                                     │  SignUser(IDpub, spiffe://td/user/<u>, 12h)
                                                     │  seal({cert,chain,bundle}) to Sp  → SEALED
      GET 127.0.0.1:<port>/callback?sealed=SEALED&state=CS ◀── 302 ─────────┘
  ─ verify state==CS
  ─ seal.Open(SEALED) with seal priv → {cert,chain,bundle}
  ─ verify leaf.PublicKey == IDpub          ← the credential is bound to OUR key
  ─ ReplaceIdentity(dir, cert+chain, IDpriv, bundle)
  "logged in as spiffe://td/user/<u> (expires 12h)"
```

**New/changed packages:**

| Package | Responsibility |
|---|---|
| `internal/seal` | NaCl sealed box: `GenerateKeys`, `Seal` (anonymous, to a recipient X25519 pub), `Open` |
| `internal/login` (connector.go) | `oidc_connector` resource model + `ClaimsToRoles` (deny on no match) |
| `internal/login` (server.go) | login session store + `StartHandler`/`CallbackHandler` (go-oidc + oauth2, PKCE/state/nonce, `SignUser`, seal) |
| `internal/login` (client.go) | `RunLogin` — bind localhost callback, drive the browser, unseal, verify-pubkey, persist |
| `cmd/och` | `och login` binary (browser opener; `--no-browser`) |
| `cmd/ochctl/connectors.go` | `ochctl connectors add` / `ls` (create/list `oidc_connector`) |
| `cmd/ochyros/auth.go` | `--web-listen` — start the login HTTP server alongside mTLS + join |

**New dependencies (all pure-Go, `CGO_ENABLED=0`-clean):**
`github.com/coreos/go-oidc/v3` (ID-token validation + discovery/JWKS), `golang.org/x/oauth2` (auth-code + PKCE helpers). `golang.org/x/crypto` (already an indirect dep at v0.55.0 — `nacl/box`) moves to **direct**. `github.com/go-jose/go-jose/v4` comes transitively via go-oidc. Pin whatever `go get …@latest` resolves; commit `go.mod`/`go.sum`.

**Reused unchanged:** `ca.SignUser` (12h user leaf), `ca.CA.TrustBundlePEM`/`TrustDomain`, `identity.SpiffeID`, the backend + `ResourceService` (connector CRUD + the mTLS proof), and `enroll`'s on-disk identity infrastructure — `Identity`, `WriteIdentity`, `ReplaceIdentity` (crash-safe, from M2c), `LoadIdentity`. `RunLogin` returns `*enroll.Identity`. (The identity-on-disk helpers are generic; `internal/login` importing `internal/enroll` is acyclic — `enroll` does not import `login`. Extracting them to a shared package is a deferred cleanup, not M2d scope.)

## 3. Sealed box (`internal/seal`)

Anonymous sealed box (NaCl `crypto_box_seal`): the sender needs only the recipient's X25519 public key and generates an ephemeral sender keypair internally, so a captured ciphertext reveals nothing without the recipient's private key, and there is no sender identity to forge. Thin wrappers over `golang.org/x/crypto/nacl/box`:

```go
// GenerateKeys returns a fresh X25519 keypair for receiving a sealed box.
func GenerateKeys() (pub, priv *[32]byte, err error)            // box.GenerateKey(rand.Reader)

// Seal encrypts msg to recipientPub as an anonymous sealed box.
func Seal(msg []byte, recipientPub *[32]byte) ([]byte, error)   // box.SealAnonymous(nil, msg, recipientPub, rand.Reader)

// Open decrypts a sealed box addressed to (pub, priv). ok=false on any failure.
func Open(sealed []byte, pub, priv *[32]byte) (msg []byte, ok bool)  // box.OpenAnonymous(nil, sealed, pub, priv)
```
Tests: round-trip `Open(Seal(m, pub), pub, priv) == m`; a tampered ciphertext → `ok=false`; opening with the wrong keypair → `ok=false`.

## 4. Connector model + claims→roles (`internal/login/connector.go`)

Backend resource `kind="oidc_connector"`, `name=<connector id>` (default `default`), `spec` = JSON:

```go
const Kind = "oidc_connector"

type ClaimRule struct {
	Claim string   `json:"claim"`   // e.g. "groups"
	Value string   `json:"value"`   // e.g. "eng-platform"
	Roles []string `json:"roles"`   // roles granted when Claim contains Value
}

type Connector struct {
	Issuer        string      `json:"issuer"`         // OIDC issuer URL (discovery base)
	ClientID      string      `json:"client_id"`
	ClientSecret  string      `json:"client_secret"`  // plaintext in M2d (see §1 out-of-scope)
	RedirectURL   string      `json:"redirect_url"`   // control-plane callback, e.g. http://127.0.0.1:8080/login/callback
	Scopes        []string    `json:"scopes"`         // default ["openid","email","profile","groups"]
	UsernameClaim string      `json:"username_claim"` // default "email"
	ClaimsToRoles []ClaimRule `json:"claims_to_roles"`
}

// ClaimsToRoles returns the union (deduped, stable order) of roles whose rule's
// Claim contains Value. A claim value may be a string or a list; both are handled.
// An empty result means DENY (D-14) — the caller must reject the login.
func ClaimsToRoles(claims map[string]any, rules []ClaimRule) []string
```
`ClaimsToRoles` reads `claims[rule.Claim]`, which OIDC delivers as a `string`, `[]string`, or `[]any` (e.g. `groups`); it matches `rule.Value` against the string or any list element. Roles accumulate across matching rules, deduped, in first-seen order. **Empty result → deny** is enforced by the callback, not swallowed here.

Tests: a group list containing a mapped value → its roles; multiple matching rules → union+dedupe; a scalar claim match; no matching rule → empty slice; a missing claim → empty slice.

## 5. Login server (`internal/login/server.go`)

```go
type Server struct { /* backend, ca, session store, per-connector provider cache (mutex) */ }

// NewServer builds the login HTTP handler. b supplies oidc_connector resources;
// caObj mints the user cert; td is caObj.TrustDomain().
func NewServer(b backend.Backend, caObj *ca.CA) *Server
func (s *Server) Handler() http.Handler   // registers /login/start and /login/callback
```

**Session store** (in-memory, keyed by the OIDC `state`):
```go
type session struct {
	cliRedirect  string           // http://127.0.0.1:<port>/callback (validated loopback)
	sealPub      *[32]byte        // CLI X25519 public key (seal recipient)
	cliPubKey    ed25519.PublicKey// CLI identity public key (cert is bound to this)
	cliState     string           // opaque; echoed back so the CLI can correlate
	connector    string           // connector name, to reload config at callback
	pkceVerifier string
	nonce        string
	expires      time.Time        // now + 3 min
}
```
A `sync.Mutex`-guarded `map[string]*session`. `put` sets `expires`; `take(state)` deletes and returns the entry only if unexpired (single-use). A `time.Ticker` sweep (every minute, started by `NewServer`) bounds memory from abandoned logins. State/nonce/verifier are 256-bit `crypto/rand` values (base64url).

**Provider cache:** per connector name, `NewServer` lazily builds and caches `(*oidc.Provider, oauth2.Config)` (discovery is a network round-trip). The cache is process-lifetime; changing a connector requires a control-plane restart in M2d (noted).

**`StartHandler` (`GET /login/start`):**
1. Parse `redirect`, `seal_key` (base64url 32-byte X25519 pub), `pubkey` (base64url 32-byte Ed25519 pub), `state` (`cli_state`), `connector` (default `default`).
2. **Validate `redirect`**: parseable URL, scheme `http`, host is `127.0.0.1` (or `[::1]`) — reject anything else `400`. This is the anti-open-redirect guard: the sealed cert is only ever sent to loopback.
3. Decode `seal_key`→`[32]byte`, `pubkey`→`ed25519.PublicKey` (len 32) — malformed → `400`.
4. `Get` the `oidc_connector`; build/fetch the cached provider + `oauth2.Config{ClientID, ClientSecret, Endpoint: provider.Endpoint(), RedirectURL: conn.RedirectURL, Scopes}`. Missing connector → `400`.
5. Generate `oidcState`, `pkceVerifier := oauth2.GenerateVerifier()`, `nonce`; `sessions.put(oidcState, session{…})`.
6. `302` → `cfg.AuthCodeURL(oidcState, oauth2.S256ChallengeOption(pkceVerifier), oidc.Nonce(nonce))`.

**`CallbackHandler` (`GET /login/callback`):**
1. Read `state`, `code`, `error`. `sess := sessions.take(state)` — unknown/expired → `400` plain page (we cannot safely redirect without a known `cliRedirect`).
2. If the IdP returned `error` → `302 → sess.cliRedirect?error=<err>&state=<cliState>`.
3. Rebuild the connector + config (cached). `tok, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(sess.pkceVerifier))` — error → redirect `?error=exchange_failed`.
4. `raw, _ := tok.Extra("id_token").(string)`; empty → `?error=no_id_token`.
5. `idTok, err := provider.Verifier(&oidc.Config{ClientID: conn.ClientID}).Verify(ctx, raw)` — validates JWKS signature, `iss`, `aud`, `exp`. Error → `?error=invalid_token`.
6. `idTok.Nonce != sess.nonce` → `?error=bad_nonce` (replay guard).
7. `idTok.Claims(&claims)`; `username := claims[conn.UsernameClaim]` (string). Validate against `usernameRe` (below); empty/invalid → `?error=bad_username`.
8. `roles := ClaimsToRoles(claims, conn.ClaimsToRoles)`; `len(roles)==0` → log `login result=denied user=<u> reason=no_role` + `302 …?error=access_denied` (D-14).
9. `id := identity.SpiffeID{TrustDomain: td, Kind: "user", ID: username}`; `bundle := ca.SignUser(ca.UserCertRequest{PublicKey: sess.cliPubKey, ID: id, Roles: roles, Generation: 0})`. (`Roles` is passed for forward-compat; `SignUser` ignores it today — §7. `Generation: 0`: users re-authenticate, so no generation record and no replay tracking for user certs — `gen.Reset` stays host-only.)
10. `payload := json.Marshal({cert_pem, chain_pem, ca_bundle_pem})`; `sealed := seal.Seal(payload, sess.sealPub)`; `302 → sess.cliRedirect?sealed=<base64url>&state=<cliState>`.
11. Log `login result=ok user=<u> roles=<…> spiffe=<id>`.

`usernameRe` = `^[a-zA-Z0-9]([a-zA-Z0-9._@+-]{0,253}[a-zA-Z0-9])?$` — permits email / `preferred_username` shapes, forbids `/`, whitespace, and control chars so the value is a safe single SPIFFE path segment.

## 6. Client (`internal/login/client.go`) + `cmd/och`

```go
type LoginConfig struct {
	WebAddress  string        // control-plane login base, e.g. http://127.0.0.1:8080
	Connector   string        // default "default"
	IdentityDir string        // where to persist the user identity
	Timeout     time.Duration // default 3 min
}

// RunLogin drives an interactive OIDC login and persists the resulting user identity.
// It generates an Ed25519 identity key + an X25519 seal key, binds a loopback callback,
// calls open(startURL) (browser in prod; an HTTP driver in tests), waits for the sealed
// cert, unseals it, verifies the returned leaf's public key is the identity key it
// generated, and ReplaceIdentity-persists it. Returns the loaded identity.
func RunLogin(ctx context.Context, cfg LoginConfig, open func(url string) error) (*enroll.Identity, error)
```
Steps: (1) `ed25519.GenerateKey` (identity), `seal.GenerateKeys` (seal). (2) `net.Listen("tcp","127.0.0.1:0")`; `cliRedirect = http://127.0.0.1:<port>/callback`. (3) `cliState` = 256-bit random. (4) an `http.Server` on that listener whose `/callback` reads `sealed`/`state`/`error`, checks `state==cliState`, sends the result on a buffered channel, and writes a "you may close this tab" page. (5) build `startURL = WebAddress + "/login/start?" + {redirect, seal_key=b64(sealPub), pubkey=b64(idPub), state=cliState, connector}`. (6) `go srv.Serve`; `defer srv.Shutdown`. (7) `open(startURL)`. (8) `select` on the result channel / `ctx.Done` / `time.After(Timeout)`. (9) on `error` param → return it; else base64url-decode `sealed`, `seal.Open` with the seal keypair → payload JSON. (10) parse the leaf from `cert_pem`; **`leaf.PublicKey` (Ed25519) must equal `idPub`** — mismatch → error (the server issued a cert for a key that is not ours). (11) `keyPEM = PKCS8(idPriv)`; `certChain = cert_pem + chain_pem`; `enroll.ReplaceIdentity(IdentityDir, certChain, keyPEM, ca_bundle_pem)`; return `enroll.LoadIdentity(IdentityDir)`.

**`cmd/och`** (`main.go` + `login.go`): `och login` with flags `--web-address` (default `http://127.0.0.1:8080`), `--connector` (`default`), `--identity-dir` (default `./user-identity`), `--no-browser`. `open` = a small platform browser opener (`open` on darwin, `xdg-open` on linux, `rundll32 url.dll,FileProtocolHandler` on windows); with `--no-browser`, `open` prints the URL and returns `nil`. On success print `logged in as <spiffe id> (expires <t>)`. Add `go build -o bin/och ./cmd/och` to the `Makefile` `build` target.

## 7. Roles are gated, not embedded

`ca.signLeaf` (M2a) builds the user leaf from the SPIFFE ID + generation only; `UserCertRequest.Roles` is **accepted but unused** (the existing bootstrap admin cert passes `Roles:["admin"]`, also unused). M2d preserves this: roles are computed from claims and **gate** the login (`ClaimsToRoles` empty → deny, D-14), and are passed to `SignUser` for forward-compatibility, but the issued cert embeds no roles. Embedding roles into the cert (a new extension) and enforcing them (RBAC) is **M4** — calling this out so the reviewer does not flag the unused `Roles` as a defect: the wiring is deliberate scaffolding, and the deny-gate is the real M2d authorization.

## 8. `ochyros auth --web-listen` (`cmd/ochyros/auth.go`)

Add a `--web-listen` flag (default `127.0.0.1:8080`). In `RunE`, after the CA + backend are up, build `login.NewServer(be, caObj).Handler()`, wrap it in an `http.Server`, and `net.Listen`/`Serve` it as a **third** goroutine alongside the mTLS and join gRPC servers, feeding the same `errc` and honoring the same context-cancel graceful shutdown (`http.Server.Shutdown`). Empty `--web-listen` disables the login server (login is optional; existing M2a/b/c behavior is unchanged when the flag is empty).

## 9. `ochctl connectors` (`cmd/ochctl/connectors.go`)

`newConnectorsCmd(addr, credDir, serverName *string)` registered in `ochctl`'s root, mirroring `newTokensCmd`.
- **`connectors add`** flags: `--name` (default `default`), `--issuer`, `--client-id`, `--client-secret`, `--redirect-url` (default `http://127.0.0.1:8080/login/callback`), `--scopes` (default `openid,email,profile,groups`), `--username-claim` (default `email`), `--claim-to-role` (repeatable, format `claim=value:role1,role2`). Builds a `login.Connector`, `json.Marshal`s it, and `Apply`s `{Kind: login.Kind, Name: name, Spec: spec}` via the existing admin mTLS `resourceClient`.
- **`connectors ls`**: `List(login.Kind)` and print name + issuer + client id per connector (never the secret).

## 10. Security invariants (tested)

- The issued credential is **sealed to the CLI's ephemeral X25519 key**; the browser, the IdP, and anything on the redirect chain see only ciphertext.
- The CLI **verifies the returned cert's public key equals the Ed25519 key it generated** — a swapped or attacker-chosen key is rejected before persistence.
- **PKCE (S256) + `state` + `nonce`** on every flow: `state` binds the callback to the session (single-use, ≤3 min), PKCE binds the code to this CLI, `nonce` binds the ID token to this request (checked against the session).
- ID token is validated by **go-oidc** (JWKS signature, `iss`, `aud`=client id, `exp`); no unsigned/`alg:none`/`aud`-mismatched token is accepted.
- The `redirect` target **must be loopback** (`127.0.0.1`/`[::1]`) — no open redirect; the sealed cert never leaves the machine.
- **No matching claim → deny** (D-14); a denied login returns `access_denied` and issues no cert.
- Login sessions are **single-use and expire in ≤3 min**; a replayed/stale `state` fails closed.
- The username becomes a **single validated SPIFFE path segment** (`usernameRe`); a claim with `/`, whitespace, or control chars is rejected.
- The user identity is persisted with M2c's **crash-safe `ReplaceIdentity`** (a failed/partial login never bricks an existing identity).

## 11. Testing

- **`internal/seal`:** round-trip; tampered ciphertext → `ok=false`; wrong-key open → `ok=false`.
- **`internal/login` connector:** `ClaimsToRoles` cases (list match, scalar match, union+dedupe, no-match→empty, missing-claim→empty).
- **Mock OIDC provider** (test helper, `httptest.Server`, pure stdlib): serves `/.well-known/openid-configuration` (advertising its own URL as `issuer` + `authorization_endpoint`/`token_endpoint`/`jwks_uri`), `/jwks` (its RSA public key as a JWK), `/authorize` (auto-approves → `302` to the connector `redirect_url` with `code`+`state`), and `/token` (validates the code + PKCE `code_verifier`, returns `{id_token, access_token, token_type:"Bearer"}`). The ID token is a hand-rolled **RS256** JWT (`crypto/rsa` + `encoding/json` + base64url — no extra dep) carrying `iss/aud/sub/exp/iat`, the configured `username`/`groups` claims, and the request `nonce`.
- **Server handler test (`internal/login`):** create an `oidc_connector` pointing at the mock (RedirectURL = the login server's own callback URL, claim rule `groups=eng → [developer]`), stand up `login.NewServer` on an `httptest.Server`, and drive `start→callback` with a **redirect-following `http.Client`** (all 302s chain start→authorize→callback→loopback in one `GET`) whose final loopback hop is captured by a stub listener; assert the returned `sealed` param decrypts (with the test's seal key) to a valid user cert `spiffe://td/user/<u>` chaining to the CA. Also assert: a claim with no matching rule → `error=access_denied` and no cert; a tampered `state` → rejected.
- **End-to-end (`RunLogin`):** connector + `login.NewServer` (httptest) + mock IdP; call `RunLogin` with `open = func(u){ go http.Get(u); return nil }` (the redirect-following client is the "browser"); assert a user identity is persisted, its leaf public key matches the generated key, and the identity then **authenticates an mTLS `ResourceService.List`** against a real `auth.New` server (the cert works end-to-end). A no-role claim set → `RunLogin` returns an `access_denied` error and writes nothing.
- **Demo doc** `docs/demo/m2d-login.md`: real binaries against the mock IdP (or a note on wiring a real IdP) — `ochctl connectors add`, `ochyros auth --web-listen`, `och login --no-browser` (paste the URL), the sealed round-trip, and the resulting `och`-minted user cert used for an authenticated `ochctl`-style call.

## 12. Within-M2d build order

1. `internal/seal` (`GenerateKeys`/`Seal`/`Open`) + tests.
2. `internal/login/connector.go` (`Connector`, `Kind`, `ClaimsToRoles`) + tests.
3. New deps (`go get` go-oidc/v3 + x/oauth2; x/crypto→direct) + `internal/login/server.go` (session store, `StartHandler`, `CallbackHandler`, provider cache) + the mock-IdP test helper + the server handler test.
4. `cmd/ochyros/auth.go` `--web-listen` wiring.
5. `cmd/ochctl/connectors.go` (`connectors add`/`ls`) + register.
6. `internal/login/client.go` (`RunLogin`) + `cmd/och` (`och login`, browser opener) + `Makefile` `och` target + `RunLogin` end-to-end test.
7. Integration test (full connector + web listener + mock IdP + `RunLogin` → user cert → mTLS proof) + `docs/demo/m2d-login.md`.

## 13. Global constraints (inherited)

Module `github.com/zufardhiyaulhaq/ochyros`, **go 1.25**; `CGO_ENABLED=0` builds (pure-Go deps only — go-oidc/v3, x/oauth2, x/crypto are all pure Go); two-tier CA + generation extension unchanged; **trust domain immutable** (D-25a). New external deps are limited to `github.com/coreos/go-oidc/v3` + `golang.org/x/oauth2` (with `golang.org/x/crypto` promoted to direct and `go-jose/v4` transitive). **NO COMMIT** — all work stays uncommitted in the working tree; checkpoints replace commits.
