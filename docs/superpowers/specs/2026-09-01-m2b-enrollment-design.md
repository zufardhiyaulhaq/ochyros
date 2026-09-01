# M2b — Agent Enrollment (token join) Design

**Status:** approved (brainstorm), not yet implemented.
**Milestone:** M2b — the first enrollment increment of M2 (see `docs/MILESTONE.md`, M2). Builds directly on M2a (`docs/superpowers/specs/2026-09-01-m2a-control-plane-design.md`).
**Architecture references:** `docs/architecture/04-agent-enrollment.md`, `03-identity-and-pki.md`; decisions D-04, D-12, D-25/D-25a (`docs/DECISIONS.md`).

## 1. Goal & scope

Give an un-enrolled agent a real host identity certificate by joining the control plane with a **shared-secret token**, and build the whole enrollment path — so attestation methods slot in later without new machinery.

**In scope (this slice):**
- A `ProvisionToken` resource for `join_method: token` (a secret, stored hashed).
- A `JoinService.Join` gRPC on a **second, one-way-TLS listener** (token-authenticated, no client cert).
- Agent-side enrollment: keypair + CSR, CA-pin server verification, identity persistence, and a reconnect-with-mTLS proof.
- `ochctl tokens add` / `ochctl tokens ls`.
- Unit + in-process integration tests and a demo doc.

**Explicitly out of scope (later increments):**
- Attestation join methods (`kubernetes` `jwks_uri`, `iam`, `gcp`/`azure`/`github`/`tpm`) — the `ProvisionToken` "rule" semantics.
- Routing join through the proxy (M2b connects to the auth server directly; the proxy's 443+ALPN fronting is a later concern).
- Cert **renewal** and `och login` (M2c).
- Binding a host cert to instance/pod lifetime; per-rule join rate-limits and agent caps; a real audit sink (M2b logs join events to stdout only).
- RBAC (M4) — M2a's authz ("any valid cert from our CA is allowed") is unchanged, so a host cert can call the enrolled RPCs; that is sufficient for the reconnect proof.

## 2. Architecture

The `ochyros auth` process binds **two ports** (same process, same CA, same Backend):

```
ochyros auth
├─ :8444  mTLS  (ClientAuth=RequireAndVerifyClientCert, ClientCAs=root)   [M2a, unchanged]
│         serves ResourceService, WatchService  ← operators (ochctl), enrolled agents
│
└─ :8443  one-way TLS (ClientAuth=NoClientCert; server presents its cert)  [NEW]
          serves JoinService.Join                ← un-enrolled agents (token-authenticated)
```

Rationale (decided in brainstorm): the client-cert requirement is per-listener, so `Join` — which by definition has no client cert yet — needs its own listener. Two ports enforce "a certless connection can never reach `ResourceService`" **by construction** (the mTLS services are simply not registered on `:8443`). The single-443+ALPN story stays at the **proxy** (the public edge, TLS-passthrough), which will later route join-vs-mTLS traffic to these two internal ports; doing ALPN termination-multiplexing on the auth server itself would need `GetConfigForClient` + a conn mux and make that invariant a code property rather than a structural one — rejected for M2b.

**New packages:**

| Package | Responsibility |
|---|---|
| `proto/ochyros/v1/join.proto` (+ generated `internal/api`) | `JoinService` + messages |
| `internal/token` | token string model (new/parse/hash), `ProvisionToken` spec, create/validate/consume against the Backend |
| `internal/join` | `JoinService` gRPC server (validate token, verify CSR, `SignHost`, consume), + the one-way-TLS listener helper |
| `internal/enroll` | agent-side: `EnsureIdentity`, CSR generation, CA-pin dial, identity load/store |
| `cmd/ochctl/tokens.go` | `ochctl tokens add` / `ls` |
| `cmd/ochyros/join.go` | `ochyros join` subcommand (enroll-if-needed + reconnect proof) |

**Reused from M2a unchanged:** `ca.CA.SignHost`, the `Backend` + revision-CAS, the mTLS listener + `auth.ServerTLS`/`auth.New`, `ochctl`'s mTLS dial.

## 3. ProvisionToken & the token string

**Token string format (GitHub/Stripe-style):** `<id>.<secret>`
- `id` — a short random identifier (base32, 8 chars = 5 random bytes from `crypto/rand`); becomes the resource **name** (friendly, O(1) `Get`, no secret).
- `secret` — 32 random bytes, base64url (no padding).

**Resource:** `kind="token"`, `name=<id>`, `spec` = JSON:
```json
{ "secret_hash": "<hex sha256(secret)>", "roles": ["host"], "expires_at": "<RFC3339>", "uses_remaining": 1 }
```
The plaintext secret is **never stored** — a Backend/DB read yields no usable token. `roles` is recorded for future RBAC but **not embedded in the cert** in M2b (consistent with M2a's `UserCertRequest.Roles`).

**`internal/token` interface:**
```go
type ProvisionToken struct {
    SecretHash    string    // hex sha256
    Roles         []string
    ExpiresAt     time.Time
    UsesRemaining int
}
func New() (id, secret, full string)            // full = id+"."+secret ; crypto/rand
func Parse(full string) (id, secret string, err error)
func Hash(secret string) string                 // hex sha256

// Generate builds a new token WITHOUT touching any store: it returns the full
// token string to hand the operator, the resource name (the id), and the
// marshaled ProvisionToken spec. The CALLER persists it — ochctl via
// ResourceService.Apply over mTLS; server-side/tests via backend.Apply directly.
func Generate(roles []string, ttl time.Duration, uses int) (full, name string, spec []byte, err error)

// Validate (server-side; the join server holds the backend directly) looks up id,
// constant-time-compares Hash(secret), checks expiry + uses_remaining>0. On success it
// atomically consumes one use (Apply-with-CAS to decrement, or Delete when it hits 0);
// a CAS conflict (concurrent consume) is treated as "already consumed" → ErrInvalidToken.
// Every failure path returns the SAME sentinel ErrInvalidToken (no oracle).
func Validate(ctx context.Context, b backend.Backend, full string) (*ProvisionToken, error)
var ErrInvalidToken = errors.New("token: invalid or expired")
```
`Hash` compare uses `crypto/subtle.ConstantTimeCompare`. Consume uses `backend.Apply(..., expectedRevision)` to decrement `uses_remaining`, or `backend.Delete(..., expectedRevision)` when it reaches 0; the read carries the revision the CAS is guarded on.

## 4. JoinService

```proto
// proto/ochyros/v1/join.proto  (package ochyros.v1)
message JoinRequest  { string token = 1; bytes csr = 2; string host_id = 3; map<string,string> labels = 4; }
message JoinResponse { bytes cert_pem = 1; bytes chain_pem = 2; bytes ca_bundle_pem = 3; }
service JoinService  { rpc Join(JoinRequest) returns (JoinResponse); }
```

**`internal/join` server — `Join` steps:**
1. `token.Validate(ctx, backend, req.Token)` → `ErrInvalidToken` maps to `codes.PermissionDenied` with a generic message (no distinguishing detail). This also **consumes** the use atomically.
2. Parse `req.Csr` (PKCS#10 DER) via `x509.ParseCertificateRequest`; `csr.CheckSignature()` must pass (**proof of possession**). Extract `csr.PublicKey`.
3. Validate `req.HostId`: non-empty, matches `^[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?$` (DNS-label-ish); else `codes.InvalidArgument`.
4. `ca.SignHost(ca.HostCertRequest{PublicKey: csr.PublicKey, ID: identity.SpiffeID{TrustDomain: caObj.TrustDomain(), Kind: "host", ID: req.HostId}})` → 24h host cert (no DNS SAN). *(Small M2a-package addition: `internal/ca` gains a `func (ca *CA) TrustDomain() string` accessor so the join handler can build the SPIFFE ID without re-threading the trust domain; `SignHost` already validates `id.TrustDomain == ca.trustDomain`.)*
5. Return `{cert_pem: bundle.CertPEM, chain_pem: bundle.ChainPEM, ca_bundle_pem: ca.TrustBundlePEM()}`.
6. Emit a structured `join` line to the log: `method=token token_id=<id> host_id=<h> spiffe=<uri> result=ok|denied`. Log a **denied** line for every rejected attempt too (before returning the generic error).

**Ordering note:** validate/consume the token **before** signing. If signing fails after consume, the use is spent — acceptable for M2b (a single-use token that hits an internal signing error is retried by the operator issuing a new token; documented). The alternative (sign-then-consume) risks a double-issue on a crash between the two, which is worse.

**Listener:** `internal/join.ServerTLS(caObj *ca.CA, serverCertPEM, serverKeyPEM []byte) (*tls.Config, error)` returns a config presenting the **same server cert** the mTLS listener uses (the bootstrap `server.crt`/`server.key`), but with `ClientAuth: tls.NoClientCert`, `MinVersion: TLS1.3`, `CurvePreferences:[X25519MLKEM768]`. `internal/join.New(b backend.Backend, caObj *ca.CA, serverTLS *tls.Config) *grpc.Server` returns a `*grpc.Server` registering **only** `JoinService`. `cmd/ochyros/auth.go` reads `server.crt`/`server.key` once and passes them to both `auth.ServerTLS` (mTLS) and `join.ServerTLS` (one-way).

## 5. CA-pin server verification (agent side)

Agent config carries `ca_pin: "sha256:<hex of the CA cert's SubjectPublicKeyInfo>"` (a **public** value — safe in configs/manifests; a *list* is accepted so CA rotation doesn't invalidate every deployment). Verification builds a trust pool from **only** the pinned CA and requires the presented chain to actually validate to it (never "the pin appears somewhere in the chain"):

```go
// internal/enroll/pin.go — used as tls.Config.VerifyPeerCertificate with InsecureSkipVerify:true.
func verifyPinned(pins []string) func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
    return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
        var chain []*x509.Certificate
        for _, der := range rawCerts { c, err := x509.ParseCertificate(der); if err != nil { return err }; chain = append(chain, c) }
        roots := x509.NewCertPool()
        for _, c := range chain {
            sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
            if slices.Contains(pins, "sha256:"+hex.EncodeToString(sum[:])) { roots.AddCert(c) }
        }
        if len(roots.Subjects()) == 0 { return fmt.Errorf("enroll: no pinned CA in presented chain") }
        inter := x509.NewCertPool()
        for _, c := range chain[1:] { inter.AddCert(c) }
        _, err := chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter})
        return err // leaf must chain to a pinned root
    }
}
```
`InsecureSkipVerify:true` disables Go's default hostname/chain check; `verifyPinned` replaces it with pin-anchored chain verification. `ServerName` is still set for SNI. A pin mismatch → the agent **refuses to join** (never warn-and-continue).

**Pin distribution:** `ochctl tokens add` prints, alongside the token, the **join address** and the **CA pin** (computed from the `ca.crt` in ochctl's creds dir via `sha256(cert.RawSubjectPublicKeyInfo)`), i.e. a ready-to-paste agent join config. `ochctl ca-pin` prints just the pin.

## 6. Agent side — `internal/enroll` + `ochyros join`

Config (`join` block): `{ address (host:port of :8443), ca_pin (string or list), token, host_id, identity_dir }`.

```go
type Config struct { Address string; CAPins []string; Token string; HostID string; IdentityDir string }
type Identity struct { CertPEM, KeyPEM, CABundlePEM []byte; /* + parsed tls.Certificate */ }

// EnsureIdentity returns the persisted identity, joining if identity_dir has none.
func EnsureIdentity(ctx, cfg Config) (*Identity, error)
```
`EnsureIdentity`:
1. If `identity_dir/tls.crt` exists → `LoadIdentity(dir)` and return (skip join).
2. Else generate an Ed25519 keypair; build a PKCS#10 **CSR** (`x509.CreateCertificateRequest`, subject CN=host_id) signed by the key.
3. Dial `cfg.Address` over one-way TLS with `InsecureSkipVerify:true` + `VerifyPeerCertificate: verifyPinned(cfg.CAPins)` + `ServerName` from address; `grpc.NewClient` + `JoinServiceClient.Join(JoinRequest{Token, Csr, HostId})`.
4. Write `identity_dir/{tls.crt (cert+chain), tls.key (PKCS8, 0600), ca.crt (bundle)}`; dir `0700`.
5. Return the loaded `Identity`.

**`ochyros join` subcommand:** flags `--join-address`, `--ca-pin` (repeatable), `--token`, `--host-id`, `--identity-dir`, plus `--auth-address` (the mTLS `:8444`) for the proof. Flow: `EnsureIdentity` → then build an mTLS client from the persisted identity (client cert = identity, RootCAs = `ca.crt`, `ServerName: "localhost"` — the M2a server cert's DNS SAN, same as `ochctl`) and make **one authenticated `ResourceService` call** (e.g. `List(kind="token")` or a `Get`), logging success — proving the freshly-minted cert is accepted on the mTLS listener. This is the M2b end-to-end proof; the M1 proxy tunnel is untouched.

## 7. Security invariants (all tested)

- The `:8443` listener is `NoClientCert` and registers **only** `JoinService`; `ResourceService`/`WatchService` are **not** reachable there.
- The `:8444` mTLS listener is unchanged and still rejects a certless caller at the handshake.
- A wrong / expired / already-consumed token is rejected with a **single generic** error (`ErrInvalidToken` → `codes.PermissionDenied`), no oracle distinguishing which check failed; hash compare is constant-time.
- A single-use token cannot be used twice: the second (even concurrent) `Join` fails (CAS-guarded consume).
- A CSR whose self-signature does not verify is rejected (POP enforced); only the CSR's public key is trusted, never a caller-supplied identity beyond the validated `host_id`.
- CA-pin mismatch makes the agent refuse to join (no warn-and-continue); pinning is "pinned root is the only trusted root", not "present in chain".
- The issued cert chains to the root, is not a CA, and carries `spiffe://<td>/host/<host_id>`.

## 8. Testing

- **`internal/token`:** create→validate roundtrip; wrong secret rejected; expired rejected; single-use consumed (second validate fails); constant-time compare used; CAS-consume decrements/deletes correctly.
- **`internal/join`:** Join issues a verifiable host cert (chains to root, correct SPIFFE); bad token → PermissionDenied (generic); bad CSR signature → rejected; bad host_id → InvalidArgument; token consumed after success.
- **`internal/enroll`:** `verifyPinned` accepts the real CA pin and rejects a foreign cert / wrong pin; CSR generation + identity load/store roundtrip.
- **Integration (in-process, `internal/join` or a new `internal/enroll` test):** bootstrap (M2a) → `token.Create` → run both listeners → agent `EnsureIdentity` over the pinned join listener → identity persisted → build mTLS client from it → authenticated `ResourceService` call **succeeds**. Negatives: wrong token, replayed single-use token, wrong CA pin (agent refuses).
- **Demo doc** `docs/demo/m2b-enrollment.md`: real binaries — `ochctl tokens add` prints token+pin+address; `ochyros join` enrolls with only that config and proves the mTLS call; show a second join with the consumed token failing.

## 9. Within-M2b build order

1. `internal/token` (token string + `ProvisionToken` + Create/Validate/Consume with CAS) + unit tests.
2. `ochctl tokens add` / `ls` + `ochctl ca-pin` (prints token, computes CA pin from `ca.crt`, prints join config).
3. `proto/ochyros/v1/join.proto` + codegen.
4. `internal/join` (JoinService server: validate+CSR+SignHost+consume; generic errors; join audit log) + one-way-TLS listener helper + unit tests.
5. Wire the `:8443` join listener into `cmd/ochyros/auth.go` (flag `--join-listen`, default `127.0.0.1:8443`; runs both listeners; graceful shutdown of both).
6. `internal/enroll` (CSR gen, `verifyPinned`, CA-pin dial + Join, identity load/store, `EnsureIdentity`) + unit tests.
7. `cmd/ochyros/join.go` (`ochyros join` subcommand: EnsureIdentity + mTLS reconnect proof).
8. Integration test + `docs/demo/m2b-enrollment.md`.

## 10. Global constraints (inherited)

Module `github.com/zufardhiyaulhaq/ochyros`, **go 1.25**; `CGO_ENABLED=0` builds (pure-Go deps only); `google.golang.org/grpc` + `modernc.org/sqlite` already present (no new external deps expected — CSR/x509/subtle are stdlib); two-tier CA rules unchanged; trust domain immutable. **NO COMMIT** — all work stays uncommitted in the working tree; checkpoints replace commits.
