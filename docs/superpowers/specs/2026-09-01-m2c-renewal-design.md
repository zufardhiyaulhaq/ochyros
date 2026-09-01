# M2c — Agent Cert Renewal + Generation/Replay Design

**Status:** approved (brainstorm), not yet implemented.
**Milestone:** M2c — the renewal slice of M2 (see `docs/MILESTONE.md`, M2). Builds on M2a (control plane, CA with a generation extension) and M2b (enrollment, identity persistence).
**Architecture references:** `docs/architecture/05-credential-lifecycle.md`; decisions D-05, D-07, D-26, D-29, D-63.

## 1. Goal & scope

Let an enrolled agent **renew** its host cert before expiry, authenticated by the cert it already holds, with a **generation counter** for replay detection. Machines renew; a stolen/cloned identity is caught when the second copy renews.

**In scope (this slice):**
- A `RenewService.Renew` gRPC on the existing mTLS `:8444` listener (caller authenticated by its current host cert).
- A per-identity **generation record** in the backend (highest generation issued); reset at join, incremented at renewal.
- **Replay detection** (D-29): a renewal presenting a generation lower than stored is rejected + alarmed; per D-63 nodes are **alarmed, not auto-locked** (a snapshot-restored node recovers by re-joining).
- Agent-side `RenewOnce` + a jittered `RenewLoop` (renew at 50–70% of TTL; backoff+alarm on failure), with **atomic identity replacement** (the fix below).
- `ochyros renew` (one-shot). Unit + in-process integration tests + a demo doc.

**The bug this slice fixes:** M2b's `enroll.WriteIdentity` overwrites `tls.crt`/`tls.key`/`ca.crt` in place. Under renewal (repeated, unattended), a crash mid-write — or persisting a cert that doesn't match the just-written key — corrupts or destroys the working identity, forcing an unnecessary re-join. M2c introduces `enroll.ReplaceIdentity` (write to temp, verify the pair loads, then atomically rename into place) so the **old identity stays valid until the new one is fully persisted**.

**Explicitly out of scope (later increments):**
- `och login` / SSO (M2d) — the human re-auth path (D-07: humans re-authenticate, not renew).
- Auto-lock for **bot** identities (D-63) — M2c issues no bot certs; only host/node agents exist, which are alarm-only.
- CA rotation (doc 05 phases); a real audit sink (M2c logs violations to stdout); binding certs to instance/pod lifetime.
- **Token-scoped host_id** — M2b lets a token holder pick any `host_id` at join, so a token holder could enroll as (and, via the join reset, clobber the generation of) an existing identity. The generation counter targets cert **theft**, not a trusted token holder; scoping `host_id` to the token is deferred to M2b-hardening / M4. Noted as a known limitation.

## 2. Architecture

The renewal path adds one RPC to the existing mTLS listener and one backend record kind; nothing else about the control plane changes.

```
enrolled agent (host cert gen G)                control plane (:8444 mTLS)
  RenewLoop wakes at 50–70% TTL (jittered)
  new keypair + CSR
  ──mTLS with CURRENT cert──▶  RenewService.Renew(csr)
                               caller SPIFFE ID + gen G  ← from the verified cert
                               gen.Bump(sid, G): G==stored → store G+1
                               SignHost(csr.pub, same SPIFFE ID, gen G+1)
  ◀── new cert (same SPIFFE ID, gen G+1) + chain + bundle
  ReplaceIdentity(dir, …)  (atomic; old identity preserved on failure)
```

**New/changed packages:**

| Package | Responsibility |
|---|---|
| `proto/ochyros/v1/renew.proto` (+ generated) | `RenewService.Renew` |
| `internal/gen` | generation record: `Reset` (set 0 at join), `Bump` (CAS check+increment at renew) |
| `internal/auth` | +`renewSvc.Renew` (registered in `auth.New`) + `CallerGeneration(ctx)` |
| `internal/join` | after `SignHost`, `gen.Reset` — a fresh join is the authoritative generation reset |
| `internal/enroll` | +`RenewOnce`, `RenewLoop`, `ReplaceIdentity` (atomic) |
| `cmd/ochyros/renew.go` | `ochyros renew` (one-shot) |

**Reused unchanged:** `ca.SignHost` (already accepts `Generation`), `ca.GenerationFromCert`/`OIDGeneration`, `auth.CallerSpiffeID`, the backend + revision-CAS, the mTLS listener/`auth.ServerTLS`.

## 3. Generation record (`internal/gen`)

Backend resource `kind="identity"`, `name=<spiffe-id string>`, `spec = {"generation": <int64>}` — the **highest generation issued** for that identity.

```go
const Kind = "identity"
type Record struct { Generation int64 `json:"generation"` }

var ( ErrReplay = errors.New("gen: generation replay (older cert)")
      ErrAnomaly = errors.New("gen: generation ahead of record")
      ErrNoIdentity = errors.New("gen: no generation record")
      ErrConcurrent = errors.New("gen: concurrent renewal") )

// Reset sets the identity's generation to 0 (blind create-or-update). Called at
// join: a fresh join issues a fresh gen-0 identity, which is what lets a node
// recover from a replay flag by re-joining (delete the file, re-join → reset → renew).
func Reset(ctx context.Context, b backend.Backend, spiffeID string) error

// Bump validates the presented generation against the stored one and, on a match,
// atomically stores presented+1 (revision-CAS) and returns it.
//   presented == stored  → store stored+1, return stored+1
//   presented <  stored  → ErrReplay   (older cert used → theft or snapshot restore)
//   presented >  stored  → ErrAnomaly  (cert ahead of the record; e.g. a stale clone after a re-join reset)
//   record missing       → ErrNoIdentity
//   CAS conflict         → ErrConcurrent
func Bump(ctx context.Context, b backend.Backend, spiffeID string, presented int64) (next int64, err error)
```
`Bump` reads the record (revision `R`, generation `G`), and on the match path `Apply`s `{generation: G+1}` with `expectedRevision=R`; a concurrent renewal loses the CAS → `ErrConcurrent`. Two clones renewing → whichever is second presents a now-stale generation → `ErrReplay`.

## 4. `RenewService` (proto + `internal/auth`)

```proto
// proto/ochyros/v1/renew.proto  (package ochyros.v1)
message RenewRequest  { bytes csr = 1; }
message RenewResponse { bytes cert_pem = 1; bytes chain_pem = 2; bytes ca_bundle_pem = 3; }
service RenewService  { rpc Renew(RenewRequest) returns (RenewResponse); }
```

`auth.CallerGeneration(ctx) (int64, bool)` — the peer leaf's generation via `ca.GenerationFromCert` (mirrors `CallerSpiffeID`, using the same verified `VerifiedChains[0][0]`).

`renewSvc.Renew` steps:
1. `sid, ok := CallerSpiffeID(ctx)` — `Unauthenticated` if absent. If `sid.Kind == "user"` → `PermissionDenied` ("humans re-authenticate; use `och login`" — D-07). (M2c callers are `kind="host"`.)
2. `presented, ok := CallerGeneration(ctx)` — `Unauthenticated` if the cert carries no generation extension.
3. Parse `req.Csr` (PKCS#10), `csr.CheckSignature()` (POP) → `InvalidArgument` on failure. Only `csr.PublicKey` is used. **This is done BEFORE the generation bump** so a malformed CSR cannot advance the counter and orphan the agent (its current cert would then trail the record and be falsely flagged as a replay on the next attempt).
4. `next, err := gen.Bump(ctx, b, sid.String(), presented)` — the bump is the serialization point (before issuance, like M2b's token consume):
   - `ErrReplay` → **log a violation line, server-side only** (`renew result=replay sid=<sid> presented=<n> — likely snapshot restore; re-join to recover`) + a GENERIC `PermissionDenied "generation not accepted; re-join to recover"`.
   - `ErrAnomaly` / `ErrNoIdentity` → the **same generic** `PermissionDenied "generation not accepted; re-join to recover"`, each with its OWN server-side-only log line (`result=anomaly …` / `result=no_record …`) so every theft-adjacent denial (not just replay) leaves an operator trace. The client-facing message MUST be byte-identical across all three denial branches (no oracle distinguishing replay from anomaly); "replay"/"anomaly"/"no_record" appear only in the server log.
   - `ErrConcurrent` → `Aborted` (retryable).
5. `ca.SignHost(ca.HostCertRequest{PublicKey: csr.PublicKey, ID: sid, Generation: next})` — **same SPIFFE ID**, generation `next`, no DNS SAN (as at join). (A rare signing failure after the bump orphans the agent → it re-joins; the accepted trade-off for keeping the bump the single serialization point.)
6. Log `renew result=ok sid=<sid> gen=<next>`; return `{cert_pem, chain_pem, ca_bundle_pem: ca.TrustBundlePEM()}`.

`auth.New` also registers `RenewService` (alongside `ResourceService`/`WatchService`) on the mTLS listener.

**`internal/join` change:** after the successful `SignHost` in `Join`, call `gen.Reset(ctx, s.b, id.String())` so the enrolled identity has a generation record at 0. (Ordering: reset after the cert is issued; a reset without an issued cert is harmless but unnecessary.)

## 5. Agent side (`internal/enroll`)

```go
type RenewConfig struct { IdentityDir, AuthAddress string }

// ReplaceIdentity writes the new identity crash-safely: it verifies tls.X509KeyPair
// loads, writes the full identity into a STAGING dir (dir+".new"), verifies the staged
// dir loads, then swaps it in — rename dir→dir+".old", rename staging→dir, remove the
// backup. An interrupted swap is auto-completed by LoadIdentity (which recovers from a
// leftover .new/.old). On any failure the PREVIOUS identity remains loadable. Fixes
// M2b's in-place overwrite (a crash/mismatch could brick the identity). No on-disk
// format change: still tls.crt/tls.key/ca.crt.
func ReplaceIdentity(dir string, certPEM, keyPEM, caPEM []byte) error

// RenewOnce loads the current identity, generates a new keypair+CSR (host_id from the
// current cert's SPIFFE ID), dials :8444 mTLS with the CURRENT cert, calls Renew, and
// ReplaceIdentity with the result. Returns the new generation (from the issued cert).
func RenewOnce(ctx context.Context, cfg RenewConfig) (newGen int64, err error)

// RenewLoop renews at notBefore + ttl*(0.5+rand()*0.2) (50–70% of TTL, jittered — a
// fleet without jitter renews in the same second and stampedes the CA). On failure:
// exponential backoff (capped), ALARM, retry until notAfter; if notAfter passes without
// success it returns an error (the agent must re-join). Reschedules off each new cert.
func RenewLoop(ctx context.Context, cfg RenewConfig) error
```
`RenewOnce`'s mTLS client mirrors M2b's proof client: client cert = the current identity's `tls.Certificate`, `RootCAs` from `ca.crt`, `ServerName:"localhost"`, TLS1.3, `X25519MLKEM768`. The new keypair is Ed25519 (as at join); the CSR CN = the host_id parsed from the current cert's SPIFFE ID.

## 6. `ochyros renew` (`cmd/ochyros/renew.go`)

Flags: `--identity-dir` (default `./identity`), `--auth-address` (default `127.0.0.1:8444`). `RunE`: read the current cert's generation, `enroll.RenewOnce`, print `renewed: generation <old> → <new>`. Registered in `newRootCmd()`. (The long-running `RenewLoop` is library-level, exercised by tests; wiring it into a daemon/`agent` command is a later concern.)

## 7. Security invariants (tested)

- Caller identity and presented generation come **only** from the verified mTLS cert, never from the request.
- `kind="user"` callers are rejected from renewal (D-07).
- A renewal presenting a **lower** generation than stored is rejected and logs a violation (replay/theft/snapshot). The stored counter is **not** advanced and the node is **not** locked (recovers by re-join).
- Generation increments monotonically per identity; the issued cert's SPIFFE ID is unchanged (same identity, new generation, new keypair).
- CSR proof-of-possession enforced; only the CSR's public key is used.
- Concurrent renewals of one identity: exactly one wins the CAS; the loser is `Aborted`/`ErrReplay` — no double-advance.
- `ReplaceIdentity` never leaves a mismatched or truncated identity: on any failure the previous identity remains loadable.

## 8. Testing

- **`internal/gen`:** reset→bump increments (0→1→2); replay (presented<stored)→ErrReplay; anomaly (presented>stored)→ErrAnomaly; missing record→ErrNoIdentity; concurrent Bump (goroutines) → exactly one wins, losers ErrConcurrent/ErrReplay.
- **`internal/auth` renewSvc:** a gen-0 caller → gen-1 cert issued, record=1, cert chains to root + same SPIFFE ID; a replayed lower-gen cert → PermissionDenied + violation logged; a `kind=user` caller → PermissionDenied; bad CSR signature → InvalidArgument. (Uses an in-process backend + CA + a helper to mint a caller cert at a chosen generation.)
- **`internal/enroll`:** `ReplaceIdentity` atomicity — a mid-write failure (e.g. an unloadable new pair) leaves the old identity intact and loadable; `RenewLoop` jitter is within [0.5,0.7]·TTL; a short-TTL scheduling test.
- **Integration (`internal/auth` or a new test):** join (record=0) → `RenewOnce` (cert gen 0→1, record=1) → `RenewOnce` (1→2) → replay the **saved** gen-1 cert via a direct Renew call → PermissionDenied + violation; the latest renewed cert still authenticates an mTLS `ResourceService` call.
- **Demo doc** `docs/demo/m2c-renewal.md`: real binaries — enroll, `ochyros renew` twice (generation 0→1→2), then a replay of an older cert rejected with the violation line.

## 9. Within-M2c build order

1. `internal/gen` (Reset/Bump + record) + tests.
2. `proto/ochyros/v1/renew.proto` + codegen.
3. `internal/auth` renewSvc + `CallerGeneration`, register in `auth.New` + tests.
4. `internal/join` gen.Reset-on-join (M2b addition) + test.
5. `internal/enroll` `ReplaceIdentity` (atomic) + `RenewOnce` + `RenewLoop` + tests.
6. `cmd/ochyros/renew.go` + register.
7. integration test + `docs/demo/m2c-renewal.md`.

## 10. Global constraints (inherited)

Module `github.com/zufardhiyaulhaq/ochyros`, **go 1.25**; `CGO_ENABLED=0` builds (pure-Go deps only); no new external deps expected (grpc/protobuf/modernc.org/sqlite/stdlib crypto already present); two-tier CA + generation extension unchanged; trust domain immutable. **NO COMMIT** — all work stays uncommitted in the working tree; checkpoints replace commits.
