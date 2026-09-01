# M2a — Control-Plane Foundation: Design

> Sub-project **M2a** of milestone **M2** ([`../../MILESTONE.md`](../../MILESTONE.md)),
> the first of three (M2a control-plane foundation → M2b join → M2c renewal+login).
> Status: **design approved**, pre-implementation. Not committed.

## 1. Goal

Stand up the **control plane** everything else in M2/M3/M4 rides on: the
`ochyros auth` service, a backend with a **resumable revision-log watch stream**
(doc 25 — the biggest design unknown), and the **embedded two-tier CA** (doc 03).
It ends with a running control plane that issues real SPIFFE-identity certificates
and serves a gap-free watch stream, driven by a minimal `ochctl`.

## 2. Scope

**In scope**
- `Backend` interface + a **SQLite** implementation: resources + an append-only
  revision-log; `Apply`/`Get`/`Delete`/`List` with revision optimistic concurrency;
  `Watch` (snapshot-then-stream + resume cursor) via an in-process broadcast.
- `internal/ca`: two-tier CA (self-signed root → host/user intermediates → Ed25519
  leaves), file-backed `crypto.Signer` custody, cert templates (SPIFFE URI SAN +
  generation extension + TTLs), trust bundle.
- `internal/identity`: SPIFFE ID type + trust-domain (D-25a) + cert-extension helpers.
- `internal/auth`: mTLS gRPC server (standalone) exposing `ResourceService` +
  `WatchService`; **bootstrap** self-mints CA + its own server cert + a bootstrap
  admin user cert.
- `cmd/ochyros/auth.go` (the `auth` role); `cmd/ochctl` (apply/get/list/watch).
- `proto/` + generated `internal/api` (`ochyros.v1`).

**Out of scope (later increments / milestones)**
- **Postgres backend + `LISTEN/NOTIFY`** — the immediate follow-on, same interface,
  its own testcontainers stage. M2a ships on SQLite.
- Watch **compaction / store-epoch**, and the in-memory **fan-out cache** (the
  10k-agent optimization) — deferred until the log grows / agents connect.
- `JoinService` and agent enrollment (M2b); renewal + generation-counter *logic*
  and `och login` (M2c); real label-**RBAC** (M4); proxy-fronting of `auth` (a later
  wiring step); KMS/HSM custody (behind the same `crypto.Signer`, later).

## 3. Success criteria

- **Demo:** `ochyros auth` bootstraps (CA + admin credential written); the admin
  user cert chains to the root and carries `spiffe://<trust-domain>/user/admin`;
  `ochctl` dials `auth` over mTLS, `apply`s a resource, `get`s it back, and
  `watch`es — and after dropping the watch and mutating during the gap, a
  `watch --since=N` delivers the missed change in order, no gap.
- **Automated:** the above is an in-process integration test; `go test -race ./...`
  green; `go build`/`go vet` clean; `gofmt -l .` empty.

## 4. Architecture & components

A new highest-trust role **`ochyros auth`** joins the binary. It runs an mTLS gRPC
server (standalone in M2a), owns the CA, and reads/writes the backend. All logic in
`internal/`; `cmd/` is thin wiring. New packages:

```
proto/                 ochyros.v1 .proto (ResourceService, WatchService)
internal/api/          generated gRPC/protobuf
internal/identity/     SPIFFE ID, trust domain (D-25a), cert-extension helpers
internal/backend/      Backend interface + SQLite impl (resources + revision-log + Watch)
internal/ca/           CertificateAuthority + two-tier CA + file-backed crypto.Signer
internal/auth/         mTLS gRPC server; bootstrap; wires backend + CA into the services
cmd/ochyros/auth.go    the `auth` subcommand
cmd/ochctl/            minimal operator CLI: apply · get · list · watch
```

`internal/ca` is the **product CA**, distinct from M1's throwaway `internal/tlsutil`
(which stays for the tunnel's dev mTLS).

## 5. Backend + watch stream (SQLite)

```go
type Backend interface {
    Apply(ctx context.Context, r Resource) (Resource, error)   // create-or-update; expectedRevision CAS
    Get(ctx context.Context, kind, name string) (Resource, error)
    Delete(ctx context.Context, kind, name string, expectedRev int64) error
    List(ctx context.Context, kind string) ([]Resource, error)
    Watch(ctx context.Context, kinds []string, since int64) (snap []Resource, ch <-chan Change, err error)
    Close() error
}
type Resource struct { Kind, Name string; Spec []byte; Revision int64 }
type Change   struct { Revision int64; Kind, Name string; Value []byte; Deleted bool }
```

**Schema** — current-state table + append-only log; the log's autoincrement id *is*
the global monotonic revision:

```sql
CREATE TABLE resources (kind TEXT, name TEXT, spec BLOB, revision INTEGER, PRIMARY KEY(kind,name));
CREATE TABLE changes  (revision INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, name TEXT,
                       value BLOB /* NULL = tombstone */, committed TEXT);
```

- **`Apply` = transactional outbox:** one transaction inserts the change row (rowid =
  new revision), then upserts `resources` with that revision. State and log never
  diverge. `expectedRevision` mismatch → a `Conflict` error carrying the current
  version.
- **`Watch` snapshot-then-stream, no gap:** `since==0` reads current state *and*
  `max(changes.revision)=R` in one consistent read, then streams `changes WHERE
  revision > R`; `since==N` skips the snapshot and streams `> N`.
- **In-process broadcast (not polling):** M2a's control plane is a single process,
  so `Apply` broadcasts the new revision to in-process watchers (a `sync.Cond`); each
  wakes, reads `changes > cursor`, emits, advances. When Postgres + replicas arrive,
  `LISTEN/NOTIFY` replaces the broadcast behind the same interface (doc 25, deferred).

## 6. The CA (`internal/ca`)

```go
type CertificateAuthority interface {
    SignHost(ctx context.Context, req HostCertRequest) (*Bundle, error)   // 24h
    SignUser(ctx context.Context, req UserCertRequest) (*Bundle, error)   // 12h
    TrustBundle(ctx context.Context) ([]*x509.Certificate, error)          // the root
}
```

- **Two-tier, self-bootstrapped** (D-23a/D-24): root (ECDSA P-384, self-signed) →
  host + user intermediates (ECDSA P-384) → **Ed25519** leaves. Keys persist to a key
  dir as file-backed `crypto.Signer`s (tier 0, `0600`); restart reloads. KMS/HSM slot
  behind the same `crypto.Signer` later — no issuance-code change. **Trust bundle =
  the root** (leaf validates leaf→intermediate→root), so intermediate rotation later
  needs no edge trust-bundle change. The root file is local for M2a; "root offline /
  out of cluster" (D-23d) is an operational posture honored later via custody tier,
  not an M2a code change.
- **Templates** (doc 03): leaf carries a **SPIFFE URI SAN**
  `spiffe://<trust-domain>/<kind>/<id>` (trust domain from config, D-25a), a
  **generation** extension (custom OID arc; set here so the shape is right — M2c
  drives the counter), and the right TTL (host 24h / user 12h, D-26). Serial ≥64 bits
  from `crypto/rand`; `IsCA:false`, `MaxPathLen:0` on every leaf; **only the public
  key is taken from a CSR** (D-23c) — every SAN/extension/validity is ours.

## 7. The `auth` service, mTLS & bootstrap

**gRPC surface (M2a):** `ResourceService` (Apply/Get/List/Delete, revision-CAS) and
`WatchService` (Watch(kinds, since) → stream). `JoinService`/`CertService` are NOT
gRPC in M2a — issuance is internal, exercised via bootstrap + unit tests.

**Bootstrap** (solves the chicken-and-egg): on first start `auth` (1) generates the
CA; (2) mints its own **server cert** (`SignHost`, `spiffe://<td>/auth/<id>`) for the
listener; (3) mints a **bootstrap admin user cert** (`SignUser`,
`spiffe://<td>/user/admin`, role `admin`) and writes cert+key+trust-bundle to a dir —
like M1's `gen-dev-certs`, but from the real CA. That admin cert is `ochctl`'s
credential and *is the issuance demo*. Restart reloads.

**mTLS both ways** (D-04): `auth` presents its host cert and
`RequireAndVerifyClientCert` against the trust bundle; the caller identity is the
verified cert's SPIFFE ID. `ochctl` trusts the root and presents the admin cert.

**Authz in M2a is thin:** any caller holding a valid cert from our CA may call the
services. Real label-RBAC is M4.

**Config:** `--listen`, `--data-dir` (SQLite), `--ca-dir` (keys), `--trust-domain`,
`--bootstrap-out` (admin credential dir on first start).

## 8. Testing

- **Unit:** `backend` (Apply/Get/Delete/List, revision monotonicity, CAS conflict,
  Watch snapshot-then-stream, resume gap-free, broadcast wakes watchers); `ca`
  (two-tier gen, SignHost/SignUser, chain-to-root, SPIFFE + generation parse,
  **leaf-cannot-sign**, serial ≥64 bits, CSR public-key-only); `identity` (SPIFFE
  parse/format, trust-domain validation).
- **Integration (in-process):** bootstrap → admin cert chains to root with the
  expected SPIFFE ID → mTLS client `Apply`/`Get`/`Watch` → drop stream, mutate,
  reconnect `since=N` → gap-free. The M2a acceptance demo as a test.
- No testcontainers (SQLite in-process). `go test -race`, CI-gated (D-100).

## 9. Dependencies (new)

`google.golang.org/grpc`, `google.golang.org/protobuf`, and **`modernc.org/sqlite`**
— the pure-Go SQLite driver, so `auth`/`ochctl` stay `CGO_ENABLED=0` and
cross-compile cleanly (D-100). Proto in `proto/`, generated into `internal/api` via a
`make proto` target; generated code is committed.

## 10. Within-M2a build order

```
1  proto/ + internal/api (ochyros.v1: ResourceService, WatchService) + make proto
2  internal/identity   SPIFFE ID + trust domain + tests
3  internal/backend     interface + SQLite: resources/changes, Apply/Get/Delete/List (CAS)
4  internal/backend     Watch: snapshot-then-stream + resume + in-process broadcast   ← core
5  internal/ca          two-tier CA + custody + SignHost/SignUser + templates + trust bundle
6  internal/auth        gRPC server: mTLS, bootstrap (mint CA + server + admin cert), wire svc
7  cmd/ochyros/auth.go  the `auth` subcommand
8  cmd/ochctl           apply/get/list/watch over mTLS
9  integration test     bootstrap → verify admin cert → apply/get/watch → resume gap-free
10 docs/demo/m2a-controlplane.md
```

## 11. Decisions realized

D-05/D-07 (short-lived certs, no renewable human certs — TTLs set), D-23/D-23a
(embedded two-tier CA), D-23c (CSR public-key-only), D-24 (Ed25519 leaves / ECDSA
CA), D-25/D-25a (SPIFFE SAN + trust-domain naming), D-26 (TTLs), D-43/D-43a (backend
+ revision-log watch), D-04 (auth terminates caller mTLS), D-98/D-99 (monorepo, one
binary + `ochctl`), D-100 (tests + CGO-free), D-103 (resource envelope + Apply +
revision CAS).

## 12. Risks & open items

- **The watch stream is the load-bearing unknown** — the resume-gap-free property is
  the one that must be airtight (a dropped change is a silently-missed lock later).
  Its own integration test is the guard.
- **`modernc.org/sqlite` concurrency:** SQLite is single-writer; confirm the
  transactional-outbox `Apply` + concurrent `Watch` reads behave under `-race` and
  under `WAL` mode (set `PRAGMA journal_mode=WAL`).
- **Bootstrap idempotency:** a second `--bootstrap` over an existing CA dir must not
  regenerate/overwrite the CA (would invalidate every issued cert). Detect existing
  keys and refuse/skip.
- Trust-domain string is immutable once the CA signs the first cert (D-25a) — set it
  at bootstrap, store it, refuse to change.

## 13. Definition of done

- `go test -race ./...` green incl. the backend watch/resume tests, the CA
  chain/leaf-cannot-sign tests, and the bootstrap→apply→watch→resume integration test.
- `ochyros auth` bootstraps and runs; `ochctl` apply/get/list/watch works over mTLS
  against it; the manual demo in `docs/demo/m2a-controlplane.md` reproduces it.
- `go build`/`go vet` clean, `gofmt -l .` empty, `CGO_ENABLED=0 go build ./...` works
  (pure-Go SQLite).
- No decision gap silently resolved.
