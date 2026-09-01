# 13 — Extensibility

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: Every subsystem where a reasonable person could choose differently
> sits behind an interface with a shipped default. Only the security invariants
> in [06](06-authorization.md) are non-negotiable.

## Why open-ended

Three reasons, in order of importance:

1. **Adoption.** A team already running Vault PKI, or on QUIC-hostile networks, or
   with a policy engine they trust, should be able to slot Ochyros in rather than
   migrate to it.
2. **We will be wrong about something.** yamux vs QUIC, bespoke roles vs Cedar,
   Postgres vs etcd — some of these defaults will not survive contact with real
   deployments. Interfaces make being wrong cheap.
3. **Contribution surface.** An OSS project people can extend without forking
   gets extended. One they must fork gets abandoned.

The cost is real: an interface you never swap is worse than a concrete type. So
the rule is **interface where a second implementation is genuinely plausible**,
concrete everywhere else.

## The seams

| # | Seam | Interface | Default | Alternatives |
|---|---|---|---|---|
| 1 | Transport / mux | `Tunnel` | **QUIC** (mandatory yamux/TCP fallback) | HTTP/2, SSH channels |
| 2 | Certificate authority | `CertificateAuthority` | Embedded (`go.step.sm/crypto`) | step-ca, Vault PKI, SPIRE |
| 3 | Join / attestation | `JoinValidator` | token, kubernetes, iam | gcp, azure, github, tpm, custom |
| 4 | Identity provider | `IdentityProvider` | OIDC | SAML, LDAP, local users |
| 5 | Policy evaluation | `Authorizer` | Bespoke label/role evaluator | Cedar, OPA/Rego |
| 6 | Backend / storage | `Backend` | Postgres | etcd, DynamoDB, SQLite (dev) |
| 7 | Audit sink | `AuditSink` | Backend + object storage | Kafka, OpenSearch, syslog, S3 |
| 8 | Session recorder | `Recorder` | asciicast v2 → object storage | Custom, streaming to a SIEM |
| 9 | Protocol handler | `ProtocolHandler` | ssh, kube | postgres, mysql, http, rdp |
| 10 | Secrets / KMS | `crypto.Signer` | File-backed | AWS KMS, GCP KMS, PKCS#11, YubiKey |

Numbers 1, 2, 6, and 9 are the ones that actually matter. The rest are cheap to
add once those exist.

## Interfaces

### 1 — Transport

Everything above the mux takes a `net.Conn`. Nothing outside one file references
yamux or QUIC types. See [02](02-transport-and-multiplexing.md).

```go
type Tunnel interface {
    OpenStream(ctx context.Context) (net.Conn, error)   // proxy side
    AcceptStream() (net.Conn, error)                    // agent side
    Close() error
    Health() TunnelHealth
}

type Transport interface {
    Name() string                                        // "yamux" | "quic"
    ALPN() string
    Dial(ctx context.Context, addr string, tc *tls.Config) (Tunnel, error)
    Serve(l net.Listener, h func(Tunnel)) error
}
```

Agents negotiate: try the preferred transport, fall back on failure. That is what
makes the QUIC migration additive rather than a flag day.

### 2 — Certificate authority

See [03](03-identity-and-pki.md). We are a registration authority: we decide *what*
goes in the cert, the backend decides *how* to sign it.

```go
type CertificateAuthority interface {
    SignUser(ctx context.Context, req UserCertRequest) (*Bundle, error)
    SignHost(ctx context.Context, req HostCertRequest) (*Bundle, error)
    TrustBundle(ctx context.Context, ca CAKind) ([]*x509.Certificate, error)
    Rotate(ctx context.Context, ca CAKind, phase RotationPhase) error
}
```

`Rotate` is the awkward one — not every backend supports our five-phase model.
Backends that cannot must return `ErrRotationUnsupported`, and the operator drives
rotation in that system's own terms while we handle trust-bundle distribution.

### 3 — Join validators

Adding a platform should be one file, not a change to the join pipeline.

```go
type JoinValidator interface {
    Method() string                                      // "kubernetes" | "iam"
    // Challenge is optional — return nil for methods that need no server nonce.
    Challenge(ctx context.Context) ([]byte, error)
    // Validate verifies the proof and returns the attested identity.
    Validate(ctx context.Context, rule *ProvisionToken, proof []byte) (*AttestedIdentity, error)
}

type AttestedIdentity struct {
    Subject  string            // e.g. system:serviceaccount:ns:name, or an ARN
    Issuer   string
    Claims   map[string]any    // for audit and for label derivation
    BoundTo  string            // pod UID / instance ID, if the cert should die with it
}
```

### 5 — Policy

The bespoke evaluator ships as the default because the model is small and
auditable. But policy is the seam most likely to face "we already use OPA."

```go
type Authorizer interface {
    Authorize(ctx context.Context, req AuthzRequest) (Decision, error)
}

type Decision struct {
    Allow  bool
    Reason string          // REQUIRED — surfaces in access.denied. See [06].
    Obligations []Obligation   // e.g. require MFA, record session, max TTL
}
```

`Obligations` is what keeps this from being a plain boolean: a policy engine must
be able to say "allow, but record and require MFA."

> **Constraint:** an external `Authorizer` must still run **at the agent**, from
> cached policy. A design that requires a synchronous call to a remote policy
> server per connection violates [06](06-authorization.md) — it makes availability
> of the policy engine a hard dependency of every session.

### 6 — Backend

```go
type Backend interface {
    Get(ctx, key) (*Item, error)
    Put(ctx, item Item) error
    CompareAndSwap(ctx, expected, replacement Item) error   // for leases/locks
    Delete(ctx, key) error
    Range(ctx, prefix, limit) ([]Item, error)
    Watch(ctx, prefix) (<-chan Event, error)                // ← the hard one
}
```

`Watch` is the requirement that eliminates most candidates. Postgres needs
`LISTEN/NOTIFY` or logical replication; etcd and DynamoDB Streams have it
natively. A backend without a watch primitive forces polling, which breaks the
push model the whole system depends on.

### 9 — Protocol handlers

The slot that makes database and app access additive rather than a rewrite.

```go
type ProtocolHandler interface {
    Protocol() string                    // "ssh" | "kube" | "postgres"
    // Handle owns the stream. identity is already verified; authz already passed.
    Handle(ctx context.Context, stream net.Conn, identity *Identity, target Target) error
    // Authorize lets the handler add protocol-specific checks (k8s verb/resource,
    // SQL database name) on top of the generic label match.
    Authorize(ctx context.Context, identity *Identity, req any) (Decision, error)
}
```

Every future protocol — Postgres, MySQL, Mongo, HTTP apps, RDP — is one
implementation of this. The tunnel, identity, RBAC core, audit, and recording are
already done for it. **This is why the deferred protocols in
[12](12-tech-stack-and-roadmap.md) are deferred rather than out of scope.**

## What is NOT pluggable

These are invariants. A backend or plugin that violates one is rejected, not
accommodated:

| Invariant | Why |
|---|---|
| **The agent is the authoritative enforcement point** | The proxy is internet-facing. Making it a trust boundary makes it a total-compromise SPOF. [06](06-authorization.md) |
| **The proxy never terminates a user session's TLS or asserts an identity** | Same. It routes on the ClientHello and relays; the agent terminates the client's mTLS. [02](02-transport-and-multiplexing.md) |
| **Every access decision emits an audit event with a reason** | An unauditable decision path is not a security control. [10](10-audit-and-recording.md) |
| **Certificates are short-lived; there is no long-lived credential** | The entire revocation story depends on it. [03](03-identity-and-pki.md) |
| **Deny always wins** | Any policy engine must honor this. [06](06-authorization.md) |
| **Agents never require inbound connectivity** | The core operational promise. [01](01-connectivity-model.md) |

Write these into `CONTRIBUTING.md`. They are the things a well-meaning PR will
erode first, because each individual erosion looks like a reasonable optimization.

## Plugin mechanism

**Compile-time registration in v1**, not dynamic loading.

```go
func init() { join.Register(&KubernetesValidator{}) }
```

Go plugins (`plugin.so`) are fragile — exact toolchain matching, no Windows, easy
to break across versions. For a security-critical binary, "recompile with your
extension" is an acceptable ask, and it keeps the supply chain auditable.

Revisit with an out-of-process model (gRPC plugins, `hashicorp/go-plugin`) if
third parties actually want to ship closed-source extensions. Note that
out-of-process policy plugins collide with the caching constraint above.

## Configuration

Config resolves in a fixed order, later overriding earlier: defaults → config
file → environment → flags. Every seam is named in config:

```yaml
transport:  { type: quic }        # the yamux/TCP fallback is always on — D-21
ca:         { type: embedded }    # or: step, vault — pluggable backends [03]
backend:    { type: postgres, dsn: ... }
authorizer: { type: builtin }
audit:      { sinks: [ {type: backend}, {type: kafka, brokers: [...]} ] }
```

Fail fast and loudly on an unknown `type` — never silently fall back to a default.
A typo in `ca.type` that quietly uses the embedded CA in production is the kind of
bug that is discovered during an incident.

## Open questions

- Does `Authorizer` need to see the full request body for protocol-aware
  decisions, or only the parsed metadata? (Body access is powerful and dangerous.)
- Should `ProtocolHandler` be able to declare its own resource kind for RBAC, or
  must new protocols extend the core role schema?
- Versioning: what is our compatibility promise for these interfaces pre-1.0?
