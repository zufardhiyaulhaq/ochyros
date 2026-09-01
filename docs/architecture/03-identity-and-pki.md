# 03 — Identity & PKI

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: X.509 (plus SSH certs for agentless targets). Ed25519. SPIFFE
> URI SANs for identity, custom extensions for authorization hints. Short TTLs
> instead of revocation lists.
>
> **We build the CA, embedded in `ochyros-auth`**, with a two-tier hierarchy
> (offline root in an HSM, online intermediates in KMS). Other CAs remain
> pluggable backends, but this is the default and expected path.

## CA hierarchy

Separate CAs so that compromising one does not grant the others, and so they can
be rotated independently.

| CA | Tier | Signs | Consumed by | Key lives in |
|---|---|---|---|---|
| **Root** | Trust anchor | Only intermediates | Everyone — this is what is pinned | **HSM, offline** |
| **Host intermediate** | Online | Agent and proxy identities | Agents (verify peers), clients (verify the proxy) | KMS |
| **User intermediate** | Online | Human and machine-user identities | **Agents**, to validate incoming sessions | KMS |
| **JWT CA** | Online | Signed assertions for app access | Future | KMS |

Separate intermediates so compromising one does not grant the others, and so they
rotate independently — **without touching the fleet's trust bundle.** See below.

Key storage is the CA backend's problem (KMS, PKCS#11, HSM). Our side only ever
touches `crypto.Signer`, so swapping backends is configuration, never a refactor.

```go
type Signer interface {
    Public() crypto.PublicKey
    Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error)
}
```

`crypto.Signer` already is that interface. KMS backends implement it. Do not
invent your own.

## SPIFFE identity scheme

Identity goes in the X.509 **URI SAN**. This is essentially the SPIFFE X509-SVID
spec, and it buys interop with `go-spiffe`, Envoy, and Istio for free.

```
spiffe://<trust-domain>/<kind>/<subkind>/<id>

spiffe://acme.example/agent/node/9f2b4c1a-...      VM agent (host UUID)
spiffe://acme.example/agent/kube/prod-us-east      k8s agent (cluster name)
spiffe://acme.example/proxy/proxy-2                proxy
spiffe://acme.example/user/alice                   human
spiffe://acme.example/bot/ci-deployer              machine user
```

Trust domain = the **installation's** identity: a DNS-format name the operator
controls (e.g. `ochyros.acme.example`), **unique per install**, chosen at install
time and **immutable** thereafter. It is *not* a Kubernetes cluster name — one
control plane fronts agents in many clusters — and renaming it re-issues every
cert in the fleet. See [D-25a](../DECISIONS.md).

## What goes in a certificate

Split **identity** (stable, in the SAN) from **authorization** (mutable, in
extensions). This distinction drives everything below.

### User certificate

```
Subject:            CN=alice
URI SAN:            spiffe://acme.example/user/alice
Validity:           12h
KeyUsage:           digitalSignature
ExtKeyUsage:        clientAuth
Custom extensions (OID arc 1.3.6.1.4.1.<PEN>.1.*):
  .1  roles         ["developer","oncall"]        ← NAMES only, not definitions
  .2  traits        {"groups":["eng"],"email":...} ← from the IdP
  .3  logins        ["alice","ubuntu"]             ← resolved OS logins
  .4  generation    0                              ← see [05]
  .5  mfa_verified  true
  .6  route_to      {"cluster":"prod"}             ← optional pinning
```

**Role names, not role definitions.** The enforcement point looks up the current
definition from its policy cache. This means editing a role takes effect
immediately for new actions in existing sessions, rather than waiting out a 12h
TTL. See [06](06-authorization.md).

Get a Private Enterprise Number from IANA rather than squatting on an arc.

### Host certificate

```
Subject:            CN=node-7
URI SAN:            spiffe://acme.example/agent/node/9f2b4c1a-...
DNS SANs:           node-7, node-7.internal          ← for agentless/sshd interop
Validity:           24h (renewable — see [05])
ExtKeyUsage:        serverAuth, clientAuth           ← agents are both
Custom extensions:
  .1  roles         ["node"]                         ← component role, not user role
  .4  generation    17
  .7  join_method   "iam"                            ← auditable provenance
```

## Key algorithm

Two independent choices — do not conflate them:

| Key | Algorithm | Why |
|---|---|---|
| **Leaf** (user, agent, proxy) | **Ed25519** | Small, fast, no parameter choices, no nonce-reuse footguns. Generated client-side, never in an HSM. |
| **CA** (root + intermediates) | **ECDSA P-384** | **Major HSMs and cloud KMS do not support Ed25519 signing.** See the HSM section below. |

An Ed25519 subject public key signed with ECDSA is valid X.509 and valid SSH — Go
handles both. Keep an ECDSA P-256 leaf path for anything that rejects Ed25519
(older Kubernetes API server configurations). **Do not support RSA for new
issuance.**

Generate a **fresh keypair on every issuance and renewal.** Key rotation is then
free, and a leaked key has a bounded lifetime.

## TTLs

| Credential | TTL | Renewal |
|---|---|---|
| User cert (human) | 12h, max 24h | Re-authenticate via SSO |
| User cert (elevated, access request) | **1h default**, up to role `max_duration` | Re-request + approval |
| Bot / machine-user cert | 1h | Auto-renew, generation-protected |
| Host cert (agent, proxy) | 24h | Auto-renew at ~50% |
| CA | 10y | Multi-phase rotation, [05](05-credential-lifecycle.md) |

12h for humans is chosen so one login covers one working day. Shorter is more
secure and more annoying; make it a per-role option (`max_session_ttl`) and let
operators tighten it for privileged roles.

## Revocation

**There is no CRL and no OCSP.** Two mechanisms instead:

1. **Short TTLs.** Deprovision in the IdP; the user is gone within one TTL.
   This handles the ordinary case (someone leaves the company).
2. **Locks.** An out-of-band deny list distributed on the watch stream and
   enforced by agents, including termination of live sessions. This handles the
   urgent case. See [06](06-authorization.md).

CRLs were rejected because they require every enforcement point to fetch and
freshen a list, which is the same distribution problem as locks but with worse
semantics (no live-session termination, no reason string, no expiry).

## Identity vs authorization — the rule

| | Where | Mutability |
|---|---|---|
| **Who you are** | SPIFFE ID in the URI SAN | Never changes for the life of the principal |
| **What you may do** | Role names in a cert extension + definitions from the watch stream | Changes constantly |

Never put a role *definition* (label selectors, allowed logins, k8s resources)
into a certificate. It goes stale, it cannot be revoked, and it bloats the cert.

## We build the CA. It lives in `ochyros-auth`.

**Settled: `ochyros-auth` issues certificates itself.** Not step-ca, not Vault, not
SPIRE. Those remain *backends* behind an interface for shops with a corporate CA
mandate, but the default and expected path is embedded.

### Why not delegate to step-ca

An earlier draft recommended step-ca. That conflated two things: "certificate
signing is commodity" means **use commodity libraries**, not **run a second
service**.

| | Embedded (chosen) | step-ca as a separate service |
|---|---|---|
| Critical path | In-process | Second stateful service must be up for **any login or renewal** |
| Attestation logic ([04](04-agent-enrollment.md)) | Ours | Ours anyway — step's provisioners authenticate the joiner, but ProvisionToken rules, labels, and role assignment are ours |
| Cert contents | Ours | Ours anyway — roles, traits, generation are computed by us and pushed in as template data |
| CA rotation ([05](05-credential-lifecycle.md)) | Ours | Ours anyway — our five-phase fleet-wide model is not something step-ca orchestrates |
| HSM / KMS | `go.step.sm/crypto/kms` **as a library** | Via the service |
| Operational surface | One binary | Two services, two upgrade paths, two failure modes |

Once you subtract everything we must write regardless, what step-ca adds over
`crypto/x509` plus a KMS `Signer` is provisioners we are reimplementing and an
ACME server we do not need.

**Use step's libraries, not step's server:** `go.step.sm/crypto/kms` gives us
every KMS/HSM backend behind one interface, and `go.step.sm/crypto/x509util` gives
templating. That is the right relationship.

### What is actually hard

Not `x509.CreateCertificate` — that is stdlib and well-trodden. The risks are:

| Risk | Control |
|---|---|
| Key custody | HSM/KMS via `crypto.Signer` — below |
| Predictable serial numbers | ≥64 bits from `crypto/rand`. Never a counter. |
| Template errors (accidentally issuing a CA cert) | `BasicConstraintsValid: true`, `IsCA: false`, `MaxPathLen: 0` on every leaf. Unit-test that a leaf cannot sign. |
| Signing attacker-controlled fields | Never copy CSR extensions. Build the template from **our** resolved identity; take only the public key from the CSR. |
| Rotation orchestration | [05](05-credential-lifecycle.md) — ours regardless |

> **Take the public key from the CSR and nothing else.** Every SAN, extension, and
> validity bound is set by us from the authenticated identity. A CSR is a request,
> not a specification.

## Two-tier hierarchy: offline root, online intermediates

```
                 ┌──────────────────────────────┐
                 │  ROOT CA          10 years   │   HSM, OFFLINE
                 │  signs ONLY intermediates    │   used ~once a year
                 └───────────┬──────────────────┘
                             │
            ┌────────────────┴────────────────┐
   ┌────────▼─────────┐            ┌──────────▼───────┐
   │ HOST intermediate│            │ USER intermediate│   KMS, ONLINE
   │  1 year          │            │  1 year          │   in ochyros-auth
   └────────┬─────────┘            └──────────┬───────┘
            │                                 │
      agent + proxy certs               user + bot certs
          24h                                12h
```

**The root is the trust anchor distributed to every agent and client. Only
intermediates sign leaves.**

This is the single most valuable structural decision here, because of what it does
to rotation:

| Operation | Frequency | Trust bundle changes at the edge? |
|---|---|---|
| **Intermediate rotation** | Yearly, or on suspicion | ❌ **No** — the root still validates the chain |
| Root rotation | ~decade | ✅ Yes — the full five-phase dance ([05](05-credential-lifecycle.md)) |

**Routine CA rotation stops requiring a fleet-wide trust-bundle update.** The
frightening part of [05](05-credential-lifecycle.md) — an agent offline during
`update_servers` getting stranded — now applies only to root rotation, which
happens roughly never.

Intermediate compromise is handled by pushing a **CA revocation on the watch
stream** (the same mechanism as locks, [06](06-authorization.md)) and issuing a
replacement from the root. No CRL, consistent with [D-06](../DECISIONS.md).

## HSM / KMS integration

**`crypto.Signer` is the entire abstraction.** `x509.CreateCertificate` takes a
`crypto.Signer`, so any HSM driver implementing it works with zero changes to
issuance code.

```go
type Signer interface {
    Public() crypto.PublicKey
    Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error)
}
```

### Key custody is a spectrum, not a binary

**HSM is optional.** Requiring one to run the product is a disqualifying adoption
barrier for small teams, homelabs, and evaluation. What matters is that the
operator can *see* which tier they are on and what it does and does not defend
against.

| Tier | Storage | Defends against | Does **not** defend against |
|---|---|---|---|
| **0** | File on disk | Little | Root on the node, filesystem backups, image layers |
| **1** | Kubernetes Secret | Casual access; scoped by RBAC | `get secrets` in the namespace, etcd access, node compromise |
| **2** | K8s Secret **+ etcd encryption at rest** (KMS provider v2) | + stolen etcd snapshots and backups | `get secrets` in the namespace, live pod compromise |
| **3** | Cloud KMS — key never enters the cluster | + everything above | A compromised auth pod can still *request* signatures |
| **4** | PKCS#11 HSM | + KMS operator, cloud provider; FIPS boundary | Same as tier 3 while the service is running |

> **The honest limit of tiers 3 and 4:** they prevent the key from being
> *exfiltrated*, not from being *misused* while `ochyros-auth` is compromised. An
> attacker with code execution in the auth pod can request arbitrary signatures
> either way. What an HSM buys is that they cannot take the key with them, and
> that every signature is logged on the HSM side. Real, but narrower than it
> sounds — do not let an HSM substitute for hardening the service.

**Do not gate startup on the tier.** There is no reliable way for the binary to
know it is "in production." Instead, make custody **visible**:

```
ochctl auth status
  root CA          ECDSA P-384   custody: tier 4 (pkcs11)   ✅ offline
  host intermediate ECDSA P-384  custody: tier 2 (k8s secret + etcd enc)
  user intermediate ECDSA P-384  custody: tier 1 (k8s secret)  ⚠️  etcd encryption not detected
```

Log the tier at startup, expose `ochyros_ca_key_custody_tier{ca}` as a metric
([17](17-observability.md)), and warn — loudly, once — when etcd encryption at
rest cannot be confirmed. Surface the posture; let the operator own the risk.

### Where the tiers actually differ in consequence

The two-tier hierarchy changes the calculus, and this is the reason a Kubernetes
Secret is defensible for intermediates:

| Key | Leak consequence | Reasonable custody |
|---|---|---|
| **Intermediate** | **Recoverable.** Revoke on the watch stream, mint a replacement from the root. No fleet-wide trust change. An incident, not a catastrophe. | Tier 1–4. **Tier 2 is a sound default.** |
| **Root** | Re-establish trust across the entire fleet from scratch. | **Tier 3–4, and offline.** Used ~yearly; it has no reason to be reachable from the cluster at all. |

**Hold the line on the root, relax on the intermediates.** A YubiKey in a safe is
a perfectly good root store for most installations — it costs $50 and is used once
a year.

### Backends

| Backend | Library | Tier | For |
|---|---|---|---|
| **Kubernetes Secret** | `client-go` | 1–2 | **Default on Kubernetes.** Shared naturally across auth replicas. |
| **AWS KMS** | `go.step.sm/crypto/kms/awskms` | 3 | Pod auth via IRSA ([20](20-kubernetes-deployment.md)) |
| **GCP Cloud KMS** | `go.step.sm/crypto/kms/cloudkms` | 3 | Workload Identity |
| **Azure Key Vault** | `go.step.sm/crypto/kms/azurekms` | 3 | Managed Identity |
| **PKCS#11** — Luna, Utimaco, nCipher, YubiHSM2, SoftHSM | `go.step.sm/crypto/kms/pkcs11` | 4 | On-prem, FIPS |
| **YubiKey PIV** | `go.step.sm/crypto/kms/yubikey` | 4 | **The offline root.** Cheap and appropriate. |
| **File** | stdlib | 0 | Development, `--demo` |

All of them are the same `crypto.Signer` behind the same interface, so moving up a
tier is a config change plus a key rotation — never a code change.

### Hardening the Secret path

If tier 1–2 is the default, make it as good as it can be:

```yaml
# 1. Dedicated namespace, no other workloads
# 2. RBAC scoped to the exact secret name — not `get secrets` on the namespace
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["ochyros-ca-host", "ochyros-ca-user"]   # ★ names, not wildcards
    verbs: ["get", "watch"]
```

```
✅ enable etcd encryption at rest with a KMS provider (v2)  ← the single biggest win
✅ RBAC by resourceName; audit `get` on these secrets in the k8s audit log
✅ dedicated namespace + NetworkPolicy; no other workloads
✅ hot-reload on Secret change so rotation needs no restart
✅ auto-generate on first start (self-bootstrapping install)
❌ never mount the CA secret into any pod other than ochyros-auth
❌ never let the operator or proxy SA read it
```

Kubernetes Secrets are also a genuinely *better* fit than files here: three auth
replicas share one Secret naturally, where files would need an RWX volume or
duplicated key material.

```yaml
ca:
  root:
    kms: { type: pkcs11, module: /usr/lib/softhsm/libsofthsm2.so, pin: ${HSM_PIN} }
    key: "pkcs11:object=ochyros-root;type=private"
  intermediates:
    host: { kms: { type: awskms, region: eu-west-1 }, key: "arn:aws:kms:...:key/abc" }
    user: { kms: { type: awskms, region: eu-west-1 }, key: "arn:aws:kms:...:key/def" }
```

Separate keys per CA — that is what makes independent rotation possible.

### Five realities that will bite you

**1. HSMs mostly do not support Ed25519 — the CA key will be ECDSA.**

AWS KMS supports RSA and ECC NIST P-256/384/521 for signing; **no Ed25519.** Azure
Key Vault is similar. GCP Cloud KMS is likewise EC P-256/P-384 and RSA for
asymmetric signing. PKCS#11 v3.0 defines `CKM_EDDSA` but deployed firmware support
is uneven.

**This does not break [D-24](../DECISIONS.md), because the two keys are independent:**

```
CA key      ECDSA P-384    lives in the HSM, signs
Leaf key    Ed25519        generated by the client/agent, never in the HSM
```

A certificate with an Ed25519 subject public key and an ECDSA signature is
perfectly valid X.509, and Go handles it. Same for SSH certificates. So: **Ed25519
leaves, ECDSA P-384 CA.** Amend the expectation, not the design.

**2. Signing is a network call.** 10–50 ms for cloud KMS. Irrelevant for logins;
it matters when re-issuing a fleet:

```
10,000 agents × 50 ms serialized = 8 minutes
→ parallelize issuance, and respect KMS request quotas (AWS KMS throttles)
```

**3. HSM unavailable = no issuance.** No logins, no renewals. Note that
**verification never touches the HSM** — only the public trust bundle, cached
everywhere. So an HSM outage stops new sessions but existing ones continue, and
agents keep enforcing from cached policy ([D-13](../DECISIONS.md)). Long-ish host
cert TTLs (24h) are the buffer.

**4. PKCS#11 needs cgo and a vendor `.so`.** Real constraint for the
Kubernetes-first deployment ([20](20-kubernetes-deployment.md)): the image must
carry the vendor module, and network HSMs need client config and often a
`hostNetwork` or specific NetworkPolicy. Ship a `pkcs11` build-tag variant rather
than bloating the default image.

**5. HSM keys cannot be exported — plan backup before generation.** Either use
vendor-native cloning/backup (quorum cards, M-of-N ceremony) or accept that losing
the root means re-establishing trust from scratch. For cloud KMS, use multi-region
key replication. **Decide this at key-generation time; it cannot be retrofitted.**

### FIPS

For regulated deployments the HSM covers the CA key, but the rest of the binary
needs a validated module: Go 1.24+ ships a FIPS 140-3 module (`GODEBUG=fips140=on`),
or use BoringCrypto. Note that although FIPS 186-5 (2023) approves EdDSA,
CMVP-validated implementations lag — another reason the regulated profile is
ECDSA end to end.

This interacts with [16](16-cryptography.md): FIPS 140-3 governs cryptographic
**modules**, and ML-KEM is already an approved algorithm (FIPS 203, Aug 2024) —
what lags is CMVP-**validated implementations** of it. A temporary module-supply
gap, not a standards conflict. Make the crypto profile selectable (`pq-2026`
default; `fips-140-3` bounded by what the validated module implements), log the
active profile, and re-check at each Go release. See [16](16-cryptography.md)
and [22](22-compliance.md).

## Backends remain pluggable

The `CertificateAuthority` interface stays ([13](13-extensibility.md)) so that a
shop mandated to use a corporate CA can point at one:

| Backend | Status |
|---|---|
| **Embedded** (`crypto/x509` + `go.step.sm/crypto/kms`) | ✅ **Default. This is what we build.** |
| step-ca | Supported, for existing step deployments |
| Vault PKI | Supported, for Vault shops |
| SPIRE | Future. No human/SSO identity story — [14](14-identity-mapping-and-jit.md) |

Backends that cannot express our five-phase rotation return
`ErrRotationUnsupported`; the operator drives rotation in that system's terms
while we handle trust-bundle distribution.

## Open questions

- Do we need a separate CA per trust domain for multi-tenancy, or namespace
  within one?
- Cross-signing for migrating an existing installation onto a new root
- Whether to publish an OIDC discovery endpoint so third parties can verify our
  JWTs (needed for app access later)
