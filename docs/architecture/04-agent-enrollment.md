# 04 — Agent Enrollment (Joining)

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: Attestation-based join methods are the default. Shared-secret
> tokens exist as a fallback for bare metal with no platform identity.
> Every agent config carries a **CA pin**.

## The bootstrap problem

An agent starts with no certificate. It cannot do mTLS. But it must not hand a
credential to an impostor. Both directions of trust are missing at once.

```
Agent has: a join config + a CA pin + (maybe) a secret
  │
  ├─ 1. generate an Ed25519 keypair. The private key NEVER leaves the host.
  │
  ├─ 2. TLS to the control plane — ONE-WAY, not mTLS.
  │        server verified via the CA PIN  ─────────┐
  │                                                  │ see below
  ├─ 3. send: CSR + join proof + requested role + host UUID + labels
  │
  ├─ 4. control plane validates the proof against a ProvisionToken rule
  │
  ├─ 5. returns: signed host cert  +  the full CA trust bundle
  │
  ├─ 6. write identity to /var/lib/ochyros/identity  (0600, root-owned)
  │
  └─ 7. RECONNECT with full mTLS. The join proof is now garbage.
```

## Verifying the server before you trust it

Three options, in preference order:

**1. CA pin (optional, recommended).** Config carries `ca_pin: sha256:5f2b...` —
the SHA-256 of the control plane CA's SubjectPublicKeyInfo. Pinning is not
mandatory — options 2 and 3 are equally valid ways to verify — but where it is
used it must be implemented as **"the pinned CA is the only trusted root,"** not
"the pin appears somewhere in the chain."

```go
// Build a trust pool from ONLY the pinned certs, then verify the chain against
// it. Presence of the (public) CA cert in the presented chain proves nothing on
// its own — an attacker can staple the real, public CA cert beside a leaf it
// signed itself. The chain must actually validate up to a pinned root.
roots := x509.NewCertPool()
for _, c := range presentedChain {
    sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
    if slices.Contains(configuredPins, "sha256:"+hex.EncodeToString(sum[:])) {
        roots.AddCert(c)
    }
}
if len(roots.Subjects()) == 0 {
    return fmt.Errorf("no pinned CA present in the chain — refusing to join")
}
if _, err := presentedChain[0].Verify(x509.VerifyOptions{Roots: roots}); err != nil {
    return fmt.Errorf("server cert does not chain to the pinned CA — refusing to join: %w", err)
}
```

The pin is a **public** value. Safe in Helm values, Terraform, AMIs, git.
Support a *list* so a CA rotation does not invalidate every deployment manifest.

**2. Web-PKI certificate on the proxy.** If the proxy holds a Let's Encrypt cert
for its DNS name, ordinary TLS verification works. Easiest, but trusts the
public CA system.

**3. Ship the CA bundle out of band** via configuration management.

Never allow join with no verification. If neither a pin nor a trusted chain is
available, fail — do not warn and continue.

## ProvisionToken: a secret OR a rule

This is the most commonly misunderstood part of the design. One resource kind,
two completely different semantics:

| | `join_method: token` | `join_method: kubernetes` / `iam` / `github` / `gcp` / `azure` / `tpm` |
|---|---|---|
| Resource contains | **A secret string** | **A matching rule.** No secret. |
| Agent proves | What it *knows* | What it *is* |
| Consumed on use | Yes (single-use) or TTL-bounded | **Never.** Standing policy. |
| Safe to commit to git | ❌ No | ✅ **Yes** |
| Recovery after a long outage | ❌ Manual — operator must issue a new token | ✅ **Automatic** |
| Leak impact | Anyone can join as that role | Nothing — there is nothing to leak |

**Default to the right column.** The difference is not marginal: it is the
difference between an outage that self-heals and one that pages someone.

## Kubernetes join method

The agent proves it is a specific pod running as a specific ServiceAccount in a
specific cluster, using its projected ServiceAccount JWT.

```yaml
kind: token
metadata:
  name: kube-agent-rule            # ← NOT a secret. Commit this.
spec:
  roles: [Kube]
  join_method: kubernetes
  kubernetes:
    type: jwks_uri                 # ← DEFAULT. OIDC discovery + periodic refresh.
    jwks_uri:
      issuer: "https://oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLED539D46..."
      refresh_interval: 1h
    allow:
      - issuer: "https://oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLED539D46..."
        audience: "ochyros.example.com"
        service_account: "ochyros-agent:ochyros-kube-agent"
```

### Never match on a single claim

**Bind issuer + signing key + audience + subject together.** Matching on any one
of them is unsafe:

| Claim alone | Why it is insufficient |
|---|---|
| `aud` | GKE's `PROJECT_ID.svc.id.goog` audience is **shared across every cluster in a project** |
| `iss` | Self-managed / kubeadm clusters all default to `https://kubernetes.default.svc.cluster.local` — identical string, different keys |
| signing key | A restored etcd backup or a cloned cluster shares the key with its origin |
| `sub` | `system:serviceaccount:ns:name` is not globally unique across clusters |

The managed providers **do** issue per-cluster OIDC issuers and per-cluster
signing keys — EKS, GKE, and AKS all do, because IRSA / Workload Identity / and
their equivalents depend on it. But the audience is not always per-cluster, and
self-managed clusters collide on issuer. So: match the tuple.

### Three validation modes

| | `jwks_uri` **(default)** | `static_jwks` | `in_cluster` (TokenReview) |
|---|---|---|---|
| How | Fetch JWKS from the issuer's OIDC discovery endpoint, refresh periodically | Public keys pinned in the rule | Control plane calls the k8s `TokenReview` API |
| Survives provider key rotation | ✅ **Yes** | ❌ **No — every agent fails to join** | ✅ Yes |
| Needs the k8s API reachable | ❌ No | ❌ No | ✅ Yes |
| Needs outbound HTTPS to the issuer | ✅ Yes | ❌ No | ❌ No |
| Works cross-network / cross-cluster | ✅ Yes | ✅ Yes | ❌ No |
| Detects a deleted ServiceAccount immediately | ❌ Only at token expiry | ❌ Only at token expiry | ✅ Yes |
| Use when | **Default.** Any cloud or reachable issuer. | Airgapped only. | The control plane runs in that same cluster. |

> **`static_jwks` is a fallback, not a default.** Pinning keys means a provider
> key rotation you did not initiate breaks every join in that cluster, with a
> confusing signature error and no configuration change to point at. Only use it
> where the issuer is genuinely unreachable, and then monitor for key changes
> out of band.

Discovering the issuer and JWKS URI:

```sh
kubectl get --raw /.well-known/openid-configuration   # → issuer, jwks_uri
```

### JWKS refresh

```
refresh_interval   1h
on fetch failure   keep serving the last known good key set, alarm
cache TTL          honor Cache-Control from the issuer where present
key rollover       accept ANY key in the current set; providers publish the new
                   key before they start signing with it
```

Never hard-fail joins because a JWKS refresh failed — serve stale keys and alarm.
A transient DNS failure at the issuer must not become a fleet-wide join outage.

### The pod side

```yaml
volumes:
- name: join-token
  projected:
    sources:
    - serviceAccountToken:
        path: token
        audience: ochyros.example.com     # ← CRITICAL. Not the default audience.
        expirationSeconds: 600
```

**Two things that will bite you:**

1. **Always set a distinct `audience`.** If you accept the default API-server
   audience, any component that can obtain a token for the API server can replay
   it to you. The audience scopes the token to *your* system — and on GKE it is
   the only thing standing between you and every other cluster in the project,
   which is why the subject and issuer must be matched too.

2. **Re-read the token file on every join attempt.** kubelet rotates the
   projected token in place (~hourly). Caching it in memory at startup means
   rejoin-after-outage fails with a confusing signature error.

### Claims to match

```json
{
  "iss": "https://oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLED539D46...",
  "sub": "system:serviceaccount:ochyros-agent:ochyros-kube-agent",
  "aud": ["ochyros.example.com"],
  "kubernetes.io": {
    "namespace": "ochyros-agent",
    "pod": { "name": "ochyros-kube-agent-7f9c", "uid": "..." },
    "serviceaccount": { "name": "ochyros-kube-agent", "uid": "..." }
  }
}
```

Validate: signature against the current JWKS, then `iss`, `aud`, `sub`, `exp`,
`nbf` — all four claims, against the allow rule. Optionally bind the issued host
cert to the pod UID so it dies with the pod.

## AWS IAM join method

The agent generates a **pre-signed** `sts:GetCallerIdentity` request with a
server-issued challenge in a signed header. The control plane executes it against
STS and learns the caller's ARN. No credential ever transits.

```yaml
kind: token
metadata: { name: prod-vm-rule }
spec:
  roles: [Node]
  join_method: iam
  allow:
    - aws_account: "123456789012"
      aws_arn: "arn:aws:sts::123456789012:assumed-role/prod-node-*"
```

The challenge in the header is what prevents replay: a captured pre-signed
request is bound to a challenge the control plane has already retired.

## Method comparison

| Method | Proof | Best for | Self-heals |
|---|---|---|---|
| `kubernetes` | Projected SA JWT, verified against the issuer's JWKS | Anything in a cluster | ✅ |
| `iam` | Pre-signed STS request | EC2, ECS, Lambda, anything with an IAM role | ✅ |
| `gcp` / `azure` | Instance identity JWT from the metadata service | GCE, Azure VMs | ✅ |
| `github` / `gitlab` | CI OIDC ID token | Ephemeral CI runners | ✅ |
| `tpm` | TPM endorsement key attestation | Bare metal, on-prem | ✅ |
| `token` | Shared secret | Bare metal with no platform identity, dev | ❌ |

## Recovery after an outage

The scenario: **a cluster or VM is down for a day. Certificates expire. What happens?**

```
Attestation methods:
  pod/VM restarts → fresh platform credential → re-join → new host cert
  The ProvisionToken rule was sitting in the backend the whole time.
  NO human involvement. NO secret. Fully automatic.

Shared-secret method:
  pod/VM restarts → token was consumed on first join → cannot re-join
  Operator must issue a new token and redeploy.
  PAGE.
```

Recovery does not require the control plane to reach the Kubernetes API — the
JWT signature check only needs the issuer's public keys, which are already cached.
Even a total cluster-API outage does not block re-joining once pods are running.

**Implication:** with attestation joining, agents do not strictly need renewable
certs at all. They can simply re-join on every renewal cycle, which sidesteps the
entire expiry-and-replay problem in [05](05-credential-lifecycle.md). Prefer this
for agents; keep renewal for cases where re-attestation is expensive.

## Rate limiting and abuse

- Per-rule join rate limit; alarm on a spike (a leaked secret token looks like a
  join storm)
- `token` method: default TTL 1h, default single-use
- Emit a `join` audit event on every attempt, success or failure, carrying the
  method, the proof identity, and the assigned SPIFFE ID
- Cap total agents per rule so a compromised CI pipeline cannot enroll 10,000

## Open questions

- Should host certs be bound to the pod UID / instance ID so they are unusable
  after the workload is replaced?
- Do we support re-join with an existing valid cert as a "proof" (cheap path) or
  always re-attest?
- Should we auto-discover `jwks_uri` from the issuer, or require it explicitly?
  (Auto-discovery is friendlier; explicit is one less SSRF-shaped code path)
- Do we need an allowlist of permitted issuer hosts, to stop a malicious rule
  from pointing the control plane at an attacker-controlled JWKS endpoint?
