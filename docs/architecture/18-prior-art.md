# 18 — Prior Art & Landscape

> Why this exists, and what we are deliberately doing differently. Written so we
> stay honest about differentiation rather than rediscovering it in a sales deck.

## The field

| Project | License | Data plane | Policy | Control plane | Notes |
|---|---|---|---|---|---|
| **Teleport** | AGPL + proprietary enterprise | mTLS reverse tunnels | Bespoke role resources | Standalone binaries | The reference implementation. Most of these docs describe its shape. |
| **Octelium** | Apache 2.0 | WireGuard **or** QUIC; HTTPS for clientless | **CEL + OPA**, L7 ABAC | **Kubernetes-native** | Closest to what we are building. See below. |
| **Boundary** (HashiCorp) | BUSL | TLS, worker↔controller | HCL policy | Standalone | Session *brokering* model — workers ask permission per session |
| **Pomerium** | Apache 2.0 | HTTP reverse proxy | Rego-ish / PPL | Standalone | Identity-aware proxy for HTTP. Narrower scope, cleaner codebase. |
| **Tailscale** | BSD (client) | **WireGuard mesh**, STUN/DERP | ACL file | SaaS coordinator | True mesh. No central data path → no session recording. [01](01-connectivity-model.md) |
| **Cloudflare Access** | Proprietary | Reverse tunnel (`cloudflared`) | Cloudflare policy | SaaS | The relay model at scale, fully managed |
| **SPIRE** | Apache 2.0 | n/a — identity only | n/a | Standalone | Workload identity. No human/SSO story. [03](03-identity-and-pki.md) |

## Octelium — the closest comparison

Apache 2.0, explicitly positioned as a Teleport alternative. Its stated
architecture ([octelium.com](https://octelium.com/solutions/teleport-alternative-open-source)
— vendor marketing, so treat claims about competitors sceptically):

- **Data plane:** WireGuard (kernel + userspace) *or* full QUIC tunneling; HTTPS
  for clientless access; gRPC internally
- **Policy:** L7-aware ABAC via **CEL and OPA**, per-request, with separated
  **PEP/PDP** planes
- **Control plane:** Kubernetes-native, declarative resources
- **Identity:** OIDC/SAML, FIDO2 with hardware attestation, TOTP, **TPM 2.0
  device trust**, workload identity via OIDC, OAuth2 bearer tokens for AI agents
- **SSH:** embedded SSH server, no external `sshd` — the same conclusion as
  [07](07-ssh-access.md)
- **Extras:** secretless credential injection, OTEL-native observability

### What we should take from it

**1. CEL for policy conditions — considered, deferred ([D-30](../DECISIONS.md)).**
CEL (Google's Common Expression Language, `google/cel-go`) is the strongest
candidate if we ever need an expression language: pure Go, embeddable,
**non-Turing-complete — guaranteed termination** (Rego can loop; CEL cannot),
and already familiar to Kubernetes users (`ValidatingAdmissionPolicy`).

But **v1 does not need it.** Every condition the design actually uses has a
**structured** equivalent — moderator eligibility is a role list
([21](21-moderated-sessions.md)), auto-approval is a trait match, reviewer
constraints are a regex on the reason ([14](14-identity-mapping-and-jit.md)).
Structured matchers stay statically analyzable, which is what lets
`och debug policy` explain a decision. The `where` field is **reserved** in the
role schema so adding CEL later is additive, not a breaking change — and if it
is ever added, it is permitted in `allow` conditions only, never in `deny`
([D-15](../DECISIONS.md)).

**2. PEP/PDP is the right vocabulary — and we sit at a specific point in it.**

Their split (enforcement scales independently of decision) is the classic XACML
model, where the PEP *calls* the PDP per request. Ours pushes policy to the PEP
instead:

| | PEP calls PDP (Octelium-style) | **PEP holds cached policy (ours)** |
|---|---|---|
| Freshness | Always current | Bounded staleness (`max_staleness`) |
| Availability | PDP outage = **no access anywhere** | Agent serves from cache; degrades, does not fail |
| Latency | Network round trip per decision | Local |
| Blast radius | PDP is a global SPOF | None |

We chose availability ([D-13](../DECISIONS.md)) because agents sit in networks we do
not control and a control-plane blip must not lock everyone out of everything.
Their choice is defensible for a Kubernetes-native deployment where the PDP is a
pod away. **Ours is a deliberate trade, not an oversight — record it as such.**

**3. Kubernetes-native control plane — a real option, with a real tax.**

Running the control plane *as* Kubernetes resources gets you HA, etcd, RBAC,
operators, and GitOps for free. It is genuinely elegant, and it is relevant to our
open questions on HA ([D-66](../DECISIONS.md)) and resource model
([D-67](../DECISIONS.md)).

The cost: **you must run a Kubernetes cluster to get SSH access to a VM.** For a
team with twelve EC2 instances and no cluster, that is a disqualifying adoption
tax.

**Position (revised — [D-73](../DECISIONS.md)):** we went **Kubernetes-first** too,
but resolved the tax differently: the control plane runs on Kubernetes and ships
as a Helm chart plus an Operator, while **CRDs are an input method rather than the
backend** ([20](20-kubernetes-deployment.md)). Postgres stays the source of truth,
so a standalone deployment remains possible.

This is a narrower gap than before, and honesty requires saying so: if the
standalone path is allowed to rot, we will have adopted Octelium's main adoption
cost for nothing.

**4. Device trust (TPM 2.0) and secretless credential injection** are genuine
feature gaps, both already on our deferred list
([12](12-tech-stack-and-roadmap.md)). Credential injection in particular is the
main reason to want database access — the user never sees the DB password.

**5. Bearer tokens for AI agent access** is an emerging use case worth watching.
Our bot/machine-user model ([14](14-identity-mapping-and-jit.md)) covers the
identity half; short-lived scoped credentials for an autonomous agent are a
plausible v2 feature.

### Claims to treat as positioning, not architecture

Fair is fair — some of the differentiation is framing:

| Claim | Reality |
|---|---|
| "WireGuard/QUIC native data plane vs Teleport's mTLS reverse tunnels" | QUIC *is* TLS 1.3. And they still need "gateway infrastructure for NAT traversal," so it is not a peer-to-peer mesh — WireGuard replaces TLS on the client→gateway leg, then the gateway does L7 termination exactly like a proxy. The architectures are closer than the framing suggests. |
| "Kubernetes-native vs proxy/auth/node services" | Not opposed — Teleport deploys on Kubernetes fine. The real difference is whether Kubernetes is *required*, which is a cost as well as a benefit. |
| "OTEL-native observability (Teleport: audit logs only)" | Teleport has OTEL tracing. And conflating audit with telemetry is a mistake we explicitly avoid — see [17](17-observability.md). Being "OTEL-native" for audit would be a **downgrade**, not an upgrade. |

## Where Ochyros actually differs

Honest differentiation, not marketing:

| | Our position |
|---|---|
| **Licensing** | **Apache 2.0, single licence — and no feature ever gated behind a paid tier** ([D-60a](../DECISIONS.md), [D-1b](../DECISIONS.md)). This is the gap most Teleport users cite. |
| **Deployment floor** | ⚠️ **Weakened by [D-73](../DECISIONS.md).** We are now Kubernetes-first too. What preserves this is keeping the standalone path *genuinely CI-tested*, not merely documented — see [20](20-kubernetes-deployment.md). |
| **PQC by default** | Hybrid ML-KEM required internally from v1 ([16](16-cryptography.md)). Nobody else in this table does this yet. |
| **Availability under control-plane outage** | Agents serve from cached policy rather than failing closed ([D-13](../DECISIONS.md)). |
| **Open-ended by construction** | Pluggable CA, transport, policy engine, backend, protocol handlers ([13](13-extensibility.md)). Most alternatives are monolithic. |
| **Host identity done properly** | NSS/PAM so FreeIPA/AD/SSSD work with zero specific integration ([15](15-host-identity-and-pam.md)). |

## Where we are behind

Worth stating plainly so nobody is surprised:

- No database, web app, or RDP access ([12](12-tech-stack-and-roadmap.md))
- No device trust / TPM attestation for clients
- No secretless credential injection
- No web UI yet (full console committed as M8 — [12](12-tech-stack-and-roadmap.md))
- **No code.** Everything above is a design.

## Open questions

- ~~Should we contribute to Octelium rather than build a competitor?~~
  ✅ Resolved: no ([D-71](../DECISIONS.md)) — a fully-open alternative with no
  enterprise tier is the reason this project exists.
- Is "no Kubernetes required" a real differentiator, or nostalgia?
