# Architecture — Identity-Aware Access Platform

Generic design reference for an identity-aware infrastructure access platform:
RBAC'd, fully-audited access to VMs and Kubernetes clusters via agents that dial
out to a proxy fronting a control plane. These documents describe **how such a
system works** and the **option space** at each decision point — the *choices* a
particular build makes live in the decision register, not here.

**Ochyros** is the reference implementation, and it names the concrete examples
throughout (`ochyros-auth`, `ochyros-proxy`, `ochyros-agent`, the `och` / `ochctl`
CLIs — `och`, deliberately not `oc`, the OpenShift client).

## The three layers

| Layer | Where | Answers |
|---|---|---|
| **Architecture** | this directory | *How* it works; the option space and trade-offs (generic) |
| **Decisions** | [`../DECISIONS.md`](../DECISIONS.md) | *What* Ochyros chose, its status, and what would revisit it |
| **Milestones** | [`../MILESTONE.md`](../MILESTONE.md) | *In what order* Ochyros is built |

Each doc opens with a pointer to the decisions it realizes; the register is
authoritative for every choice.

## Read in this order

| # | Document | Answers |
|---|----------|---------|
| [00](00-overview.md) | System overview | What are the pieces, what does an end-to-end request look like |
| [01](01-connectivity-model.md) | Connectivity model | Why reverse tunnels and not STUN / WireGuard mesh |
| [02](02-transport-and-multiplexing.md) | Transport & multiplexing | TCP/TLS/ALPN/streams; how the proxy talks to an agent |
| [03](03-identity-and-pki.md) | Identity & PKI | CA hierarchy, SPIFFE IDs, what's in a certificate |
| [04](04-agent-enrollment.md) | Agent enrollment | How an agent with no cert gets one |
| [05](05-credential-lifecycle.md) | Credential lifecycle | Renewal, replay detection, CA rotation |
| [06](06-authorization.md) | Authorization | Role model, who enforces, locks |
| [07](07-ssh-access.md) | SSH / VM console | PTYs, the SSH connection protocol, recording |
| [08](08-kubernetes-access.md) | Kubernetes access | The impersonation proxy |
| [09](09-proxy-topology.md) | Proxy topology | Multiple proxies, discovery, sizing |
| [10](10-audit-and-recording.md) | Audit & recording | Event stream and session replay |
| [11](11-client.md) | Client binary | Login, cert storage, kubectl/ssh interop |
| [12](12-tech-stack-and-roadmap.md) | Tech stack & roadmap | Libraries, build order, what to steal |
| [13](13-extensibility.md) | Extensibility | The pluggable seams, and the invariants that are not |
| [14](14-identity-mapping-and-jit.md) | Identity mapping & JIT | IdP groups → roles; just-in-time elevation |
| [15](15-host-identity-and-pam.md) | Host identity, NSS & PAM | POSIX users, FreeIPA/AD/SSSD, minimal hosts |
| [16](16-cryptography.md) | Cryptography & PQC | Hybrid post-quantum, crypto agility |
| [17](17-observability.md) | Observability | OTEL from day zero; why audit is separate |
| [18](18-prior-art.md) | Prior art & landscape | Teleport, Octelium, Boundary — and where we differ |
| [19](19-identity-integrations.md) | SCIM, device trust, workload identity | Lifecycle, hardware-bound devices, OAuth2 |
| [20](20-kubernetes-deployment.md) | **Kubernetes-first deployment** | Helm, Operator, CRDs, HA, drain |
| [21](21-moderated-sessions.md) | Moderated sessions | Dual authorization — a moderator must be present |
| [22](22-compliance.md) | Compliance | SOC 2 / FedRAMP control mapping, and what we must not claim |
| [23](23-target-types.md) | Target types | Four: VM, Kubernetes, Database, Application |
| [24](24-command-control.md) | Command control | Restricting what runs — and what actually works |
| [25](25-control-plane-and-storage.md) | **Control plane & storage** | The watch stream, backend, leader election, backup/restore |
| [26](26-threat-model.md) | **Threat model** | What an attacker at each position can do; the claims audit |
| [27](27-glossary.md) | **Glossary** | Every term, grouped and defined |
| [28](28-ports-and-protocols.md) | **Ports & protocols** | Every port and flow per component; firewall reference |
| [29](29-api-reference.md) | **API reference (draft)** | Control-plane and proxy gRPC surfaces |
| [30](30-web-console.md) | **Web console** | Where the frontend runs; admin & user features |
| [31](31-repository-build-release.md) | **Repository, build & release** | Monorepo, binaries, testing, SemVer, GHCR |
| [32](32-api-and-resource-model.md) | **API & resource model** | Resource envelope, kinds, versioning, `Apply`, GitOps/Terraform |
| [DECISIONS](../DECISIONS.md) | **Decision register** (Ochyros) | Every decision, its status, and what would make us revisit |
| [MILESTONE](../MILESTONE.md) | **Milestones** (Ochyros) | The build order, M1–M13 |

## Decisions at a glance

A summary for orientation; [`../DECISIONS.md`](../DECISIONS.md) is authoritative and current.

| Area | Decision | Doc |
|---|---|---|
| Connectivity | Hub-and-spoke reverse tunnel. **No NAT traversal.** | 01 |
| Transport | **QUIC** on UDP/443, mandatory TCP fallback. ALPN-multiplexed. | 02 |
| Crypto | **Hybrid PQC (X25519MLKEM768) by default**, required internally. | 16 |
| Identity | X.509 + SSH. Ed25519. SPIFFE URI SANs. 12h user / 24h host TTL. | 03 |
| CA | **We build it** — embedded in `ochyros-auth`, two-tier (offline root + online intermediates). step-ca/Vault stay pluggable backends. | 03 |
| Enrollment | Attestation joins by default. k8s via `jwks_uri` discovery, not pinned keys. | 04 |
| Role binding | Users belong to **IdP groups**, not to roles. Mapping is computed at login. | 14 |
| JIT access | Access requests with approval, bounded TTL, and session termination on expiry. | 14 |
| Renewal | Machines renew (generation-counter protected). Humans re-authenticate. | 05 |
| Authorization | Label-based roles. **The agent is authoritative**, not the proxy. | 06 |
| Revocation | Short TTLs + out-of-band `Lock` resource. No CRL/OCSP. | 06 |
| VM access | Native protocol over QUIC + SSH compat mode. **Never requires `sshd`.** | 07 |
| Host identity | NSS/PAM — FreeIPA, AD, LDAP work with no specific integration. | 15 |
| K8s access | Protocol-aware proxy using Kubernetes impersonation. | 08 |
| Proxy fanout | Agents dial **every** proxy. Revisit at ~10k agents. | 09 |
| Recording | At the agent, not the proxy. | 10 |
| Policy | Label selectors + **structured condition matchers** (roles, traits, regex). No expression language in v1; CEL deferred. | 06 18 |
| Telemetry | OTEL from day zero, through the tunnel. **Audit is a separate pipeline.** | 17 |
| MFA | Login MFA from SSO. **Per-session MFA is a WebAuthn touch, never a TOTP code.** | 06 |
| Moderation | `require_session_join` gates session *start*, at the agent. | 21 |
| Deployment | **Kubernetes-first.** Helm + Operator for control plane and proxy. | 20 |
| Config | CRDs → operator → API. The API is the source of truth; Postgres is the backend. | 20 |
| Lifecycle | SCIM mirror; **auto-lock on IdP deactivation** closes the 12h gap. | 19 |
| Web UI | **Full console at M8** — thin client over the public API. | 12 24 |
| Language | Go. | 12 |

## Build order

A summary; the full plan (through M13, with deliverables, demos, and the decisions
each milestone realizes) is [`../MILESTONE.md`](../MILESTONE.md).

```
M1  Tunnel        one byte, end to end, through a mTLS tunnel (QUIC+TCP) 02
M2  PKI           CA + join + renewal + a working `och login`            03 04 05 11
M3  SSH           interactive shell on a VM with a PTY                   07
M4  RBAC          label-based allow/deny enforced at the agent           06
M5  Kubernetes    kubectl through the proxy via impersonation            08
M6  Audit         structured events + replayable session recordings      10
M7  Hardening     CA rotation, locks, attestation joining, MFA           04 05 06
M8  Web console   requests & approvals, replay, audit browsing           12 24
M9+ Target types  databases, HTTP apps, cloud CLI, discovery             23
```

Do **not** reorder M1 before M2 — but do get M1 working with self-signed
throwaway certs before building the CA. Proving the tunnel inversion works is
the highest-risk unknown.

## License and governance

**Apache 2.0. One license, the whole thing. No enterprise edition, ever.**

The commitment that matters is not the licence text — it is this:

> **No feature is ever gated behind a paid tier.** SSO, RBAC, audit, session
> recording, moderated sessions, per-session MFA, access requests, device trust,
> FIPS profile — all of it, in the only build there is.

That promise is separate from the licence and stronger than it. Teleport is AGPL
*and* ships a separate enterprise binary; a copyleft licence does not prevent
feature gating. Only a governance commitment does. See
[D-60/D-60a](../DECISIONS.md).

**Why Apache 2.0 rather than AGPL:** many organisations ban AGPL by policy, and
for a tool that a security team must approve before it touches production, that
is a hard adoption barrier. Apache 2.0 also carries a patent grant, and it is the
licence of the ecosystem we live in — Kubernetes, Go, Prometheus, SPIFFE,
cert-manager.

**What we give up:** a hyperscaler can offer "Managed Ochyros" and contribute
nothing back. That is the accepted cost of the no-bullshit position. If the
project ever needs revenue, it comes from hosting, support, and services —
**never from crippling the open-source build.**

## Open-endedness

Every subsystem where a reasonable person could choose differently sits behind an
interface with a shipped default — transport, CA, policy engine, backend, audit
sink, protocol handler. See [13](13-extensibility.md) for the seams, and
[DECISIONS](../DECISIONS.md) for which choices are 🔒 locked invariants versus
⚙️ swappable defaults.

The short version of what is **not** negotiable: agents never accept inbound
connections; the agent (not the proxy) is the authoritative enforcement point; the
proxy never re-signs an identity; there are no long-lived credentials.

## Status

All documents are **proposed**, not implemented. No code exists yet.
See [`../DECISIONS.md`](../DECISIONS.md) for the two remaining open decisions
(D-81, D-92) and the design docs still to write, and [`../MILESTONE.md`](../MILESTONE.md)
for the build order.
