# 26 — Threat Model

> **Purpose:** enumerate what an attacker at each position can actually do, and
> validate the security claims made across the other documents *against one
> another*. This is the one place those claims are checked for mutual
> consistency — the check that caught the possession hole now closed by
> [D-04](../DECISIONS.md). A claim that appears in five documents and is contradicted
> by a mechanism in a sixth is exactly what this document exists to surface.

## Method and scope

This is **attacker-position analysis plus a claims audit**, not a STRIDE
checklist. For each place an attacker can stand we ask: what do they gain, what
contains them, what residual risk remains, and which decision backs that up.

**In scope:** the Ochyros system as designed — control plane, proxy, agent,
client, and the trust boundaries between them.

**Out of scope (assumed, not analysed here):** physical security of the control
plane host; the supply chain of the Go toolchain and pinned dependencies beyond
"we pin and review"; the security of the IdP's own implementation; side channels
(timing, power); and the operator's own process controls (which
[22](22-compliance.md) covers).

## Assets — what we protect

| Asset | Compromise impact | Primary defence |
|---|---|---|
| **User private keys** | Impersonate a human for ≤ cert TTL | On-device only; per-session MFA ([D-83](../DECISIONS.md)); short TTL |
| **CA root key** | Mint any identity, fleet-wide, forever | Offline, out of cluster ([D-23d](../DECISIONS.md)); used ~yearly |
| **CA intermediate keys** | Mint identities until revoked | Recoverable — revoke on watch stream, re-mint from root ([D-23a](../DECISIONS.md)) |
| **Session confidentiality & integrity** | Read/inject a live session | End-to-end client↔agent mTLS ([D-04](../DECISIONS.md)) |
| **Audit & recording integrity** | Destroy evidence / hide activity | Two independent stores, hash-chained ([D-19](../DECISIONS.md), [10](10-audit-and-recording.md)) |
| **Policy integrity** | Grant unauthorised access | Signed, watch-distributed; agent-authoritative ([D-03](../DECISIONS.md)) |
| **k8s impersonation ServiceAccount** | Become any k8s identity in that cluster | Dedicated ns, restricted, `resourceNames` on impersonate ([08](08-kubernetes-access.md)) |
| **SCIM bearer token** | Push false lifecycle events | Long-lived — a deliberate [D-05](../DECISIONS.md) exception; scoped `scim:write`, rotated ([19](19-identity-integrations.md)) |
| **Join credentials** | Enrol a rogue agent | Attestation over secrets ([D-12](../DECISIONS.md)); rate-limited, capped |

## Trust boundaries

The ranked trust levels, from [00](00-overview.md):

```
  control plane   HIGHEST — holds CA keys, mints identity
        │
  agent           HIGH    — authoritative on access to ITS host; records
        │
  client (och)    UNTRUSTED — proves possession per connection
        │
  proxy           LOWEST  — internet-facing; assume it is compromised
```

The asymmetry — proxy is lowest-trust despite being on the data path — is the
central property. It only holds because of the possession invariant below.

## The invariant this model defends

> **A user session's TLS terminates at the AGENT, not the proxy. The proxy routes
> on the `ClientHello` and relays ciphertext; it can neither read, tamper, nor
> forge.** ([D-03](../DECISIONS.md), [D-04](../DECISIONS.md),
> [02](02-transport-and-multiplexing.md))

Every other claim in this document rests on this one. Before it was fixed, a
compromised proxy could impersonate any user by replaying a public cert chain in
a `DialRequest` — the security story and the mechanism disagreed. They now agree.

---

## Attacker positions

### 1. Compromised proxy

The most important case, because the proxy is internet-facing and lowest-trust.

| | |
|---|---|
| **Gains** | Route bytes it already routes; observe SNI (target names), connection timing, and traffic volume; deny service; open tunnel streams to agents |
| **Cannot** | Impersonate a user (no private key; mTLS terminates at the agent); read or inject a session (end-to-end encrypted); mint or alter identity; forge audit events attributed to a user |
| **Contained by** | [D-03](../DECISIONS.md), [D-04](../DECISIONS.md) — possession proof + end-to-end session encryption |
| **Residual** | **Metadata leakage** (who connected to which target, when); **denial of service**. Both accepted — a relay sees metadata by construction |

A compromised proxy is a **service-availability and metadata** problem, not an
identity-compromise problem. This is the payoff of the whole architecture.

### 2. Compromised agent (one host)

| | |
|---|---|
| **Gains** | Full control of **that one host**; can read/inject sessions *on it*; can lie about the labels it self-reports; can log what users type on it |
| **Cannot** | Reach other hosts; mint a user identity; impersonate a user to a *different* agent; forge the control plane |
| **Contained by** | [D-03](../DECISIONS.md) — each agent authenticates independently; host certs are per-host; lateral movement requires separately compromising each target |
| **Residual** | The host is lost, and sessions *to that host* during the window are exposed. **Dynamic host-asserted labels are attacker-controlled** — never let one grant *more* access ([06](06-authorization.md)); prefer cloud-provider tags read by the control plane for anything privileged |

Blast radius is one host. That bound is the reason the agent — not the proxy — is
the enforcement point.

### 3. Stolen / exfiltrated user credentials (laptop, backup, cloned disk)

| | |
|---|---|
| **Gains** | The user's full access for **≤ one cert TTL** (≤12h) |
| **Cannot** | Pass **per-session MFA** on protected targets (needs the hardware key, physically present — [D-83](../DECISIONS.md)); survive a **lock** or **SCIM deactivation** ([D-77](../DECISIONS.md)) |
| **Contained by** | Short TTL ([D-05](../DECISIONS.md)); per-session MFA where required; locks; SCIM auto-lock |
| **Residual** | **On targets that do *not* require per-session MFA (dev, staging), the stolen cert works for its remaining TTL.** This is deliberate — MFA everywhere is how MFA gets disabled ([06](06-authorization.md)). Prod, customer data, and access-request targets require it |

The stolen-cert case is precisely why per-session MFA is not redundant with SSO
MFA — it makes *possession of the file* insufficient.

### 4. Compromised control plane

The crown jewel. Honesty required here.

| | |
|---|---|
| **Gains** | Mint any identity, alter any policy, issue certs as anyone. **Effectively total compromise of the access system.** |
| **Cannot** | *Exfiltrate* the CA key if it is in an HSM/KMS (tier 3–4) — but **can still request signatures** while running |
| **Contained by** | Very little. An HSM narrows *key theft*, not *key misuse* ([03](03-identity-and-pki.md)). Two-tier hierarchy means a forced *intermediate* rotation is recoverable; a forced *root* compromise is not |
| **Residual** | **Accepted: control-plane compromise is game over.** The mitigations are defence-in-depth (hardening, minimal attack surface, audit of the auth pod, offline root) and *detection* (every issuance is an audit event), not prevention. We do not pretend otherwise |

The alternative — a second independent root of trust that could veto the control
plane — is a system we cannot build without recreating the same problem one level
up. We accept this and concentrate hardening here.

### 5. Malicious insider (a valid user)

| | |
|---|---|
| **Gains** | Exactly their authorised access — nothing more |
| **Cannot** | Exceed their roles (deny-wins, [D-08](../DECISIONS.md)); self-approve an access request or self-moderate ([D-16a](../DECISIONS.md)); act unrecorded; escalate via a deny rule (deny is not templated, [D-15](../DECISIONS.md)) |
| **Contained by** | Least privilege + JIT ([14](14-identity-mapping-and-jit.md)); moderated sessions ([21](21-moderated-sessions.md)); complete audit ([D-09](../DECISIONS.md)) |
| **Residual** | An insider can misuse access they *legitimately* hold, within its bounds — audit makes it *attributable and reviewable*, not impossible. **An approver who does not read a command is not a control** ([24](24-command-control.md)) |

### 6. Network observer / on-path (not the proxy)

| | |
|---|---|
| **Gains** | **SNI (target hostnames)**, traffic timing, volumes, IP endpoints |
| **Cannot** | Read session contents (TLS 1.3 + hybrid PQC, [16](16-cryptography.md)); decrypt captured traffic later (harvest-now-decrypt-later defeated by ML-KEM) |
| **Contained by** | [D-17](../DECISIONS.md) hybrid PQC; TLS 1.3 only |
| **Residual** | **SNI leaks target names** — the routing name is visible on the wire, like DNS. A determined observer learns *which* targets exist and are reached, not what happens on them. Accepted; note it, do not claim otherwise |

### 7. Compromised IdP

| | |
|---|---|
| **Gains** | Authenticate as any user; assert any group membership → any mapped role |
| **Cannot** | Exceed what the claims-to-roles mapping grants; bypass per-session MFA if the IdP's MFA is what was compromised *and* the target requires a separate hardware touch |
| **Contained by** | The mapping is ours ([14](14-identity-mapping-and-jit.md)); per-session MFA is independent of the IdP for the highest-value targets |
| **Residual** | **The IdP is a trust root for human identity — compromising it compromises login.** This is inherent to delegating identity ([D-14](../DECISIONS.md)). Per-session hardware MFA is the one control that still stands, because the IdP cannot produce the touch |

### 8. Compromised CI runner / join path

| | |
|---|---|
| **Gains** | Whatever the bot role grants — scoped hard ([14](14-identity-mapping-and-jit.md)); enrol agents *only* matching the ProvisionToken rule |
| **Cannot** | Enrol as an arbitrary role (attestation binds issuer+key+audience+subject, [D-28](../DECISIONS.md)); exceed the per-rule agent cap; leak a reusable secret (attestation has none) |
| **Contained by** | Attestation over secrets ([D-12](../DECISIONS.md)); tuple matching; rate limits; per-rule caps |
| **Residual** | A compromised CI pipeline acts as its bot identity for that identity's scope. Keep bot roles to exactly one purpose |

### 9. Compromised object store (recordings)

| | |
|---|---|
| **Gains** | Read recordings; attempt to alter or delete them |
| **Cannot** | Alter a recording undetected — the manifest hash is chained into the `session.end` event in the *separate* event store ([10](10-audit-and-recording.md)); read them if SSE-KMS is enabled and the store never held the key ([25](25-control-plane-and-storage.md)) |
| **Contained by** | Two independent stores; per-chunk hashes; object lock/versioning |
| **Residual** | Tamper-**evident**, not tamper-**proof** — and only while the two stores have independent access control. If one principal can write both, the chaining is defeated. Enforce store separation |

### 10. Compromised database

| | |
|---|---|
| **Gains** | Read/alter policy, membership, audit events, the change log |
| **Cannot** | Forge a *user session* (identity is proven per-connection by mTLS, not read from the DB); alter a recording (separate store); silently drop a lock without agents noticing staleness ([25](25-control-plane-and-storage.md) — `policy_cache_age` alarms) |
| **Contained by** | Agent-authoritative enforcement; encryption at rest; the recording chain lives elsewhere |
| **Residual** | The DB holds policy — altering it grants access, on the next watch-stream push, **as an audited change**. Detection via change-log review, not prevention |

### 11. Compromised approval plugin / external auto-approve signal

| | |
|---|---|
| **Gains** | Approve access requests within the plugin's narrow bot scope; if it feeds an auto-approve signal (PagerDuty on-call), influence auto-approval |
| **Cannot** | Open sessions itself (plugin role is `access_request: list/read/update` only, [14](14-identity-mapping-and-jit.md)); assert a signal the requester supplies — **we** fetch it from the provider ([D-1c](../DECISIONS.md)) |
| **Contained by** | Minimal plugin identity; auto-approval capped in scope/duration; the signal source recorded in audit |
| **Residual** | **Whoever can edit the PagerDuty schedule can influence who auto-escalates.** An external auto-approval source *is* an authorization input — treat and audit it as one |

---

## Claims audit

Every load-bearing security claim from the other documents, checked against the
design as a whole. This is the consistency pass.

| Claim | Where | Status |
|---|---|---|
| A compromised proxy cannot impersonate a user | 00, 01, 06 | ✅ **Validated** — [D-04](../DECISIONS.md) possession proof (was **at risk** pre-fix) |
| A compromised proxy cannot read or inject a session | 06, 07 | ✅ **Validated** — end-to-end client↔agent mTLS |
| The agent is authoritative; the proxy is not a security boundary | 06, 13 | ✅ **Validated** — [D-03](../DECISIONS.md) |
| A leaked intermediate is recoverable without fleet-wide trust change | 03 | ✅ **Validated** — [D-23a](../DECISIONS.md), conditional on watch-stream CA revocation working ([25](25-control-plane-and-storage.md)) |
| Locks terminate live sessions in seconds | 06, 19 | ⚠️ **Conditional** — depends on the watch design ([25](25-control-plane-and-storage.md)); the resume cursor is what makes it hold across a disconnect |
| No long-lived credentials | 03, 05 | ⚠️ **Mostly** — deliberate exceptions: the **SCIM bearer token** and the **CA root** (long-lived by nature). Both flagged at their source |
| Recording is tamper-evident | 10 | ✅ **Validated** — *only if* the event store and object store have independent access control |
| Deprovisioning takes effect within one TTL (seconds with SCIM) | 05, 19 | ✅ **Validated** — [D-05](../DECISIONS.md) + [D-77](../DECISIONS.md) |
| Self-reported device posture is not a security control | 19, 24 | ✅ **Validated as a non-claim** — [D-21c](../DECISIONS.md); never written into policy as one |
| Per-session MFA makes cert theft insufficient | 06 | ⚠️ **Scoped** — true only on targets that require it; dev/staging deliberately do not |
| Agentless mode preserves the security model | 07 | ❌ **Explicit exception** — the proxy holds an impersonating key; ships without recording by default, loudly flagged ([D-20](../DECISIONS.md)) |
| Terminal-stream command filtering prevents bad commands | 24 | ❌ **Never claimed** — detection only; `action: block` forbidden ([D-1d](../DECISIONS.md)) |
| Templating cannot be abused to escalate | 14 | ✅ **Validated** — allow-only ([D-15](../DECISIONS.md)); template only on IdP-administered claims, never self-service fields |

The two ❌ rows are **honest non-claims**, documented as such at their source —
not gaps. The ⚠️ rows are where a reader should look first when something changes.

---

## Attack walkthroughs

**Cert exfiltration → prod.** Malware copies `~/.ochyros/keys/`. The attacker has
alice's 12h cert. Reaching a dev box: succeeds until the cert expires or a lock
lands. Reaching `env=prod`: the agent demands per-session MFA; the attacker has no
hardware key; **denied**. Detection: an MFA challenge alice did not initiate.

**Compromised proxy → impersonate alice.** The attacker, running in the proxy,
opens a stream to node-7's tunnel and tries to start a session as alice. It has
alice's public cert chain (seen before) but not her key. It cannot complete the
client mTLS the agent requires; the handshake **fails**. It cannot fabricate a
`DialRequest{ClientCert}` shortcut — that field no longer exists ([D-04](../DECISIONS.md)).

**Lateral movement from a compromised agent.** The attacker owns node-7's agent
and its host cert. It tries to reach node-8: node-8's agent authenticates the
*client*, and a host cert is not a user cert — **denied**. It tries to mint a user
identity: it holds no CA key — **denied**. Blast radius stays at node-7.

**Credential replay.** A cloned VM presents an agent cert with an *older*
generation than the control plane has recorded. The mismatch is detected; the
identity is locked and alarmed ([D-29](../DECISIONS.md)). Expected false-positive
source — snapshot restore — is named in the event so operators can tell theft
from operations.

**Lock evasion.** A locked user's live session must die. The lock rides the watch
stream; the agent terminates matching sessions ([06](06-authorization.md)). The
only way to miss it is a silently-dead watch — which the resume cursor prevents on
reconnect and `policy_cache_age_seconds` alarms on otherwise ([25](25-control-plane-and-storage.md)).

---

## Residual risks we accept

Stated plainly, because pretending they do not exist is how they surprise you:

1. **Control-plane compromise is total.** Hardening + detection, not prevention.
2. **The IdP is a trust root for human identity.** Per-session hardware MFA is the
   only control that survives its compromise.
3. **SNI leaks target names** to an on-path observer.
4. **Metadata leaks to the proxy** — who reached what, when.
5. **An approver who does not understand a command is not a control** ([24](24-command-control.md)).
6. **Port forwarding, generic-TCP apps, and agentless mode** carry contents we do
   not record — never claim otherwise ([D-87](../DECISIONS.md), [23](23-target-types.md), [D-20](../DECISIONS.md)).
7. **Bounded audit loss** under sustained backpressure — buffered, then oldest
   dropped with a counter; visible, not silent ([D-42](../DECISIONS.md)).
8. **A stolen cert works on non-MFA targets** for its remaining TTL, by design.

## Assumptions the model rests on

- The control-plane host and the auth pod are hardened and access-controlled.
- Operators enable **etcd encryption at rest** for the Secret custody tiers, and
  keep the two audit stores under independent access control.
- The **root CA is kept offline** and out of the cluster ([D-23d](../DECISIONS.md)).
- The IdP enforces its own MFA and is itself reasonably secured.
- Pinned dependencies and the Go toolchain are reviewed; no analysis here defends
  a compromised build.

## Open questions

- Do we want a formal, external red-team pass against the possession-proof and
  passthrough implementation before 1.0? (Recommended — pair with the crypto
  review, [DECISIONS](../DECISIONS.md) gap 4b.)
- Should the proxy support optional traffic-shaping/padding to blunt metadata and
  SNI inference, or is that scope we will never justify?
- Is a second, independent attestation of control-plane integrity (e.g. a
  transparency log of every `cert.issue`) worth the complexity, given that
  control-plane compromise is otherwise total?
- Do we need per-recording encryption keys so a single object-store key
  compromise does not expose the whole archive?
