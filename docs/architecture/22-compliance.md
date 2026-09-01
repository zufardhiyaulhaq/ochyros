# 22 — Compliance: SOC 2, FedRAMP, and What We Can Actually Claim

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: Ochyros does not make anyone compliant. It **produces the evidence**
> that satisfies specific controls. Most of compliance is process, not
> architecture — but a small set of requirements *must* be designed in because
> they cannot be bolted on. Those are listed below and are already decisions.

## What these things are

**SOC 2** — an AICPA auditing standard. Not a certification you pass; an
independent auditor writes a **report** attesting that your controls meet the
Trust Services Criteria.

| | |
|---|---|
| Type I | Controls are *designed* correctly, at a point in time |
| **Type II** | Controls *operated effectively* over 3–12 months ← what customers actually ask for |
| Criteria | Security (mandatory), Availability, Processing Integrity, Confidentiality, Privacy |

**FedRAMP** — a US government program authorizing **cloud service offerings** for
federal use. Built on NIST SP 800-53 controls, tailored by baseline
(Low / Moderate / High), ending in an **ATO** (Authority to Operate). Far heavier
than SOC 2, and it carries one hard architectural requirement: **FIPS 140-2/3
validated cryptography**.

## Is this architectural? Mostly no — but the exceptions are load-bearing

The large majority of both frameworks is **process**: policies, onboarding,
security training, vendor management, incident response, change management, risk
assessment. No amount of good architecture produces those.

But a handful of controls **cannot be retrofitted**, and every one of them is
already a decision we have made:

| Requirement | Why it must be designed in | Our decision |
|---|---|---|
| **FIPS-validated crypto** (FedRAMP, SC-13) | A build-time property of the binary | [16](16-cryptography.md), [D-80](../DECISIONS.md) |
| **Complete, tamper-evident audit** (AU-9, AU-12) | Retrofitting "log every decision" means auditing every code path | [D-09](../DECISIONS.md), [10](10-audit-and-recording.md) |
| **MFA for privileged access** (IA-2(1)) | Must be enforceable *per resource*, not only at login | [06](06-authorization.md) per-session MFA |
| **Session audit** (AU-14) | Requires something in the data path | [D-10](../DECISIONS.md), [01](01-connectivity-model.md) |
| **Least privilege / JIT** (AC-6) | Needs a request/approval model in the identity layer | [14](14-identity-mapping-and-jit.md) |
| **Dual authorization** (AC-3(2)) | Must gate session *start* | [21](21-moderated-sessions.md) |
| **Timely deprovisioning** (AC-2) | Needs a push channel from the IdP | [D-77](../DECISIONS.md) SCIM auto-lock |
| **Key management** (SC-12) | Custody model, rotation, separation | [03](03-identity-and-pki.md) |

**That is the honest architectural scope of compliance.** Everything else in a
SOC 2 report is the operator's process, not our product.

## What we must NOT claim

Being precise here is a legal and reputational matter, not pedantry.

| ❌ Do not say | ✅ Say instead |
|---|---|
| "Ochyros is FedRAMP certified" | FedRAMP authorizes **cloud service offerings**, not self-hosted software. There is no such thing as a FedRAMP-certified binary. |
| "Ochyros is SOC 2 compliant" | SOC 2 applies to a **service organization**. Self-hosted OSS has no SOC 2 report of its own. |
| "Deploy Ochyros and you're compliant" | "Ochyros produces the access-control and audit evidence for controls X, Y, Z. The remaining controls are yours." |
| "FIPS compliant" | "FIPS 140-3 **validated module** available via the `fips` build profile." Compliant ≠ validated. |

Accurate framing: **"Ochyros can be deployed within a FedRAMP-authorized boundary
and generates evidence for the AC, AU, and IA control families."** That is both
true and useful.

## Control mapping

The deliverable that makes this real. An auditor wants a table like this, with a
query that produces evidence for each row.

### SOC 2 — Trust Services Criteria

| Criterion | What it asks | Ochyros evidence |
|---|---|---|
| **CC6.1** Logical access | Access is restricted by software | Cert-based identity, label RBAC ([06](06-authorization.md)) |
| **CC6.2** Registration | Users registered and authorized before access | SSO + auth connector; `cert.issue` events ([14](14-identity-mapping-and-jit.md)) |
| **CC6.3** Modification / removal | Access changes and removals are timely | SCIM auto-lock on deactivation ([19](19-identity-integrations.md)); 12h cert TTL |
| **CC6.6** External threats | Boundary protection | mTLS everywhere, no inbound to agents ([D-02](../DECISIONS.md)) |
| **CC6.7** Transmission | Data in transit protected | TLS 1.3 + hybrid PQC ([16](16-cryptography.md)) |
| **CC7.2** Monitoring | Anomalies detected | Audit stream, `access.denied` with reasons, telemetry ([17](17-observability.md)) |
| **CC7.3** Evaluation | Security events evaluated | Session recordings, replay, `och sessions ls` |

### FedRAMP / NIST SP 800-53 Rev 5

| Control | Ochyros evidence |
|---|---|
| **AC-2** Account Management | No local accounts; IdP-sourced ([D-14](../DECISIONS.md)) + SCIM lifecycle |
| **AC-3** Access Enforcement | Agent-authoritative enforcement ([D-03](../DECISIONS.md)) |
| **AC-3(2)** Dual Authorization | **Moderated sessions** ([21](21-moderated-sessions.md)) |
| **AC-6** Least Privilege | Label RBAC + deny-wins ([D-08](../DECISIONS.md)) |
| **AC-6(9)** Log privileged functions | Every session and `kube.request` audited |
| **AC-17** Remote Access | The entire product |
| **AU-2 / AU-3 / AU-12** Audit events, content, generation | Event catalogue ([10](10-audit-and-recording.md)) |
| **AU-9** Protection of audit info | Hash-chained manifests, object lock, separate pipeline ([D-19](../DECISIONS.md)) |
| **AU-14** Session Audit | Session recording ([D-10](../DECISIONS.md)) |
| **IA-2(1)** MFA for privileged accounts | **Per-session MFA** ([06](06-authorization.md)) |
| **IA-5** Authenticator Management | Short-lived certs, no shared secrets ([D-05](../DECISIONS.md), [D-12](../DECISIONS.md)) |
| **SC-8** Transmission confidentiality | TLS 1.3, mTLS |
| **SC-12 / SC-13** Key management, FIPS crypto | [03](03-identity-and-pki.md), [16](16-cryptography.md) |
| **SC-28** Data at rest | Recording encryption, KMS keys |

## FIPS and PQC — not a conflict, a module gap

Correcting [D-80](../DECISIONS.md), which was previously stated too strongly.

**FIPS 140-3 governs cryptographic *modules*, not disk encryption and not
algorithms in the abstract.** ML-KEM is already an approved algorithm (FIPS 203,
August 2024). What lags is **CMVP-validated implementations** of it.

> The standards permit post-quantum crypto. The validated module you are obliged
> to use may not yet contain it.

This is a temporary supply problem, not an architectural fork. Ship both profiles,
log which is active, and re-check the module's algorithm list at each Go release:

```yaml
crypto:
  profile: pq-2026        # default — X25519MLKEM768
  # profile: fips-140-3   # bounded by what your validated module implements
```

Tell customers plainly that the FIPS profile's algorithm set is determined by the
module, not by Ochyros. A customer who discovers this during an assessment will
not be forgiving; a customer told up front will plan around it.

## What actually sells this

Not the checkbox. The thing that changes an auditor conversation from a two-week
scramble into a query:

```sh
ochctl audit report --control=AC-6 --since=2026-01-01 --until=2026-03-31
  → every privileged session, who approved it, who moderated it, replay links

ochctl audit report --access-review --scope=env=prod
  → every identity that could reach production, and the roles that granted it
```

**Prioritize the evidence-export tooling over the control mapping itself.** The
mapping is a document anyone can write; the queryable, complete, tamper-evident
record is the product.

## Priority

| Item | When | Note |
|---|---|---|
| Complete audit events with reasons | **M6** | Already required by [D-09](../DECISIONS.md) |
| Per-session MFA | M7 | IA-2(1) |
| Moderated sessions | M7 | AC-3(2) — [21](21-moderated-sessions.md) |
| SCIM auto-lock | M7 | AC-2 — [19](19-identity-integrations.md) |
| `fips` build profile | Post-M7 | Only if a customer requires it |
| Control-mapping doc + evidence export | Post-M7 | The commercial deliverable |

## Open questions

- Do we pursue an actual FIPS 140-3 validated build, or document how to build one
  with Go's module? (The latter is far cheaper and probably sufficient.)
- Is a formal control-mapping document worth maintaining pre-1.0, or does it rot
  faster than it helps?
- Access-review export format — CSV for auditors, or a signed attestation?
- Do we need data-residency controls (keep recordings in-region) for FedRAMP and
  GDPR?
