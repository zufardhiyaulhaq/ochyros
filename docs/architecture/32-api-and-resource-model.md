# 32 — API & Resource Model

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: Every managed object is a **Kubernetes-shaped resource** —
> `apiVersion` / `kind` / `metadata` / `spec` / `status`. **`Apply` is the primary
> verb** (declarative, idempotent), with **optimistic concurrency by `revision`**
> and **strict validation** (unknown fields are rejected). The **API is the single
> source of truth** ([D-67](../DECISIONS.md)); CRDs, a Terraform provider, `ochctl`,
> and the web console are all clients of it.

## What this is, versus doc 29

[29](29-api-reference.md) is the **RPC surface** — the gRPC services and their
messages. This document is the **data model those RPCs move**: the resource
envelope, the catalogue of kinds, how they version and validate, and how the
declarative front doors (GitOps, Terraform) reconcile onto them. If 29 is the
verbs, this is the nouns and their lifecycle.

## The resource envelope

One shape for everything, mirroring Kubernetes so CRDs map 1:1 ([D-75](../DECISIONS.md))
and the model is familiar:

```yaml
apiVersion: ochyros.io/v1
kind: Role
metadata:
  name: developer                      # unique within (kind); the stable identifier
  labels: { team: platform }           # for selection and filtering
  annotations:
    ochyros.io/managed-by: operator    # provenance — who owns this  [20]
    ochyros.io/source: "argocd:infra/roles.yaml"
  revision: 4187                        # server-assigned; the concurrency token  [25]
  createdAt: 2026-08-31T09:12:04Z
  updatedAt: 2026-08-31T14:22:31Z
spec:                                   # DESIRED state — kind-specific
  allow: { ... }
  deny:  { ... }
  options: { ... }
status:                                 # OBSERVED state — set by the server/reconciler
  observedRevision: 4187
  conditions: [ { type: Valid, status: "True" } ]
```

- **`metadata.name`** is unique per kind and **immutable** — renaming is
  delete-plus-create, never an edit. (For a Role that is cosmetic; for anything
  carrying identity it is load-bearing.)
- **`metadata.revision`** is the monotonic value from the change log
  ([25](25-control-plane-and-storage.md)) — it is both the audit ordering key and
  the optimistic-concurrency token below.
- **`spec` vs `status`** is the standard split: users write `spec`, the system
  writes `status`. A kind with no async reconciliation (most config) has a trivial
  `status`.

## Kind catalogue

Kinds fall into four classes, and the class decides how it is managed. **Do not
GitOps a runtime object** — an `AccessRequest` or a `Session` is not config.

| Class | Kinds | Written by | Via |
|---|---|---|---|
| **Config** (declarative) | `Role`, `OIDCConnector`/`SAMLConnector`, `ProvisionToken`, `RequestTemplate`, `AccessList`, `App`, `Db`, `DiscoveryConfig`, `Bot`, `User` (local), `ClusterConfig` | Operators | GitOps / Terraform / `ochctl` / UI → `Apply` |
| **Runtime** (lifecycle) | `AccessRequest`, `ExecRequest`, `ExecGrant` | Users + the system | Their own RPCs ([29](29-api-reference.md)) — never `Apply` |
| **Control** (urgent) | `Lock` | Admins | Created like config, but watch-propagated to agents in **seconds** ([06](06-authorization.md)) |
| **Inventory** (reported) | `Node`, `KubeCluster` | Agents | Heartbeat/inventory ([09](09-proxy-topology.md)); read-mostly, labels come from the agent |
| **Record** (read-only) | `Session`, audit events | The system | Emitted; queried, never applied ([10](10-audit-and-recording.md)) |

| Kind | Purpose | Notes |
|---|---|---|
| `Role` | Permissions — allow/deny label selectors, logins, k8s resources, options | [06](06-authorization.md) |
| `OIDCConnector` / `SAMLConnector` | SSO + claims-to-roles mapping | secrets write-only; [14](14-identity-mapping-and-jit.md) |
| `ProvisionToken` | Join rule (attestation) or secret | commit the attestation kind; [04](04-agent-enrollment.md) |
| `RequestTemplate` | Named escalation with required fields + `reason_pattern` | [14](14-identity-mapping-and-jit.md) |
| `AccessList` | Periodic recertification of standing membership | [D-69](../DECISIONS.md) |
| `Bot` / `User` | Machine users / local break-glass users | keep minimal; [14](14-identity-mapping-and-jit.md) |
| `App` / `Db` | Declarative target registration | post-v1; [23](23-target-types.md) |
| `DiscoveryConfig` | Auto-find cloud resources → labels | [23](23-target-types.md) |
| `ClusterConfig` | Crypto profile, telemetry, cluster-wide settings | singleton |
| `Lock` | Out-of-band deny | urgent; [06](06-authorization.md) |
| `AccessRequest` / `ExecRequest` / `ExecGrant` | JIT + command-request lifecycle | runtime; [14](14-identity-mapping-and-jit.md), [24](24-command-control.md) |
| `Node` / `KubeCluster` | Agent-reported inventory | labels are attacker-influenceable if the host is compromised ([06](06-authorization.md)) |
| `Session` | The record of a session | read-only; recording ref; [10](10-audit-and-recording.md) |

## References, labels, immutability

- **Resources reference each other by name within a kind** (a `RequestTemplate`
  names `roles: [prod-deployer]`). Names, not revisions — references follow the
  current version.
- **Targets are selected by label, never by name** ([D-31](../DECISIONS.md)). A role
  says `node_labels: {env: [prod]}`, never `node: node-7`. This is what makes the
  model survive autoscaling and is enforced as a validation rule below.
- **Immutable fields** (`kind`, `metadata.name`, the trust domain in
  `ClusterConfig` — [D-25a](../DECISIONS.md)) are rejected on change, not silently
  ignored.

## Versioning & schema evolution

- **`apiVersion: ochyros.io/v1`** — the resource schema version, aligned with the
  wire contract `ochyros.v1` ([29](29-api-reference.md)) and independent of the
  project's SemVer release ([D-101](../DECISIONS.md)).
- **Within a version, changes are additive** — new optional fields with defaults,
  never a removal or a type change. A breaking change means a new `apiVersion`
  (`v2`) plus a **conversion** the server runs, so stored `v1` objects still read.
- **Strict validation: unknown fields are rejected.** A typo in a security policy
  (`node_lables:`) must fail loudly, not be silently dropped — the same principle
  as "fail fast on an unknown `type`" ([13](13-extensibility.md)). This is the
  opposite of Kubernetes' historical lenient parsing, and deliberate: this is
  policy, not a Deployment.
- **Server-side defaulting** is applied on write and echoed back, so a stored
  object is always fully specified.

## Write semantics

```proto
Apply(Resource, dry_run?, expected_revision?) → Resource     // create-or-update
Get(kind, name)                               → Resource
Delete(kind, name, expected_revision?)        → ()
List(kind, label_selector?, page_cursor?)     → ResourceList
```

- **`Apply` is the primary verb** — create if absent, update if present,
  idempotent. It is the GitOps primitive: re-applying the same manifest is a no-op.
- **Optimistic concurrency by `revision`.** A caller that read revision N sends
  `expected_revision: N`; the server does a compare-and-swap
  ([`Backend.CompareAndSwap`](13-extensibility.md), [25](25-control-plane-and-storage.md)).
  If the stored revision moved, the write is **rejected as a conflict** and the
  current version is returned — the caller merges and retries. The operator and
  Terraform always carry a revision; a blind `Apply` (no revision) is last-writer-
  wins and is discouraged for anything but bootstrapping.
- **`Delete` is revision-guarded** the same way, so you never delete a version you
  did not see.
- **Dry-run** validates, applies defaulting, and returns the would-be object plus
  a diff — persisting nothing. This is how the UI and `ochctl apply --dry-run`
  preview a change, and it shares the spirit of `och debug policy`
  ([17](17-observability.md)): see the outcome before committing.

## Validation — structural *and* semantic

Structural schema (types, required fields, enums) is table stakes. The invariants
that actually protect the system are enforced at write, admission-style — reject
with a reason ([D-09](../DECISIONS.md)), never persist-then-warn:

| Invariant | Rule | Source |
|---|---|---|
| `exec_commands` requires `allow_interactive: false` | reject otherwise | [D-1e](../DECISIONS.md) |
| Deny rules carry no templating | reject a templated `deny` | [D-15](../DECISIONS.md) |
| No expression language in v1 | reject `where:` expressions; structured matchers only | [D-30](../DECISIONS.md) |
| No `system:masters` in a user-holdable role's `kubernetes_groups` | reject | [08](08-kubernetes-access.md) |
| Targeting is by label, not identifier | reject a role naming a specific node | [D-31](../DECISIONS.md) |
| Trust domain is immutable | reject a change to it | [D-25a](../DECISIONS.md) |
| Lock target is well-formed | reject an unknown target kind | [06](06-authorization.md) |
| A `ProvisionToken` attestation rule matches the full claim tuple | reject a single-claim match | [D-28](../DECISIONS.md) |

These live in the resource validators, run identically no matter which front door
the write came through — so a CRD that skips a UI check still cannot land an
invalid Role.

## One API, many front doors

The reconciliation shape ([D-67](../DECISIONS.md), [D-75](../DECISIONS.md)):

```
 git ─▶ ArgoCD/Flux ─▶ CRD (etcd) ─▶ ochyros-operator ─┐
 Terraform  ───────────────────────────────────────────┤
 ochctl / och  ─────────────────────────────────────────┼─▶  Ochyros API ─▶ Postgres
 web console  ──────────────────────────────────────────┘        │      (source of truth)
                                                                  └─▶ change log ─▶ watch stream [25]
```

- **CRDs** are an *input method*, not the backend — the operator watches
  `roles.ochyros.io` and calls `Apply`. Postgres stays the source of truth.
- **Terraform provider** — a first-class path for the many shops that manage infra
  with Terraform and have no cluster to host CRDs. Resources map 1:1; the provider
  does `Apply`/`Delete` over the API and can `import` existing objects; Terraform
  state tracks `revision`.
- **`ochctl` / `och` / web console** call the same API. No endpoint exists only for
  one of them ([D-96](../DECISIONS.md)).

CRDs use camelCase (Kubernetes convention) and carry an **OpenAPI v3 schema** with
`x-kubernetes-validations` (CEL) for *admission-time* validation in the cluster —
note this CEL is Kubernetes' own admission control, unrelated to our policy engine
([D-30](../DECISIONS.md) is about authorization, not CRD shape).

## Provenance & GitOps ownership

Two writers fighting over one resource is the classic GitOps failure. Prevent it
with provenance ([20](20-kubernetes-deployment.md)):

- `ochyros.io/managed-by: operator | ochctl | api | ui` and
  `ochyros.io/source: "<system>:<path>"`.
- An **operator-owned** resource is **read-only** through `ochctl`/UI — an
  out-of-band write is rejected with "managed by GitOps (`argocd:...`); edit it
  there, or it will be reverted on the next reconcile." No silent clobber, no
  tug-of-war.
- The reconciler is authoritative for the resources it owns; everything else is
  last-writer-wins within its owner, guarded by the revision CAS.

## Status & reconciliation

Kinds with asynchronous state carry a meaningful `status`, so `kubectl get
roles.ochyros.io` (or `ochctl get`) shows whether a change actually applied — a
CRD that silently fails to reconcile is worse than no CRD ([20](20-kubernetes-deployment.md)):

| Kind | Status carries |
|---|---|
| `CertificateAuthority` | current rotation phase, per-agent coverage ([05](05-credential-lifecycle.md)) |
| `DiscoveryConfig` | last scan, resources found/enrolled ([23](23-target-types.md)) |
| `AccessList` | next audit date, pending attestations ([14](14-identity-mapping-and-jit.md)) |
| `Node`/`KubeCluster` | health, transport, CA generation, last seen ([09](09-proxy-topology.md)) |
| `AccessRequest` | `PENDING`/`APPROVED`/…, reviews, expiry |

Most config kinds (`Role`, `RequestTemplate`) reconcile immediately and carry only
a `Valid` condition.

## Audit of config changes

Every `Apply`/`Delete` emits an audit event — config changes *are* security events
([D-09](../DECISIONS.md)):

```json
{"event":"resource.change","actor":"alice","kind":"Role","name":"developer",
 "op":"update","revision":4188,"managed_by":"ochctl",
 "diff":{"spec.options.require_session_mfa":[false,true]}}
```

So "who widened this role, when, and via what" is one query — and it threads to the
same audit pipeline as sessions ([10](10-audit-and-recording.md)).

## Interaction with the rest of the design

| Doc | Interaction |
|---|---|
| [29](29-api-reference.md) | The RPCs that carry these resources; `ResourceService` is the generic CRUD surface |
| [25](25-control-plane-and-storage.md) | `revision` is the change-log sequence; every `Apply` becomes a watch-stream event |
| [20](20-kubernetes-deployment.md) | CRDs → operator → API; provenance and conflict policy |
| [06](06-authorization.md) | `Role` semantics; label selectors; the validation invariants |
| [13](13-extensibility.md) | `Backend.CompareAndSwap` backs optimistic concurrency; strict-unknown-field parsing |

## Open questions

- Do we support **namespaces** for multi-tenancy within one install, or stay flat
  per kind until federation ([D-64](../DECISIONS.md)) forces the question?
- **Server-side apply with field ownership** (Kubernetes-style managed-fields), or
  is whole-object `Apply` + provenance annotations enough? (Leaning: enough for
  v1; field ownership is a lot of machinery.)
- Does the Terraform provider generate from the same OpenAPI schema as the CRDs, so
  the three surfaces never drift?
- Batch/transactional `Apply` for a set of resources that must land together (a
  connector + its roles), or per-resource only?
- Do we expose resource **history** (prior revisions) for rollback, or is that the
  operator's git history's job for config kinds?
