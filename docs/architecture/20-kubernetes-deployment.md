# 20 — Kubernetes-First Deployment

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: Kubernetes is the **primary, first-class deployment target** for
> the control plane and proxy. Helm chart and Operator are the shipped artifacts.
> A standalone binary path remains for development and small installs — but the
> Kubernetes path is the one that is documented, tested, and supported first.

## What "Kubernetes-first" changes

| | Before | Now |
|---|---|---|
| Primary artifact | systemd unit + binary | **Helm chart + Operator** |
| HA model | Undesigned ([D-66](../DECISIONS.md)) | **Deployment replicas + Lease-based leader election** |
| Config surface | API + YAML resources | **CRDs**, reconciled into the API |
| Secrets | Files on disk | KMS via IRSA/Workload Identity; External Secrets |
| Upgrade | Package manager | Rolling update with **drain** |
| Where the node agent runs | VM | **Unchanged** — still systemd on the VM |

Note the last row. VMs are not in Kubernetes; the node agent stays a systemd
service. Kubernetes-first applies to the **control plane and proxy**, which is
exactly what was asked.

```
┌─ Kubernetes cluster ──────────────────────────────────┐
│  ochyros-auth      Deployment ×3   (stateless + Lease) │
│  ochyros-proxy     Deployment ×N   (stateless)         │
│  ochyros-operator  Deployment ×1   (CRD → API sync)    │
│  postgres         StatefulSet or managed (RDS/Cloud SQL)
└───────────────────────────────────────────────────────┘
        ▲                              ▲
        │ TCP+UDP 443                  │ TCP+UDP 443
   ┌────┴─────┐                   ┌────┴──────────┐
   │ clients  │                   │ node agents   │  ← systemd on VMs
   └──────────┘                   │ kube agents   │  ← Deployment in
                                  └───────────────┘     target clusters
```

## Networking — the hard part

This is where Kubernetes actively fights us, so it gets the most detail.

### Mixed TCP + UDP on one Service

We need **UDP/443 for QUIC and TCP/443 for the fallback**
([02](02-transport-and-multiplexing.md)), on one address.

```yaml
apiVersion: v1
kind: Service
metadata:
  name: ochyros-proxy
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-type: "external"
    service.beta.kubernetes.io/aws-load-balancer-nlb-target-type: "ip"
    service.beta.kubernetes.io/aws-load-balancer-scheme: "internet-facing"
spec:
  type: LoadBalancer
  externalTrafficPolicy: Local        # ★ preserves client source IP — needed for audit
  ports:
    - { name: quic, port: 443, protocol: UDP, targetPort: 443 }
    - { name: tls,  port: 443, protocol: TCP, targetPort: 443 }
```

> **Mixed-protocol LoadBalancer Services are GA (k8s 1.26+), but cloud support
> varies.** AWS NLB handles it; several others do not. **Verify on the target
> platform before assuming a single Service works** — the fallback is two
> Services sharing one IP via provider annotations, or Gateway API
> `TCPRoute`/`UDPRoute`.

### Ingress will not work — and must not be used

We are not HTTP. We need **L4 passthrough**, because:

**A user session's TLS must reach the agent — so neither the load balancer nor
the proxy may terminate it** ([02](02-transport-and-multiplexing.md)). The proxy
routes on the `ClientHello` SNI and relays the encrypted stream; the agent
terminates the client's mTLS. An ALB or Ingress that terminates TLS destroys the
authentication model — the agent would no longer see the client's proof of
possession, and a compromised middle box could impersonate any user.

```
✅ Service type=LoadBalancer, NLB in TCP/UDP passthrough mode
✅ Gateway API TCPRoute / UDPRoute
❌ Ingress                        — HTTP-only, terminates TLS
❌ ALB / any L7 load balancer     — terminates TLS, destroys client identity
❌ Service mesh sidecar mTLS      — would re-wrap our mTLS; disable injection
```

Add `sidecar.istio.io/inject: "false"` (and the Linkerd equivalent) to the proxy
pods. A mesh that transparently re-terminates TLS breaks client identity in a way
that is genuinely painful to debug.

### Source IP

`externalTrafficPolicy: Local` preserves the client IP for audit
([10](10-audit-and-recording.md)). It costs a hop of load-balancing evenness —
worth it. Without it every audit event records a node IP.

## Rolling updates: drain, do not drop

**This is the single most important operational detail.** A proxy holds thousands
of multi-day tunnels ([09](09-proxy-topology.md)). A naive rolling update severs
all of them at once, and every affected agent reconnects simultaneously.

```yaml
spec:
  terminationGracePeriodSeconds: 600      # ★ NOT the 30s default
  containers:
    - name: proxy
      lifecycle:
        preStop:
          exec:
            command: ["/ochyros", "proxy", "drain", "--timeout=540s"]
```

`proxy drain` does, in order:

```
1. fail /readyz          → the Service removes this pod from endpoints
2. stop accepting NEW tunnels and NEW client connections
3. signal connected agents over the control stream: "reconnect elsewhere"
   ↳ agents already hold tunnels to every proxy [D-38], so this is seamless
4. wait for in-flight SESSIONS to finish, up to the timeout
5. exit
```

Step 3 is why [D-38](../DECISIONS.md) (agents dial every proxy) pays off here:
there is always another live tunnel, so a drain is invisible to users.

```yaml
apiVersion: policy/v1
kind: PodDisruptionBudget
spec:
  minAvailable: 2          # never take the fleet below 2 proxies
  selector: { matchLabels: { app: ochyros-proxy } }
```

Also set `maxSurge: 1, maxUnavailable: 0` so a new proxy is ready before an old
one drains.

## HA — this answers [D-66](../DECISIONS.md)

| Component | Model |
|---|---|
| **Proxy** | Fully stateless. N replicas. No leader. Scale on connection count. |
| **Auth** | Stateless per-request, backed by Postgres. 3 replicas. |
| **Singleton tasks** | `coordination.k8s.io/Lease` leader election |
| **Postgres** | Managed (RDS / Cloud SQL) strongly preferred over self-hosted |

Only these need a leader — everything else runs on every replica:

```
CA rotation phase advancement      [05]  — must be serialized
expired-lock garbage collection    [06]
session recording finalization     [10]
SCIM reconciliation               [19]
```

```go
lock := &resourcelock.LeaseLock{
    LeaseMeta: metav1.ObjectMeta{Name: "ochyros-auth-leader", Namespace: ns},
    Client:    clientset.CoordinationV1(),
    LockConfig: resourcelock.ResourceLockConfig{Identity: podName},
}
leaderelection.RunOrDie(ctx, leaderelection.LeaderElectionConfig{
    Lock: lock, LeaseDuration: 15 * time.Second,
    RenewDeadline: 10 * time.Second, RetryPeriod: 2 * time.Second,
    Callbacks: leaderelection.LeaderCallbacks{ OnStartedLeading: runSingletons },
})
```

`client-go/tools/leaderelection` — do not implement this yourself.

## CRDs — this answers [D-67](../DECISIONS.md)

```yaml
apiVersion: ochyros.io/v1
kind: Role
metadata:
  name: developer
spec:
  allow:
    logins: ['{{external.username}}']
    nodeLabels: { env: ['staging', 'dev'] }
---
apiVersion: ochyros.io/v1
kind: ProvisionToken
metadata:
  name: kube-agent-rule
spec:
  roles: [Kube]
  joinMethod: kubernetes          # contains no secret — safe in git  [04]
```

### The architecture that makes this work

> **The API is the source of truth. CRDs are an input method.**

```
git ──▶ ArgoCD/Flux ──▶ CRDs in etcd ──▶ ochyros-operator ──▶ Ochyros API ──▶ Postgres
                                                                  ▲
                          ochctl / web UI ────────────────────────┘
```

The operator watches CRDs and reconciles them into the API. This gets GitOps
without making Kubernetes mandatory, and without splitting the source of truth.

| Why not store config directly in etcd as the backend? |
|---|
| etcd is wrong for audit events and session state (~1.5 MB object limit, no query surface, poor retention) |
| Multi-cluster config becomes ambiguous — which cluster's etcd wins? |
| Standalone (non-k8s) deployments would have no path |
| Two backends (etcd for config, Postgres for state) means two consistency stories |

**Postgres stays the backend** ([D-43](../DECISIONS.md)). CRDs are a front door.

### What CRDs buy

| Benefit | Mechanism |
|---|---|
| GitOps | ArgoCD / Flux, free |
| Access control on policy edits | Kubernetes RBAC on `roles.ochyros.io` |
| Schema validation | OpenAPI v3 in the CRD + CEL `x-kubernetes-validations` |
| Change audit | The Kubernetes audit log |
| Familiarity | `kubectl get roles.ochyros.io` |

Set `status` subresources so `kubectl get` shows reconciliation state — a CRD that
silently fails to apply is worse than no CRD.

### Conflict policy

An operator-managed resource must not be silently editable via `ochctl`. Mark
provenance and reject out-of-band writes, or GitOps will fight the UI forever:

```yaml
metadata:
  annotations:
    ochyros.io/managed-by: operator
    ochyros.io/source: "argocd:infra/roles.yaml"
```

## Secrets

CA key custody is a **spectrum** ([03](03-identity-and-pki.md)), not a binary.
Kubernetes Secrets are an acceptable default for **intermediates** — a leaked
intermediate is revoked on the watch stream and replaced from the root, with no
fleet-wide trust change. Enable **etcd encryption at rest with a KMS provider**;
that single setting is the biggest improvement available.

The **root** is different: it is used roughly once a year and should not be
reachable from the cluster at all.

| Secret | Handling |
|---|---|
| **CA intermediates** | K8s Secret + etcd encryption (default), or KMS via IRSA / Workload Identity (better). RBAC scoped by `resourceNames`, never a namespace wildcard. [03](03-identity-and-pki.md) |
| **PKCS#11 HSM** | Needs cgo plus the vendor `.so` in the image, and often client config for a network HSM. Ship a separate `pkcs11` image variant rather than bloating the default. |
| **Offline root key** | Must **not** be reachable from the cluster at all. YubiKey or an air-gapped HSM, used ~yearly to sign intermediates. [03](03-identity-and-pki.md) |
| Postgres credentials | External Secrets Operator, or IAM database auth (no password at all) |
| SCIM bearer token | External Secrets Operator; rotate quarterly [19](19-identity-integrations.md) |
| OIDC client secret | Same |

## The bootstrap circularity

> **If the control plane runs inside cluster X, and Ochyros is how you get access
> to cluster X, you cannot fix a broken control plane.**

Mitigations, all three required:

1. **Never run the control plane in a cluster it also gates.** Put it in a
   dedicated management cluster.
2. **Documented break-glass:** direct `kubectl` with cloud-provider IAM
   credentials, held by a small group, its use alarmed
   ([14](14-identity-mapping-and-jit.md))
3. **Agents keep working during a control-plane outage** — they serve from cached
   policy ([D-13](../DECISIONS.md)). This is the design property that makes the
   circularity survivable rather than fatal.

Point 3 is why [D-13](../DECISIONS.md) matters more in a Kubernetes-first world than
it did before. A fail-closed agent plus a self-gating control plane is a deadlock.

## Health probes

```yaml
startupProbe:    { httpGet: {path: /healthz, port: 8080}, failureThreshold: 30, periodSeconds: 2 }
livenessProbe:   { httpGet: {path: /healthz, port: 8080}, periodSeconds: 10 }
readinessProbe:  { httpGet: {path: /readyz,  port: 8080}, periodSeconds: 5 }
```

> **`/healthz` must not depend on the database.** A Postgres blip that fails
> liveness restarts every replica simultaneously, turning a brief degradation
> into a full outage. Database reachability belongs in `/readyz`.

Readiness ([17](17-observability.md)): proxy = control-plane connection up AND
`:443` listeners bound. Auth = database reachable AND CA loaded.

> **Never gate proxy readiness on agent count.** Agents connect *through* the
> LB, which only routes to ready pods — so "≥1 agent reachable" as a readiness
> condition deadlocks a fresh install and every proxy scale-up (no agents →
> never ready → no agents can connect). Agent count is a metric, not a gate.

## Pod security

```yaml
securityContext:
  runAsNonRoot: true
  runAsUser: 65532
  readOnlyRootFilesystem: true
  allowPrivilegeEscalation: false
  seccompProfile: { type: RuntimeDefault }
  capabilities: { drop: ["ALL"] }
```

Control plane and proxy need **no** privileges — they are network services.
(Contrast the node agent, which needs root to `setuid` and run PAM
([15](15-host-identity-and-pam.md)) — but that runs on a VM, not here.)

NetworkPolicy: proxy ingress from anywhere on 443; auth ingress from proxy and
operator only; egress to Postgres, the IdP, and KMS.

## Standalone remains supported

```sh
ochyros start --config=/etc/ochyros/config.yaml     # systemd, single binary
ochyros start --demo                                # SQLite, embedded CA, zero deps
```

`--demo` must work with no dependencies whatsoever. If evaluating the project
requires standing up a Kubernetes cluster and a Postgres, nobody evaluates it.

> **Honest trade-off:** [18](18-prior-art.md) listed "no Kubernetes required" as
> a differentiator against Octelium. Going Kubernetes-first **weakens that
> positioning**. Keeping the standalone path viable — and genuinely tested in CI,
> not just documented — is what preserves it. If the standalone path rots, we
> have adopted a competitor's main adoption cost for free.

## Open questions

- Do we ship an Operator (with CRDs) *and* a plain Helm chart, or is the Operator
  a required component? (Leaning: Helm installs everything; the Operator is
  optional and only needed for CRD-driven config.)
- Multi-cluster: one control plane serving agents in many clusters (yes), but do
  CRDs then live only in the management cluster?
- Should the proxy support `hostNetwork: true` for latency-sensitive deployments,
  accepting the security cost?
- Does Gateway API `UDPRoute` have sufficient provider support yet to be the
  recommended path over `Service type=LoadBalancer`?
