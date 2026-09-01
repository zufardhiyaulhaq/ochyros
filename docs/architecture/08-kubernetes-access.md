# 08 — Kubernetes Access

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: A protocol-aware HTTP/2 reverse proxy in the cluster that
> authorizes on parsed verb/resource/namespace and then calls the API server
> using **Kubernetes impersonation**.

## Why impersonation is the whole trick

The alternative approaches all fail:

| Approach | Why it fails |
|---|---|
| Issue every user a client cert the API server trusts | The k8s CA cannot revoke. Certs live until expiry. Requires signing with the cluster CA, which is a fully privileged operation. |
| Create a ServiceAccount per user | Provisioning burden, no SSO mapping, tokens are long-lived |
| OIDC auth on the API server | Works, but gives no session recording, no per-request audit under *our* policy, and requires reconfiguring every API server |
| **Impersonation** | ✅ One ServiceAccount, mapped to any external identity, per-request, no cluster reconfiguration |

The agent holds a single ServiceAccount with the `impersonate` verb. It calls the
API server as itself but sets impersonation headers derived from our roles. The
API server then evaluates **native Kubernetes RBAC** against the impersonated
identity. We map identities; the cluster keeps owning its own RBAC.

## Request path

```
kubectl get pods -n dev
   │  mTLS, ALPN=h2, SNI=prod.kube.proxy.example.com
   │  the handshake targets the KUBE AGENT, not the proxy
   ▼
PROXY
   │  reads the target cluster from the ClientHello SNI only
   │  does NOT terminate the TLS — opens a stream on the kube
   │  agent's tunnel and relays the encrypted bytes    [02]
   ▼
KUBE AGENT  ── terminates kubectl's mTLS itself ───────────────┐
   │             ↳ client proves possession of the user key      │
   │             ↳ end-to-end: the proxy cannot read or tamper   │
   │  then parses the HTTP request:                             │
   │  GET /api/v1/namespaces/dev/pods?watch=true                │
   │    → verb=watch  resource=pods  namespace=dev  name=""     │
   │                                                            │
   │  1. identity from the terminated mTLS (NOT from the proxy)  │
   │  2. check locks                                            │
   │  3. evaluate role.kubernetes_resources                [06] │
   │  4. resolve kubernetes_users / kubernetes_groups           │
   ▼                                                            │
   │  to the real API server, as the agent's ServiceAccount:    │
   │    Impersonate-User:  alice                                │
   │    Impersonate-Group: developers                           │
   │    Impersonate-Group: system:authenticated                 │
   ▼                                                            │
API SERVER  ── native k8s RBAC on the impersonated identity ────┘
   │
   └─▶ kube.request audit event                            [10]
```

## Parsing the request

Kubernetes API paths are regular. Two shapes:

```
/api/v1/namespaces/{ns}/{resource}[/{name}[/{subresource}]]
/apis/{group}/{version}/namespaces/{ns}/{resource}[/{name}[/{subresource}]]
```

Plus cluster-scoped variants without `/namespaces/{ns}`.

```go
type Request struct {
    Verb        string   // get list watch create update patch delete deletecollection
    APIGroup    string   // "" for core
    APIVersion  string
    Resource    string   // pods, deployments, secrets
    Subresource string   // exec, log, portforward, status
    Namespace   string
    Name        string
}
```

Derive the verb from the HTTP method plus query parameters:

| HTTP | Path shape | Verb |
|---|---|---|
| GET | collection | `list` |
| GET | collection + `?watch=true` | `watch` |
| GET | single | `get` |
| POST | collection | `create` |
| PUT | single | `update` |
| PATCH | single | `patch` |
| DELETE | single | `delete` |
| DELETE | collection | `deletecollection` |

**Do not write this by hand.** Use `k8s.io/apiserver/pkg/endpoints/request.RequestInfoFactory`,
which is the same parser the API server uses. Rolling your own is how you end up
with an authorization bypass on an unusual path.

> **`exec` is a subresource, not a verb.** `POST /api/v1/namespaces/dev/pods/web-1/exec`
> is `verb=create, resource=pods, subresource=exec`. A role that grants `create`
> on pods without excluding the `exec` subresource grants shell access to every
> pod. Treat `pods/exec`, `pods/attach`, `pods/portforward`, and `pods/log` as
> distinct, separately-granted resources.

## Impersonation setup

The agent's ServiceAccount needs exactly this and nothing more:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: ochyros-impersonator
rules:
  - apiGroups: [""]
    resources: ["users", "groups", "serviceaccounts"]
    verbs: ["impersonate"]
  # read-only discovery, so the agent can resolve resource → group/version
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["get", "list"]
  # optional: restrict WHICH identities may be impersonated
  - apiGroups: ["authorization.k8s.io"]
    resources: ["selfsubjectaccessreviews"]
    verbs: ["create"]
```

> The `impersonate` verb is effectively cluster-admin: whoever holds it can become
> any identity. The kube agent is therefore a **high-value target**. Run it in a
> dedicated namespace, with a restricted PodSecurityStandard, no host mounts, and
> a NetworkPolicy limiting egress to the API server and the proxy.

Constrain which identities may be impersonated using `resourceNames` on the
ClusterRole where the set is known and small:

```yaml
  - apiGroups: [""]
    resources: ["groups"]
    verbs: ["impersonate"]
    resourceNames: ["developers", "sre", "readonly"]   # never system:masters
```

**Never allow `kubernetes_groups: ["system:masters"]` through a role that a
normal user can hold.** `system:masters` bypasses RBAC entirely, including the
API server's own audit-relevant authorization checks.

## Streaming: exec, attach, port-forward, logs

The hard part. Four request classes need special handling:

| Class | Transport | Handling |
|---|---|---|
| Normal REST | HTTP/2 request-response | `httputil.ReverseProxy`. Easy. |
| `watch` | Chunked / HTTP2 stream | Must not buffer. Disable response buffering, flush per event. |
| `logs -f` | Chunked stream | Same. Long-lived — mind idle timeouts. |
| `exec` / `attach` / `port-forward` | **SPDY or WebSocket upgrade** | Hijack the connection, proxy raw frames. **Recording happens here.** |

`exec` is where session recording for Kubernetes lives. The upgraded connection
carries multiplexed sub-streams (stdin, stdout, stderr, resize, error) — tee
stdout/stderr to the recorder exactly as in [07](07-ssh-access.md).

Modern Kubernetes prefers WebSocket over SPDY for exec; support both, since which
one is used depends on the client and API server versions.

```go
if httpstream.IsUpgradeRequest(req) {
    // hijack, negotiate the subprotocol, proxy raw frames, tee to recorder
    return a.handleUpgrade(w, req, identity)
}
// otherwise: ordinary reverse proxy with flushing enabled
```

**Timeouts:** a `watch` or `logs -f` can legitimately idle for hours. Every hop —
proxy, agent, and the tunnel keepalive — must tolerate that. This is the most
common source of "my `kubectl logs -f` dies after 60 seconds" bugs.

## Agent deployment

```yaml
# Two modes for reaching the API server:
#  1. in-cluster  — use the pod's ServiceAccount + KUBERNETES_SERVICE_HOST
#  2. kubeconfig  — the agent holds a kubeconfig for one or more remote clusters
```

In-cluster is the default. Kubeconfig mode lets one agent front several clusters,
which is useful for small installations but concentrates risk.

Joining uses `join_method: kubernetes` with `jwks_uri` OIDC discovery
([D-27](../DECISIONS.md)) — see [04](04-agent-enrollment.md). The Helm chart
contains **no secrets**.

## Client side

`och kube login prod` writes an ordinary kubeconfig entry. `kubectl` never knows
anything unusual is happening.

```yaml
clusters:
- name: ochyros-prod
  cluster:
    server: https://proxy.example.com:443
    tls-server-name: prod.kube.proxy.example.com     # drives proxy routing
    certificate-authority-data: <ochyros host CA>
users:
- name: ochyros-prod
  user:
    exec:                                # credential plugin: refresh + MFA prompts
      apiVersion: client.authentication.k8s.io/v1
      command: och
      args: ["kube", "credentials", "--cluster=prod"]
      interactiveMode: IfAvailable
```

Use the **exec credential plugin** rather than embedding certs. It lets the CLI
refresh an expired cert and prompt for per-session MFA mid-`kubectl` invocation.

> Under TLS passthrough ([02](02-transport-and-multiplexing.md)), the server
> certificate `kubectl` validates against `certificate-authority-data` is the
> **kube agent's** host cert — presented through the proxy, which does not
> terminate the TLS — so that cert must carry the routing name
> `prod.kube.proxy.example.com` as a SAN. `tls-server-name` both drives the
> proxy's SNI routing and is the name the agent's cert must match.

## Audit events

```
kube.request     verb, resource, namespace, name, subresource,
                 impersonated user/groups, response code, duration, request_id
kube.session.*   start / data / end for exec and attach (with a recording ref)
```

`kube.request` on every call is high volume. Sample or aggregate read-only verbs
(`get`, `list`, `watch`) if volume becomes a problem — but **never sample writes
or `exec`**.

## Open questions

- Do we resolve resource → API group via discovery at startup, or lazily with a cache?
- CRD support: do `kubernetes_resources` rules need to name arbitrary groups? (Yes,
  eventually — design the rule shape for it now.)
- ~~Should we support `kubectl port-forward`?~~ ✅ **Yes** ([D-68](../DECISIONS.md)) —
  gated by `kube_port_forwarding` plus a `pods/portforward` resource rule, with a
  `port_forward` audit event per connection. Same audit-hole caveat as
  [07](07-ssh-access.md): the tunnel's contents are not recorded.
- Aggregated API servers and `--raw` requests that do not match the standard path grammar
