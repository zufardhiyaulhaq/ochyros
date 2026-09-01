# 00 — System Overview

## Problem

Give engineers access to VMs and Kubernetes clusters that sit in private networks,
with (a) no long-lived credentials anywhere, (b) central RBAC, (c) a complete audit
trail including replayable sessions, and (d) no inbound firewall rules on the targets.

## Three planes

```
                    ┌────────────────────────────────┐
                    │      CONTROL PLANE (auth)      │
                    │  CA · RBAC · inventory · audit │
                    │  backend: postgres / etcd      │
                    └───────────────┬────────────────┘
                                    │  mTLS gRPC
                       ┌────────────┴────────────┐
                       │   watch stream (push)   │  CAs, roles, locks,
                       │                         │  proxy membership
        ┌──────────────┴───────┐        ┌────────┴──────────┐
        │        PROXY         │        │      AGENTS       │
        │  :443, ALPN mux      │◀───────│  outbound tunnels │
        │  routes, never       │ tunnel │  ENFORCE policy   │
        │  decides             │        │  record sessions  │
        └──────────┬───────────┘        └───────────────────┘
                   │ mTLS
        ┌──────────┴───────────┐
        │   CLIENT (och CLI)   │
        └──────────────────────┘
```

| Plane | Component | Responsibility | Trust level |
|---|---|---|---|
| Control | `ochyros-auth` | Issues certs, stores policy, receives audit events | **Highest.** Holds CA keys. |
| Data | `ochyros-proxy` | Routes client sessions on SNI and relays them; **never terminates their TLS**. Internet-facing. | **Lowest.** Assume it can be compromised. |
| Data | `ochyros-agent` | Terminates the session, enforces RBAC, records | **High.** Authoritative on access. |
| Client | `och` | Obtains certs, dials the proxy, drives the session | Untrusted |

The asymmetry between proxy and agent is the central security property of the
design. See [06](06-authorization.md).

## End-to-end: shell on a VM

```
1.  och login
       browser → IdP → auth mints a 12h user cert       [03] [11]
2.  och ssh alice@node-7
       client dials proxy:443, ALPN=ochyros-ssh, SNI routes to node-7
       the mTLS handshake targets the AGENT, not the proxy
3.  proxy reads only the ClientHello (SNI+ALPN), finds node-7's tunnel
4.  proxy opens a NEW STREAM on that tunnel                [02]
       relays the ENCRYPTED bytes — it cannot read or forge them
5.  agent TERMINATES alice's mTLS itself                   ← possession proof
       the client proved it holds alice's private key; the proxy could not have
       verifies the cert against the User CA                ← independent of proxy
       evaluates RBAC from its local policy cache           ← authoritative  [06]
       checks the lock list
6.  agent runs the SSH server side on that stream           [07]
       pty-req → forkpty → /bin/bash as uid(alice)
7.  agent tees PTY output to the session recorder           [10]
8.  on exit: exit-status, session.end event, recording finalized
```

## End-to-end: kubectl

```
1.  och kube login prod
       writes a kubeconfig entry: server = the PROXY        [11]
2.  kubectl get pods -n dev
       mTLS whose SNI carries the target cluster; the handshake targets the
       kube AGENT — the proxy relays it without decrypting
3.  proxy routes to the kube agent for "prod" on SNI alone
4.  kube agent TERMINATES the mTLS, then PARSES the HTTP request   [08]
       GET /api/v1/namespaces/dev/pods → verb=list resource=pods ns=dev
       evaluates kubernetes_resources rules
5.  kube agent calls the real API server with its own ServiceAccount plus
       Impersonate-User: alice
       Impersonate-Group: developers
6.  kube.request audit event emitted
```

## Glossary

| Term | Meaning |
|---|---|
| **Agent** | Long-running process on a VM or in a k8s cluster. Holds a host cert, maintains reverse tunnels, terminates sessions. |
| **Reverse tunnel** | A persistent connection dialed *outbound* by the agent, on which the *proxy* opens streams. |
| **Stream** | A virtual bidirectional byte channel multiplexed over one tunnel. Implements `net.Conn`. |
| **Host cert** | Certificate identifying an agent or proxy. Issued via a join method. |
| **User cert** | Short-lived certificate identifying a human. Issued via SSO. |
| **Join method** | How a credential-less agent obtains its first cert. Either a shared secret or a platform attestation. |
| **Watch stream** | A long-lived push feed from the control plane delivering CA, role, lock, and membership changes. |
| **Lock** | A resource that denies access out-of-band, faster than cert expiry. |
| **Trait** | An attribute from the IdP (groups, email) templated into role fields. |

## Non-goals (v1)

Explicitly deferred so scope stays honest:

- Database and web-app access (the tunnel makes these easy to add later)
- Windows / RDP
- Trusted clusters (federating two independent installs)
- Hardware-backed device attestation
- High-availability control plane beyond "run 3 replicas against one Postgres"
- Anything resembling a mesh VPN — see [01](01-connectivity-model.md)
