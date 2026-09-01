# 28 — Ports & Protocols

> The authoritative networking reference: every port, direction, and protocol
> each component needs. Refines the firewall sketch in
> [01](01-connectivity-model.md). The governing rules:
>
> - **One external port: `443`, TCP *and* UDP.** UDP for QUIC, TCP for the yamux
>   fallback ([02](02-transport-and-multiplexing.md)).
> - **Agents accept no inbound connections. Ever.** ([D-02](../DECISIONS.md))
> - **Everything external goes through the proxy.** The control plane is not
>   internet-facing; the proxy relays `ochyros-api` (join, renewal, watch,
>   requests) to it via passthrough, terminating no TLS ([D-04](../DECISIONS.md)).

## The one diagram

```
                 Internet / user networks
                          │
              443/tcp + 443/udp   (the only external rule that matters)
                          │
                    ┌─────▼─────┐
      clients ─────▶│           │
      agents  ─────▶│   PROXY   │  reads ClientHello, relays; terminates no user TLS
                    └─────┬─────┘
              443 (internal, ochyros-api passthrough)
                          │
                    ┌─────▼─────┐        5432 ┌──────────┐
                    │  CONTROL  │────────────▶│ Postgres │
                    │   PLANE   │  443 ─────▶ KMS · IdP · object store · issuer JWKS
                    └───────────┘
                          ▲
              443 (SCIM push from the IdP, via the proxy)

   node agent → local: PTY, PAM, NSS (→ SSSD → directory, SSSD's own egress)
   kube agent → 443 → target cluster's API server (impersonation)
```

## Per-component tables

Directions are from the component's point of view. `L4 passthrough` means the
listener does **not** terminate the TLS — it routes on the `ClientHello` and
relays ([02](02-transport-and-multiplexing.md)).

### Proxy (`ochyros-proxy`) — internet-facing

| Dir | Port | Proto | ALPN / path | Peer | Purpose |
|---|---|---|---|---|---|
| **In** | 443 | TCP | `ochyros-tunnel` | Agents | Reverse tunnels (yamux fallback) |
| **In** | 443 | **UDP** | `ochyros-tunnel` | Agents | Reverse tunnels (QUIC, primary) |
| **In** | 443 | TCP+UDP | `ochyros-ssh` | Clients | SSH/native session → **relayed to agent** (passthrough) |
| **In** | 443 | TCP+UDP | `h2` (SNI=`*.kube.*`) | Clients (`kubectl`) | k8s API → **relayed to kube agent** (passthrough) |
| **In** | 443 | TCP | `h2`/`http/1.1` (SNI=web) | Browsers | Web console (M8) → **relayed to control plane** (passthrough) — [30](30-web-console.md) |
| **In** | 443 | TCP+UDP | `ochyros-api` | Agents, clients | Join / renewal / watch / requests → **relayed to control plane** (passthrough) |
| **In** | 443 | TCP | `ochyros-api`/HTTPS | IdP | SCIM push → relayed to control plane |
| Out | 443 | TCP | `ochyros-api` | Control plane | Its own watch stream (membership, locks, roles for UX filtering) |
| Out | (stream) | — | over tunnels | Agents | Opens session + control-RPC streams on held tunnels |
| Out | 4317 | TCP | OTLP | Collector | Its own metrics + traces (push) — optional, alongside scrape |
| **In** | 8080 | TCP | `/healthz` `/readyz` `/metrics` | Cluster / Prometheus | Health + scrape. **Never exposed to the internet.** |
| **In** | 8080 | TCP | `/debug/pprof` | Operators | Off by default, authenticated |

> `ochyros-peer` (443, proxy↔proxy) is **reserved** for future proxy peering
> ([09](09-proxy-topology.md)); not opened in v1.
>
> **Why the web console is `h2`/`http/1.1`:** it is a first-party web app, so a
> browser reaches it as ordinary HTTPS — ALPN negotiates **h2** (modern default)
> or **http/1.1** (universal fallback); those are simply the HTTP versions a
> browser speaks over TLS, not a restriction. The console is **served by the
> control plane**, and the proxy relays the browser TLS by SNI **without
> terminating it** — so the browser session lives at the control plane, not the
> internet-facing proxy ([30](30-web-console.md), [D-96a](../DECISIONS.md)). **HTTP/3**
> (`h3` over the UDP/443 we already run for QUIC) is a natural later addition;
> `h2`/`http/1.1` is the required baseline.

### Control plane (`ochyros-auth` / RBAC) — not internet-facing

| Dir | Port | Proto | ALPN / path | Peer | Purpose |
|---|---|---|---|---|---|
| **In** | 443 | TCP+UDP | `ochyros-api` | Proxy (relaying agents/clients) | Join, cert issuance/renewal, watch, access requests, MFA, audit ingest |
| **In** | 443 | TCP | `/scim/v2/*` | Proxy (relaying the IdP) | SCIM lifecycle push |
| **In** | 443 | TCP | `h2`/`http/1.1` (SNI=web) | Proxy (relaying browsers) | Web console — SPA + API; the browser session terminates here ([30](30-web-console.md)) |
| Out | 5432 | TCP | pgwire (TLS) | Postgres | Source of truth; the change log |
| Out | 443 | TCP | HTTPS | KMS (AWS/GCP/Azure) | CA signing (custody tier 3–4) |
| Out | 443 | TCP | HTTPS | IdP | OIDC/SAML: discovery, token, JWKS |
| Out | 443 | TCP | HTTPS | Join issuers | k8s `jwks_uri` fetch; AWS STS for `iam` join |
| Out | 443 | TCP | HTTPS | Object storage | Recording upload/read (via the auth relay; agents hold no bucket creds) |
| Out | 4317 | TCP | OTLP | Collector | Its own metrics + traces (push, optional alongside scrape) + re-exported agent telemetry |
| **In** | 8080 | TCP | `/healthz` `/readyz` `/metrics` | Cluster / Prometheus | Health + scrape |

> `/healthz` must **not** touch the database; DB reachability belongs in
> `/readyz` ([20](20-kubernetes-deployment.md)).

### Node agent (`ochyros-agent` on a VM)

| Dir | Port | Proto | ALPN | Peer | Purpose |
|---|---|---|---|---|---|
| **Out** | 443 | **UDP** | `ochyros-tunnel` | Proxy | Reverse tunnels (QUIC) — one per proxy |
| **Out** | 443 | TCP | `ochyros-tunnel` | Proxy | Reverse tunnels (yamux fallback) |
| **Out** | 443 | TCP+UDP | `ochyros-api` | Proxy → control plane | Join, renewal, inventory/heartbeat, watch stream, audit + telemetry |
| **In** | — | — | — | — | **NONE.** No listener. The core promise. |
| Local | — | — | `/dev/ptmx`, PAM, NSS | The host | PTY allocation, PAM stack, user resolution |

> **Agent metrics are pushed, not scraped.** An agent accepts no inbound
> ([D-02](../DECISIONS.md)), so Prometheus (a *pull* model) cannot reach it. The
> agent exports OTEL metrics as **OTLP over the existing tunnel**
> ([17](17-observability.md), [D-59](../DECISIONS.md)); the control plane re-exports
> to the operator's collector, which remote-writes into Prometheus. Any
> `127.0.0.1:8080/metrics` the agent binds is for **on-host debugging only**
> (`curl` on the box), never the monitoring system — which is why it is bound to
> localhost. Only the in-cluster proxy and control plane are scraped.
>
> Cloud metadata (`169.254.169.254`) is used for `iam`/`gcp`/`azure` join —
> link-local, not a firewall rule. NSS→SSSD→directory traffic is **SSSD's** egress
> (LDAP 389/636, Kerberos 88), not the agent's.

### Kube agent (`ochyros-agent` in a cluster)

| Dir | Port | Proto | ALPN | Peer | Purpose |
|---|---|---|---|---|---|
| **Out** | 443 | TCP+UDP | `ochyros-tunnel` | Proxy | Reverse tunnels |
| **Out** | 443 | TCP+UDP | `ochyros-api` | Proxy → control plane | Join (`jwks_uri`), renewal, watch, audit |
| **Out** | 443 | TCP | HTTPS | The cluster's API server | Impersonated requests ([08](08-kubernetes-access.md)) |
| **In** | — | — | — | — | **NONE** |

### Client (`och` / `kubectl` / `ssh`)

| Dir | Port | Proto | ALPN | Peer | Purpose |
|---|---|---|---|---|---|
| **Out** | 443 | TCP+UDP | `ochyros-ssh` / `h2` | Proxy → agent | Sessions (passthrough to the agent) |
| **Out** | 443 | TCP+UDP | `ochyros-api` | Proxy → control plane | Login, requests, replay, MFA |
| **In** | ephemeral | TCP | — | `127.0.0.1` only | SSO localhost callback during `och login` ([11](11-client.md)) |

## Why one port (compared with Teleport)

Teleport's modern default is **TLS routing** — every service on a single 443 — and
it is exactly the model Ochyros uses. Teleport also keeps a legacy
**separate-listener** mode (ports 3021–3080); every one of those ports maps to
something we multiplex on 443 by ALPN, or to a private-side target port already
listed below:

| Teleport port | Purpose | Ochyros equivalent |
|---|---|---|
| 443 | Unified (TLS routing) | **443** — same model |
| 3021 | Inter-proxy peering | `ochyros-peer` ALPN — reserved ([09](09-proxy-topology.md)) |
| 3023 | SSH client → proxy | `ochyros-ssh` ALPN |
| 3024 | Agent reverse tunnel | `ochyros-tunnel` ALPN |
| 3025 | gRPC API | `ochyros-api` ALPN |
| 3026 | Kubernetes API | `h2` + SNI |
| 3080 | Web UI | `h2`/`http/1.1` + SNI |
| 3022 | Direct node SSH | n/a — reverse tunnels only ([D-02](../DECISIONS.md)) |
| 3028 | Windows desktop | deferred ([D-90](../DECISIONS.md)) |
| 3036 / 5432 / 27017 / 6379 | Database traffic | **target ports** (agent→DB, private side — below) |

So the extra Teleport ports are not missing capability — they are the same
capabilities on separate listeners. We chose the single-443 model Teleport now
defaults to, because one port survives corporate firewalls and needs one LB rule.

**No separate-listener mode.** Ochyros commits to single-443 ALPN routing and
does **not** offer per-service ports ([D-22](../DECISIONS.md)). There is no
legitimate case that needs them: ALPN is part of standard TLS, so any L4 /
TLS-passthrough load balancer preserves it untouched. The only thing that breaks
ALPN is an L7 LB that terminates TLS — already forbidden ([D-20](../DECISIONS.md)),
because session TLS must reach the agent. One port, no exceptions.

## Metrics: scrape and/or push

Same OTEL instrumentation in every component ([17](17-observability.md), [D-58](../DECISIONS.md)); only the exporter differs.

| Component | Scrape (`/metrics` pull, :8080) | OTLP push (:4317) |
|---|---|---|
| Proxy | ✅ default | ✅ optional — direct to collector |
| Control plane | ✅ default | ✅ optional — direct |
| Agent | ❌ can't (no inbound) | ✅ **only** — via the tunnel |

Run the in-cluster components as scrape-only, push-only, or both. The one hard
constraint is the agent: it is never scrapable, so its metrics always leave by
OTLP push over the tunnel.

## Target ports (post-v1)

Reached **by the agent** on the private side, never exposed through the proxy as a
raw port:

| Target | Agent → target |
|---|---|
| PostgreSQL | 5432/tcp | 
| MySQL/MariaDB | 3306/tcp |
| MongoDB | 27017/tcp |
| Redis/Valkey | 6379/tcp |
| HTTP app | the app's own port |
| Generic TCP app | the declared `host:port` — validated against the agent allowlist |

## Load balancer requirements

| Setting | Value | Why |
|---|---|---|
| Mode | **L4 / NLB, TCP + UDP passthrough** | TLS must reach the agent/control-plane, not terminate at the LB ([D-20](../DECISIONS.md)) |
| Ports | 443 TCP **and** 443 UDP on one address | QUIC + fallback ([02](02-transport-and-multiplexing.md)) |
| Idle timeout | **> keepalive (30s)** — NLB defaults 350s, ALB 60s | A shorter idle timeout silently drops multi-day tunnels ([09](09-proxy-topology.md)) |
| `externalTrafficPolicy` | `Local` | Preserves client source IP for audit ([20](20-kubernetes-deployment.md)) |
| Forbidden | Ingress, ALB, any L7 LB, service-mesh sidecar mTLS | All terminate TLS → destroy the authentication model |

## Firewall summary — the minimum rule set

```
Agent  → Proxy          443/tcp + 443/udp   outbound        ← the only rule that matters
Client → Proxy          443/tcp + 443/udp   outbound
Proxy  → Control plane  443/tcp             internal (relays ochyros-api)
Control plane → Postgres 5432/tcp           internal
Control plane → KMS · IdP · object store · issuer JWKS   443/tcp outbound
Kube agent → cluster API server  443/tcp    (in-cluster)
Monitoring → proxy, control plane :8080/tcp  internal only  (Prometheus SCRAPE)
Agents:  NOT scraped — they PUSH OTLP metrics out through the tunnel ([17])
Inbound to agents:  NONE
Inbound to control plane from the internet:  NONE  (only via the proxy)
```

An agent runs behind CGNAT with an entirely empty inbound security group. That
property is the main operational selling point — do not compromise it.
