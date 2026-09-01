# 01 — Connectivity Model

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: Hub-and-spoke reverse tunnels through a central proxy.
> **No NAT traversal.** No STUN, no TURN, no ICE, no hole punching, no WireGuard mesh.

## The question

Agents live in private networks — a VPC with no ingress, a k8s cluster, an
on-prem rack behind CGNAT. Something has to bridge that. There are two families
of answer, and picking one determines almost everything else.

## The two families

| | **Relay** (this design, Teleport, Boundary, Cloudflare Access) | **Mesh** (Tailscale, Nebula, ZeroTier) |
|---|---|---|
| How connectivity happens | Agent dials outbound to a relay and holds the connection open | STUN discovers reflexive addresses, ICE pairs candidates, DERP/TURN relays when P2P fails |
| Data path | Client → proxy → agent | Client → agent, directly |
| Data plane | TLS | WireGuard |
| Latency | Extra hop; relay is on the critical path | Near-native |
| Throughput ceiling | Proxy bandwidth | Line rate |
| Policy enforcement point | The proxy and the agent | The endpoint only |
| Can it read the protocol? | ✅ Yes — parses kubectl verbs, SQL, HTTP paths | ❌ No — sees encrypted packets |
| Session recording | Natural | Effectively impossible in the middle |
| Failure mode | Relay down → no new sessions | Coordinator down → existing peers keep working |

## Why relay

The requirement is **RBAC plus audit**. That requirement chooses the architecture:

- "alice may run `get pods` in namespace `dev-*` but not `exec`" requires something
  that **parses Kubernetes API requests**. A mesh sees an encrypted TCP flow.
- "replay alice's session from last Tuesday" requires something in the path that
  **terminated the terminal stream**.
- "revoke alice now, including her live sessions" requires a **policy point that
  is not the client**.

The choke point isn't an accident we tolerate — it's the product. If we ran a mesh,
we would have to push all of that enforcement to the agent and give up protocol
inspection at the proxy, which is a strictly worse version of the same idea.

## Why NAT traversal is not needed at all

This trips people up, so stating it plainly: **the agent dials out. That's the
entire solution.** An outbound TCP connection to `proxy.example.com:443` traverses
NAT the same way any HTTPS request does. The connection then stays open, and the
proxy pushes work *backwards* down it.

STUN exists to let two NATed peers find each other so they can talk *directly*.
We never want them to talk directly. The problem STUN solves does not occur here.

See [02](02-transport-and-multiplexing.md) for the mechanism that lets the
non-dialing side open streams.

## Why not WireGuard specifically

WireGuard deserves its own answer, because "just use WireGuard" is the most common
counter-proposal and Tailscale/NetBird/Octelium all build on it.

### How it works — and why that settles it

WireGuard is a **TUN device**: a virtual interface the kernel hands raw **IP
packets** to.

```
app writes to socket, dest 100.64.0.5
  → kernel routing: 100.64.0.0/10 dev wg0
  → wg0 (TUN, layer 3) hands the raw IP packet to WireGuard
  → cryptokey routing: pick the peer whose AllowedIPs match the DEST
  → encrypt (Noise_IK handshake, ChaCha20-Poly1305)
  → UDP datagram to that peer's endpoint
  → peer decrypts, verifies SRC is in that peer's AllowedIPs (anti-spoof)
  → injects the packet into its own stack via its wg0
```

`AllowedIPs` is both the routing table and the ACL — elegant, and entirely
IP-shaped.

**That is the disqualifying property. WireGuard operates on IP packets, so it
cannot know that packet 47 is `kubectl exec` and packet 48 is `kubectl get pods`.**
Layer 3 is protocol-blind by construction. Both of our core requirements —
verb/resource authorization ([08](08-kubernetes-access.md)) and session recording
([10](10-audit-and-recording.md)) — need L7 context. You would have to terminate
and inspect somewhere, and at that point you have a proxy again.

### What WireGuard deliberately omits

| Missing | Supplied by |
|---|---|
| Key distribution | A coordination server |
| NAT traversal | STUN/ICE + DERP (Tailscale) or QUIC/WebSocket relay + coturn (NetBird) |
| Peer discovery | Coordinator |
| Policy beyond `AllowedIPs` | Coordinator pushes rules; the **receiving client** filters |

Note the last row: even in a mesh, enforcement lands on the endpoint. That is the
same instinct as our [D-03](../DECISIONS.md) — the difference is we can enforce with
L7 context and they cannot.

### Three further costs

| Cost | Detail |
|---|---|
| **Client needs root** | `CAP_NET_ADMIN` to create a TUN device. Today `och ssh` needs **zero** privileges. Real friction on laptops, CI containers, locked-down corporate machines. |
| **Long-lived static keys** | WireGuard keypairs are permanent by design — against [D-05](../DECISIONS.md). Tailscale/NetBird bolt rotation onto the coordinator; at 12h TTL × 10k agents that is continuous peer-config churn. |
| **Firewalls get harder, not easier** | We need outbound TCP/443 and nothing else. WireGuard needs UDP and hole-punching — which is exactly why both products ship relay fallback, and why a meaningful fraction of connections relay anyway on CGNAT and symmetric NAT. |

### The hybrid, and our position on it

There is a legitimate middle path, which Octelium takes
([18](18-prior-art.md)): **WireGuard client→gateway, then L7 termination at the
gateway.**

**What it buys is real:** any TCP/UDP application works with no protocol-specific
support — thick clients, legacy enterprise software, odd protocols. "It's just an
IP."

**What it costs:** client root, a VPN layer to maintain, long-lived keys, and *no
latency win* — you still traverse the gateway.

> **Position:** the TLS/QUIC proxy stays primary. A WireGuard "network mode" is a
> plausible **later addition** for arbitrary TCP/UDP where L7 inspection is
> impossible anyway — shipped as an *additional* access method, explicitly
> documented as **coarse IP/port policy only, no session recording**.
>
> The risk to guard against is it silently becoming the default path for SSH or
> Kubernetes, which would gut the audit story without anyone deciding to. If it
> ships, RBAC must be able to forbid reaching a target over network mode.

## Consequences we accept

| Consequence | Mitigation |
|---|---|
| Proxy is on the data path for every byte | Horizontal scale; proxies are stateless. [09](09-proxy-topology.md) |
| Extra network hop adds latency | Acceptable for interactive shells and API calls. Would not be for bulk data. |
| Proxy is a DoS target | Rate limit per-identity at the proxy; it is internet-facing by design |
| N_agents × N_proxies persistent connections | Sized in [09](09-proxy-topology.md); revisit at ~10k agents |
| Compromised proxy = total compromise? | **No.** The agent independently validates and enforces. [06](06-authorization.md) |

## Firewall requirements

```
Agent    → Proxy         :443/tcp + :443/udp  outbound     ← the only rule that matters
Client   → Proxy         :443/tcp + :443/udp  outbound
Proxy    → Control plane :443/tcp             internal (relays ochyros-api)
Inbound to agents:  NONE
Inbound to control plane from the internet:  NONE (only via the proxy)
```

UDP/443 carries QUIC, TCP/443 the yamux fallback ([02](02-transport-and-multiplexing.md)).
Agents and clients reach the control plane **through the proxy** (`ochyros-api`
passthrough), so the only agent egress rule is to the proxy. Full per-component
detail: [28](28-ports-and-protocols.md).

An agent can run on a host with an empty inbound security group behind CGNAT.
That property is the main operational selling point; do not compromise it.

## When to revisit

Revisit this decision if any of these become true:

- Bulk data transfer (large `scp`, database dumps) dominates traffic and proxy
  bandwidth becomes the cost driver
- Sub-millisecond latency is a real requirement
- Customers demand that traffic never traverse a shared component

A future hybrid is possible: keep the relay for control, authorization, and audit,
and negotiate a direct WireGuard path for *non-recorded, non-inspected* protocols
only. Do not build this in v1.
