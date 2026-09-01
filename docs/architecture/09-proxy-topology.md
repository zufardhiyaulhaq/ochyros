# 09 — Proxy Topology

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: Agents dial **every** proxy. Clients dial **one**.
> Revisit at roughly 10,000 agents.

## The asymmetry

| | Connects to | Why |
|---|---|---|
| **Client** | One proxy, whichever the load balancer picks | Stateless and short-lived. A proxy dies → reconnect, land elsewhere. Nothing to solve. |
| **Agent** | **Every** proxy | Its tunnel must be findable by whichever proxy the client happened to hit. |

```
                   ┌─────────┐
     clients ──────│   LB    │
                   └────┬────┘
              ┌─────────┼─────────┐
          ┌───▼──┐  ┌───▼──┐  ┌───▼──┐
          │proxy1│  │proxy2│  │proxy3│
          └───▲──┘  └───▲──┘  └───▲──┘
              └────┬────┴─────────┘
                   │  every agent holds a tunnel to every proxy
            ┌──────┴──────┐
        ┌───┴───┐     ┌───┴───┐
        │agent A│     │agent B│
        └───────┘     └───────┘
```

## The three options

| | (a) Dial all | (b) Proxy peering | (c) Consistent hashing | (d) Lazy connections |
|---|---|---|---|
| How | Agent holds a tunnel to every proxy | Agent holds one; proxies forward to each other | Hash agent ID → proxy; LB routes clients to match | One control tunnel; data tunnels form **on demand** (NetBird's pattern, [18](18-prior-art.md)) |
| Connections | N_agents × N_proxies | N_agents | N_agents | N_agents idle, spikes on use |
| Extra hop | None | One | None | None |
| Extra components | None | Proxy-to-proxy transport + a registry | LB integration | A wake-up path on the control tunnel |
| Behavior during membership change | Trivial | Fine | **Fragile** — rehashing disrupts sessions | Fine |
| Complexity | ~zero | Significant | Moderate | Moderate; adds first-connection latency |

**Decision: (a).** It is essentially zero extra code and always correct. Move to
(b) when connection count actually bites — a 10k-agent problem, not a launch problem.

Reserve the `ochyros-peer` ALPN name now ([02](02-transport-and-multiplexing.md))
so adding (b) later is not a protocol break.

## Discovery: you only have one DNS name

Proxies usually sit behind a load balancer, and their individual addresses are
often not routable from the agent's network. So how does an agent guarantee a
tunnel to all N?

**Redial through the LB and deduplicate.**

```
loop:
  dial proxy.example.com:443 through the LB      (lands somewhere at random)
  during the handshake the proxy announces:
      - its own proxy ID
      - the full current proxy list
  if already connected to that proxy ID:
      close, retry
  else:
      keep the tunnel
  until tunnels held == the announced proxy list
```

This is the coupon collector problem. Expected dials for N proxies is
N·H(N) ≈ N·ln(N):

| Proxies | Expected dials |
|---|---|
| 3 | ~6 |
| 5 | ~11 |
| 10 | ~29 |
| 20 | ~72 |

Cheap, and it works with a single DNS name and no direct addressing.

**Bound the retries.** Cap at ~4×N attempts, then back off and alarm — otherwise
a misconfigured LB (say, one proxy that always wins) turns into an infinite
redial loop against your own infrastructure.

## Membership changes

The proxy list arrives on the watch stream ([06](06-authorization.md)). On change:

```
proxy added    → open a tunnel to it (via the redial-and-dedupe loop)
proxy removed  → tear down that tunnel, drop it from the target set
```

**Backoff with jitter on every reconnect.** A proxy restart drops one tunnel from
every agent simultaneously; without jitter they all reconnect in the same second
and you have a self-inflicted thundering herd right when the proxy is coldest.

```
backoff:  base 1s, factor 2, max 60s, full jitter
```

## Heartbeat once, not N times

This one catches people. If an agent is connected to 5 proxies and each connection
reports "node-7 alive, labels env=prod" to the control plane, you get 5× write
amplification and confusing inventory.

```
agent ── 1 inventory stream ────▶ control plane    metadata, heartbeats, once
      ── N tunnels ─────────────▶ proxies          data path only
```

The tunnels carry **no** inventory. Proxies learn the fleet from the control
plane's watch stream, the same way they learn roles and locks.

```
agent → control plane:   "node-7, labels {...}, healthy, seen at T"   every 60s
control plane → proxies: inventory delta on the watch stream
```

## Sizing

```
connections = N_agents × N_proxies
10,000 agents × 5 proxies = 50,000 persistent TLS connections
                            ÷ 5 = 10,000 per proxy
```

| Resource | Concern at 10k/proxy | Action |
|---|---|---|
| File descriptors | Default `ulimit -n` is 1024 | Set `LimitNOFILE=1048576` in the unit file |
| Goroutines | ~3 per connection = 30k | Fine. Go handles this. |
| Memory | ~50–100 KB/conn (TLS buffers + yamux windows) | ~1 GB. Budget for it. Tune yamux window size down if needed. |
| Keepalive traffic | 10k conns × ping/30s = ~333 pps | Negligible. **Do not use a 5s interval.** |
| conntrack | Any stateful firewall or NAT in the path | Raise `nf_conntrack_max`; watch for silent drops |
| LB limits | Cloud LBs cap concurrent connections and have idle timeouts | Set the idle timeout above your keepalive interval, or tunnels die silently |

**The LB idle timeout is the classic production bug.** AWS NLB defaults to 350s,
ALB to 60s. If your keepalive is less frequent than that, tunnels drop and
reconnect constantly with no obvious cause. Keepalive at 30s is comfortably under
both.

## When to move to proxy peering

Trigger on any of:

- Per-proxy connection count above ~20,000
- Memory attributable to idle tunnels dominates proxy footprint
- Agents on metered or high-latency links where N tunnels is wasteful (edge, IoT)
- Adding a proxy causes a noticeable fleet-wide reconnect storm

The migration is additive: agents keep a smaller `max_tunnels` count, proxies gain
a peer transport and consult a shared registry of "who holds which tunnel."

**(d) is the cheaper first step** if idle connection count — not routing — is the
problem. It costs one round trip of setup latency on the first session to a given
agent, which for interactive access is imperceptible.

## Proxy state

Proxies must be **stateless and interchangeable**. Everything they know comes from
the control-plane watch stream or from the tunnels they currently hold. No local
database, no sticky sessions at the LB, no shared filesystem.

The single exception is in-flight session state, which dies with the proxy — an
acceptable trade, because a dropped session is recoverable and a stateful proxy is not.

## Open questions

- Should agents connect to a *subset* (say, 3 of 10) as a middle ground before
  full peering? Simple, but reintroduces the findability problem.
- Do we need proxy-side per-identity rate limiting before the agent RBAC check,
  to blunt DoS?
- Multi-region: do agents dial proxies in all regions, or only the nearest?
