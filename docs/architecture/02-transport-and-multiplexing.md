# 02 — Transport & Multiplexing

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: **QUIC over UDP/443** as the primary transport, with
> **yamux-over-TCP/443** as a mandatory fallback. mTLS with hybrid post-quantum
> key exchange ([16](16-cryptography.md)), demuxed by ALPN.
>
> A **user session's mTLS is terminated by the AGENT, not the proxy** — the proxy
> routes on the `ClientHello` (SNI+ALPN) and relays the encrypted stream. This is
> what proves the client holds the user key and keeps the session unreadable to a
> compromised proxy. See *Data plane* below and [D-04](../DECISIONS.md).

## Layering — what is actually on the wire

Not HTTP. Not HTTPS. There are no request/response semantics on a tunnel.
It is **TCP, wrapped in TLS, carrying a stream multiplexer**:

```
UDP :443 (primary)                      TCP :443 (fallback)
 └── QUIC                                └── TLS 1.3
      └── TLS 1.3 handshake                   └── yamux
           (X25519MLKEM768)                        (X25519MLKEM768 in the TLS layer)
      └── QUIC STREAMS                      └── yamux STREAMS
           ├── stream 1    alice's shell on this VM
           ├── stream 2    bob's kubectl exec
           ├── stream 3    control-plane gRPC to the agent
           └── stream 4    session recording upload
                └── each stream carries its own protocol (SSH, HTTP/2, pgwire)
```

A **stream is a `net.Conn`** — that is the whole abstraction. `yamux.Stream`
implements it directly. Anything that takes a `net.Conn` (an SSH server, a gRPC
server, `httputil.ReverseProxy`) can be handed one without modification.

## ALPN demultiplexing on one port

One port, one certificate, one DNS name. Survives corporate firewalls.

| ALPN protocol | Peer | Carries |
|---|---|---|
| `ochyros-tunnel` | agent → proxy | The reverse tunnel (QUIC or TCP) |
| `ochyros-ssh` | client → **agent** (proxy relays) | Native/SSH session; TLS terminates at the agent |
| `ochyros-api` | client/agent → control plane | gRPC |
| `ochyros-peer` | proxy → proxy | Reserved. [09](09-proxy-topology.md) |
| `h2` | browser→proxy · kubectl→**agent** (relayed) | Web UI at the proxy; the Kubernetes API terminates at the kube agent. Split by SNI |
| `http/1.1` | browser | Redirect to `h2` |

```go
tls.Config{
    GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
        // hi.SupportedProtos → subsystem
        // hi.ServerName      → routing hint (e.g. prod.kube.proxy.example.com)
    },
}
```

Put routing hints in **SNI**, not in a wrapper protocol: the proxy can then route
before completing the handshake, and `kubectl` sets SNI for free.

## The inversion — the thing to internalize

The **agent dials** the TCP+TLS connection. The **proxy opens the streams.**

```
       agent                                proxy
         │                                    │
         │───── TCP connect :443 ────────────▶│   agent is the dialer
         │───── TLS handshake (mTLS) ────────▶│
         │                                    │
         │       yamux.Client(conn)           │   yamux.Server(conn)
         │                                    │
         │◀───── OpenStream() ────────────────│   proxy opens streams
         │◀───── OpenStream() ────────────────│
         │  AcceptStream()                    │
```

yamux and QUIC both decouple "who dialed the socket" from "who may open streams."
That decoupling is the entire reverse-tunnel trick, and the reason
[01](01-connectivity-model.md) needs no NAT traversal.

> **Gotcha:** the yamux Client/Server role assignment is inverted relative to the
> TCP roles here. The agent (TCP client) is the yamux *client*; the proxy (TCP
> server) is the yamux *server*; and the yamux server is the one calling
> `OpenStream`. Both roles can open streams in yamux — assign deliberately and
> document it, or you will chase a confusing deadlock.

## QUIC primary, yamux fallback

| | **QUIC (primary)** | yamux over TCP+TLS (fallback) |
|---|---|---|
| Head-of-line blocking | ✅ Streams independent | ❌ One lost packet stalls **every** stream |
| Survives IP change | ✅ Connection migration | ❌ Connection dies |
| Handshake RTTs | 1, or 0 on resume | 1 (TCP) + 1 (TLS 1.3) |
| Firewall reality | UDP/443 blocked on some corp networks | Works everywhere |
| PQC | Same TLS 1.3 handshake — hybrid ML-KEM applies identically | Same |
| Library | `quic-go` | `hashicorp/yamux` |

**Why QUIC first rather than "yamux now, QUIC later":**

The HOL problem is not hypothetical. A saturating `kubectl logs -f` on one
Kubernetes agent degrades **every other session on that agent**, and an agent
holds many concurrent sessions. Adding QUIC later means shipping a known
degradation and then migrating under load.

More importantly, **building yamux first bakes in TCP assumptions**. Building
QUIC first with a TCP fallback gets both from day one, and the fallback is
exercised continuously rather than being a untested code path discovered during
an outage.

**The TCP fallback is mandatory, not optional.** UDP/443 is blocked on enough
corporate and airline networks that a QUIC-only agent is unshippable.

**Race, do not sequence.** A 3-second QUIC timeout before falling back means
every agent in a UDP-blocked network pays that penalty on every reconnect.
Borrowed from NetBird's relay-first pattern ([18](18-prior-art.md)):

```
1. dial QUIC and TCP CONCURRENTLY
2. use whichever completes the handshake first — usually TCP on a bad network,
   QUIC on a good one
3. if TCP won, keep negotiating QUIC in the background; migrate new streams
   to it once healthy, drain the TCP tunnel
4. remember the winner per proxy; re-probe QUIC every 30m
5. expose the active transport as a metric — ochyros_transport_fallback_total [17]
```

Existing streams never migrate mid-session; only new streams take the upgraded
path. Session continuity beats transport optimality.

**Everything above the mux takes a `net.Conn` and a `Listener`.** Nothing outside
one file references QUIC or yamux types. See the `Transport` interface in
[13](13-extensibility.md).

> **Benchmark during M1:** ML-KEM adds ~2.3 KB to the handshake, which can push
> QUIC's initial flight past the amplification limit and typical MTU, costing an
> extra round trip. Measure it before assuming it is free.

```go
type Tunnel interface {
    OpenStream(ctx context.Context) (net.Conn, error)  // proxy side
    AcceptStream() (net.Conn, error)                   // agent side
    Close() error
    Health() TunnelHealth
}
```

**Always keep the TCP path.** Even after QUIC, agents must fall back when UDP/443
is blocked. Try QUIC, fall back to yamux-over-TCP after a short timeout.

## Keepalives

```
QUIC:  MaxIdleTimeout 90s, KeepAlivePeriod 30s   (built in — do not hand-roll)
yamux: ping interval 30s, 3 missed = dead
both:  jittered reconnect on failure — see [09]
```

Not 5s. At 50k connections a 5s interval is real load for no benefit.

Both sides ping. The proxy marks a tunnel dead and removes it from routing; the
agent tears down and reconnects with backoff + jitter.

## Proxy → agent: two separate channels

Do not conflate these.

### Control plane — typed RPCs to the agent

Serve gRPC over tunnel streams. gRPC does not care what `net.Conn` it runs on:

```go
// AGENT — expose the mux as a net.Listener
lis := &muxListener{tunnel}           // Accept() → tunnel.AcceptStream()
grpcServer.Serve(lis)

// PROXY — a normal typed client
conn, _ := grpc.NewClient("passthrough:///agent",
    grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
        return tunnel.OpenStream(ctx)
    }),
    grpc.WithTransportCredentials(insecure.NewCredentials()), // TLS is the outer layer
)
agentpb.NewAgentClient(conn).GetInventory(ctx, &pb.Empty{})
```

Used for: inventory and label reporting, "terminate session X", "a lock was
issued", health probes.

### Data plane — a relayed end-to-end session, not a command

The proxy does **not** send "run this command," and it does **not terminate the
user's TLS.** It reads only the `ClientHello` (SNI to route, ALPN to demux),
opens a stream on the target agent's tunnel, writes a short routing preamble, and
then **relays the still-encrypted bytes.** The client's mTLS handshake completes
against the **agent**.

```go
// PROXY — peek the ClientHello, route, then relay WITHOUT decrypting
hello, buffered := peekClientHello(clientConn)        // SNI + ALPN only
agentTunnel := m.route(hello.ServerName)              // pick the target agent
stream, _ := agentTunnel.OpenStream(ctx)
json.NewEncoder(stream).Encode(DialRequest{           // routing + audit metadata
    ALPN:       hello.SupportedProtos[0],             // ssh | kube | tcp
    SNI:        hello.ServerName,
    ProxyID:    "proxy-2",
    RequestID:  "01HQ...",
    ClientAddr: clientConn.RemoteAddr().String(),     // audit only, NOT trusted
})
stream.Write(buffered)                                // replay the peeked ClientHello
go io.Copy(stream, clientConn)                        // ciphertext both ways —
io.Copy(clientConn, stream)                           // the proxy cannot read it

// AGENT — terminate the CLIENT's mTLS itself
var req DialRequest
json.NewDecoder(stream).Decode(&req)                  // metadata, for audit only
tlsConn := tls.Server(stream, &tls.Config{
    Certificates: []tls.Certificate{a.hostCert},      // agent proves ITS identity
    ClientAuth:   tls.RequireAndVerifyClientCert,      // ← client must PROVE possession
    ClientCAs:    a.userCAPool,
})
if err := tlsConn.Handshake(); err != nil {           // fails unless the client
    return                                             // holds the user private key
}
id := identityFrom(tlsConn.ConnectionState())          // ← agent derives identity HERE
if !authorize(id, req) { tlsConn.Close(); return }
handle(req.ALPN, id, tlsConn)
```

**Why this is the security model, not an implementation detail.** A certificate
is public — the proxy has seen every client's chain. If identity were asserted by
the proxy (the earlier `DialRequest{ClientCert}` design), a compromised proxy
could name any user it had ever seen and the agent would believe it. Terminating
the client's mTLS **at the agent** fixes two things at once:

- **Possession.** The TLS 1.3 client-auth handshake requires a signature from the
  user's private key, which never reaches the proxy. A compromised proxy cannot
  produce it, so it cannot impersonate alice.
- **Integrity of the whole session.** Because the session is encrypted end-to-end
  client↔agent, a compromised proxy also cannot **read or tamper** the session
  body — it cannot inject `rm -rf` into alice's authenticated stdin. A one-shot
  proof at setup would not give this; end-to-end encryption does.

The two encryptions are not redundant: the **tunnel** TLS (agent↔proxy) protects
the tunnel and everything multiplexed on it; the **session** TLS (client↔agent)
protects the user's session *from the proxy itself.* They defend different
boundaries.

**Mutual, both directions.** The client validates the **agent's** host cert
against the Host CA and checks its SPIFFE ID is the target it asked for — so a
compromised proxy cannot substitute a different agent, or its own identity,
without detection. Client proves possession to the agent; agent proves identity
to the client; the proxy in the middle can do neither.

**Transport note.** Because a session is spliced end-to-end and relayed over a
single tunnel stream, the client→proxy leg is naturally **TLS-over-TCP
passthrough, SNI-routed**. QUIC's head-of-line isolation ([D-21](../DECISIONS.md))
lives on the agent↔proxy **tunnel**, between sessions — which is unchanged. Do
not try to splice QUIC end-to-end through the proxy.

### DialRequest wire format

Routing and audit metadata only — **never an identity assertion.** Length-
delimited JSON, one per stream, followed by the client's own TLS handshake bytes.

```go
type DialRequest struct {
    ALPN       string `json:"alpn"`        // ssh | kube | tcp — from the ClientHello
    SNI        string `json:"sni"`         // routing hint — from the ClientHello
    ProxyID    string `json:"proxy_id"`
    RequestID  string `json:"request_id"`  // ULID, threads the audit trail
    ClientAddr string `json:"client_addr"` // for audit only, NOT trusted
}
```

There is **no `ClientCert` field**: the agent learns the client's identity by
terminating the client's mTLS, not from anything the proxy says.

> The agent still validates the *inner* target (the SSH channel's target, the
> kube SNI) against its own allowlist. Never let proxy-supplied metadata name an
> arbitrary `host:port` — that would turn a compromised proxy into an SSRF pivot
> into the private network.

## Open questions

- Per-stream flow control window sizing under many concurrent sessions
- Whether recording upload deserves its own tunnel (isolate bulk from interactive)
- Backpressure policy when the control plane is slow to accept audit events
