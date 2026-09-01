# M1 — Tunnel: Design

> Milestone **M1** of Ochyros ([`../../MILESTONE.md`](../../MILESTONE.md)).
> Status: **design approved**, pre-implementation.

## 1. Goal

Prove the **reverse-tunnel stream inversion** end to end: an agent dials *outbound*
to the proxy, and the proxy opens streams *backwards* down that connection to reach
a service the agent fronts. This is the highest-risk unknown in the whole system;
everything else builds on it.

One byte, end to end, through an mTLS reverse tunnel — first over **QUIC**, then
over the **yamux-over-TCP** fallback.

## 2. Scope

**In scope**
- The `Tunnel` / `Transport` / `Listener` interfaces (`internal/tunnel`).
- A **QUIC** transport (built first), then a **yamux-over-TCP** transport behind the
  same interface, then a **racing** dialer that picks the winner (D-39a).
- The `DialRequest` routing preamble (`internal/wire`) with an agent-side target
  **allowlist** (SSRF guard).
- Agent dial-loop supervisor with keepalives and jittered reconnect.
- Proxy with a tunnel listener + a plain-TCP client-facing listener.
- Throwaway self-signed dev PKI (real mTLS, no CA *service*), TLS 1.3, hybrid PQC
  (`X25519MLKEM768`).
- Day-zero telemetry: metrics, `log/slog`, `/healthz` + `/metrics`.
- Monorepo scaffolding: `go.mod`, `cmd/ochyros` (cobra: `proxy`, `agent`),
  `Makefile`, minimal CI.
- Unit + in-process integration tests; a PQC handshake benchmark.

**Out of scope (later milestones)**
- Real CA / join / login (M2); client-side auth, ALPN demux, possession proof,
  passthrough (M3); RBAC (M4); routing/inventory across multiple agents (M4+);
  the `auth`/`operator`/`start` subcommands; GoReleaser/Docker/Helm; connection
  draining for rolling updates (M20-era).

## 3. Success criteria

- **Demo:** with `ochyros proxy`, `ochyros agent`, and a throwaway echo service on
  localhost, connecting to the proxy's client port and sending bytes returns them
  from the echo service **through the agent's outbound tunnel** — over QUIC *and*
  over the TCP fallback.
- **Automated:** the demo is an in-process integration test, parametrized over both
  transports, plus reconnect and racing tests. `go test -race ./...` green in CI.

## 4. Architecture & components

Three processes (all local for M1):

- **`ochyros agent`** — dials the proxy (QUIC), holds the tunnel open, `AcceptStream`s,
  reads the `DialRequest`, validates the target, dials the local upstream (echo),
  pipes bytes. Accepts no inbound (D-02).
- **`ochyros proxy`** — a **tunnel listener** (agents dial in) plus a **client-facing
  plain-TCP listener**. On a client connection it takes a held agent tunnel, calls
  `OpenStream` backwards, writes the `DialRequest`, and becomes a dumb pipe. The
  proxy is intentionally thin (D-03/D-04).
- **echo service** — throwaway; in-process in tests, `nc -l` in the manual demo.

One `ochyros` binary, role by subcommand (D-98/D-99). All logic lives in
`internal/` packages; `cmd/` mains are thin wiring, so the one-binary choice is
cheap to revisit (likely at M5 when client-go would bloat a slim agent build).

## 5. Repository scaffolding

Module: **`github.com/zufardhiyaulhaq/ochyros`**.

```
cmd/ochyros/            main + cobra subcommands: proxy, agent
internal/tunnel/        Transport / Tunnel / Listener; quic impl; (later) yamux;
                        racing dialer; keepalive
internal/wire/          DialRequest codec (length-delimited JSON)
internal/proxy/         tunnel accept + client listener + routing
internal/agent/         dial loop + stream handler + upstream dialer (allowlist)
internal/tlsutil/       throwaway self-signed dev PKI
internal/telemetry/     slog setup, Prometheus registry, /healthz + /metrics
Makefile                build / test / lint
.github/workflows/ci.yml  go test -race, golangci-lint, govulncheck
```

Deferred: GoReleaser, Dockerfiles, Helm, the other role subcommands.

## 6. Interfaces

The seam everything is built on ([02](../../architecture/02-transport-and-multiplexing.md),
[13](../../architecture/13-extensibility.md)). Nothing above the mux references QUIC.

```go
// internal/tunnel

// One way to carry a tunnel. QUIC in M1; yamux-over-TCP added next.
type Transport interface {
    Name() string                                                          // "quic" | "yamux"
    Dial(ctx context.Context, addr string, tc *tls.Config) (Tunnel, error) // AGENT side
    Listen(addr string, tc *tls.Config) (Listener, error)                  // PROXY side
}

type Listener interface {
    Accept(ctx context.Context) (Tunnel, error) // a new agent tunnel arrived
    Addr() net.Addr
    Close() error
}

// A mux over one agent↔proxy connection. Convention (the inversion): the PROXY
// opens streams; the AGENT accepts. Both methods exist; each side uses only its own.
type Tunnel interface {
    OpenStream(ctx context.Context) (net.Conn, error)   // proxy → backwards
    AcceptStream(ctx context.Context) (net.Conn, error) // agent
    Close() error
}
```

`Dial`/`Listen` (not doc 02's `Serve(net.Listener,…)`) because QUIC runs on a UDP
`PacketConn`; each transport owns its listener setup. `quic.Stream` already
implements `net.Conn`, so streams need no wrapping.

**Wire preamble** — `internal/wire`, length-delimited JSON (uvarint length + bytes),
one per stream, then raw bytes:

```go
type DialRequest struct {
    Protocol  string `json:"protocol"`   // "tcp" in M1
    Target    string `json:"target"`     // "127.0.0.1:9000" — the echo service
    RequestID string `json:"request_id"` // ULID; threads logs + metrics
}
```

M1-shaped: it carries `Target` because there is no session protocol yet (converges
to the metadata-only form at M3). The agent **validates `Target` against a
configured allowlist** before dialing — the SSRF guard, exercised from day one even
with a single-entry allowlist.

## 7. Data flow

```
nc ──▶ proxy:client-port
         │  proxy picks the held agent tunnel
         │  stream = tunnel.OpenStream()            ← opened BACKWARDS
         │  write DialRequest{tcp,127.0.0.1:9000,id}
         │  io.Copy(client ⇄ stream)                ← proxy is a dumb pipe
         ▼
      agent.AcceptStream()
         │  read DialRequest; validate Target vs allowlist
         │  up = net.Dial("tcp", target)
         │  io.Copy(stream ⇄ up)
         ▼
      echo → bytes flow back the same path reversed
```

The **inversion made visible:** the agent dialed the connection; the proxy opened
the stream on it. That is the entire reverse-tunnel trick.

M1 simplifications (deliberate): no routing/inventory (the proxy fronts a single
agent tunnel; a healthy one if several connect — routing is M4+); the client side is
unauthenticated plain TCP (possession proof, ALPN demux, passthrough are M3).

## 8. TLS & certificates

`internal/tlsutil`, throwaway self-signed, **no CA service yet** but real mTLS:

- A **dev CA** signs a proxy leaf and an agent leaf; both sides set `ClientCAs`/
  `RootCAs` to that CA with `RequireAndVerifyClientCert`. Mirrors the eventual PKI
  shape, so M2 swaps *where the CA comes from*, not the wiring. Ed25519 leaves +
  ECDSA CA to match real algorithms (not load-bearing for throwaway certs).
- **TLS 1.3 only**; ALPN `ochyros-tunnel`.
- **`CurvePreferences: [X25519MLKEM768]`** — hybrid PQC on from day one (D-17/D-21a).
  M1 **benchmarks the ML-KEM handshake**: doc 02 flags its ~2.3 KB can push QUIC's
  initial flight past the amplification limit / MTU and cost a round trip. Measure,
  don't assume.
- A `ochyros gen-dev-certs` helper writes `ca`/`proxy`/`agent` pems for the manual
  demo; tests generate them in-memory.

## 9. Resilience

- **Keepalives — configured, not hand-rolled.** QUIC `KeepAlivePeriod: 30s`,
  `MaxIdleTimeout: 90s`; a silent peer closes on its own → surfaces as an error the
  reconnect loop catches. (yamux ping/3-missed slots in behind the same `Tunnel`.)
- **Agent dial loop (supervisor):** `Dial → serve(AcceptStream loop) → on error,
  backoff → redial`, forever until shutdown. **Exponential backoff with full
  jitter** (base 1s, factor 2, max 60s) — invisible with one agent, correct for the
  fleet-restart thundering herd it prevents.
- **Proxy:** a dead tunnel is dropped from the held set; a redial is accepted fresh.
  In-flight client sessions do not survive a tunnel death in M1.
- **Stream-level errors** (unparseable `DialRequest`, allowlist rejection, upstream
  won't dial) close the one stream + paired conn and are logged/counted — never kill
  the tunnel.
- **Graceful shutdown:** on SIGINT/SIGTERM stop accepting, close tunnels, best-effort
  drain, exit.
- **Racing is the final M1 step**, added once yamux exists: dial QUIC and TCP
  concurrently, take whichever handshakes first, keep upgrading to QUIC in the
  background if TCP won (D-39a). Until then the agent dials QUIC directly.

## 10. Telemetry (ships with M1)

- Metrics (OTEL API + Prometheus exporter, D-58): `ochyros_tunnel_up{transport}`,
  `ochyros_tunnel_reconnects_total{reason}`, `ochyros_transport_fallback_total{from,to}`
  (meaningful once racing exists), `ochyros_tunnel_streams_open`.
- `log/slog` structured logging.
- `/healthz` + `/metrics` on a `:8080` debug listener.

## 11. Testing

- **Unit:** `DialRequest` codec (round-trip, truncated, oversize); backoff/jitter
  (bounds, jitter range); allowlist matching; dev-PKI generation.
- **Integration (in-process):** proxy + agent + echo as goroutines; assert a byte
  round-trips; **parametrized over transports**. Plus a **reconnect** test (kill the
  tunnel → agent redials → new byte succeeds) and, once both transports exist, a
  **racing** test (block UDP → TCP wins → fallback metric ticks).
- **Optional subprocess smoke test:** build the binary; run real `ochyros
  proxy`/`ochyros agent`; `nc` a byte through.
- **Benchmark:** handshake with/without `X25519MLKEM768`, recording the QUIC
  initial-flight/MTU effect.
- Unit tests required and CI-gated, `go test -race` (D-100).

## 12. Within-M1 build order (QUIC-first)

Each step keeps the prior test green.

```
1  scaffold: go.mod · cmd/ochyros (cobra: proxy, agent) · Makefile · CI
2  internal/wire      DialRequest codec + tests
3  internal/tlsutil   dev PKI + test
4  internal/tunnel    interfaces + QUIC transport
5  internal/{agent,proxy}  dial loop · stream handler · client listener · piping
6  integration: QUIC one byte through echo      ← FIRST GREEN: inversion proven
7  keepalive + reconnect supervisor + jittered backoff + reconnect test
8  telemetry: metrics · slog · /healthz · /metrics
9  yamux-over-TCP behind the same Transport + both-transport integration test
10 racing dialer + fallback metric + racing test
11 PQC benchmark + the manual nc demo writeup
```

## 13. Decisions realized

D-01 (relay), D-02 (agents accept no inbound), D-03/D-04 (thin proxy — foundations),
D-21 (QUIC primary), D-22 (single port / ALPN — the `ochyros-tunnel` ALPN),
D-39a (race transports), D-40 (keepalives), D-17/D-21a (hybrid PQC),
D-98/D-99 (monorepo, one binary), D-100 (tests), D-58 (observability).

## 14. Risks & open items

- **QUIC + ML-KEM initial-flight/MTU** — the one measured risk; benchmarked in M1,
  mitigate (packet sizing) only if it actually costs a round trip.
- **quic-go version pin** — pick a current release; note it for the version-skew
  policy.
- **Single-agent routing shortcut** — fine for M1; must not calcify. Multi-agent
  routing is a named M4 concern, not something to hack in here.

## 15. Definition of done

- `go test -race ./...` green, incl. the per-transport integration, reconnect, and
  racing tests, in CI.
- The manual `nc` demo works over QUIC and TCP fallback.
- Telemetry endpoints live; the PQC benchmark recorded.
- No decision gap surfaced that M1 silently resolved.
