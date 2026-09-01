# M1 demo — one byte through the reverse tunnel

This walks a single byte string from a client, through the proxy's client
port, over the tunnel (QUIC, then again over the yamux/TCP fallback), through
the agent, out to a private "upstream" service, and back. It's the milestone
1 demo: the reverse-dial inversion (agent dials OUT to the proxy; the proxy
opens streams *backwards* on that connection) actually running end to end as
a real binary.

## 0. Build and generate throwaway dev certs

    go build -o bin/ochyros ./cmd/ochyros
    ./bin/ochyros gen-dev-certs --out ./dev-certs

`gen-dev-certs` writes `ca.pem`, `proxy.pem`/`proxy-key.pem`, and
`agent.pem`/`agent-key.pem` into the output directory. This is throwaway
material for local development only — not for production (24h-lived leaf
certs, no revocation, no real CA).

## 1. An echo "service" on a private port

Anything that echoes bytes back on 127.0.0.1:9000 works. Plain `nc -l` does
*not* echo on its own (it just prints what it receives to stdout), and BSD
`nc` on macOS exits after one client, so for this demo a ~15-line Go
`net.Listen` + `io.Copy(conn, conn)` loop stood in for the "service":

```go
// echoserver.go — accepts and echoes on the given addr until killed
package main

import ("io"; "net"; "os")

func main() {
    ln, _ := net.Listen("tcp", os.Args[1]) // e.g. 127.0.0.1:9000
    for {
        c, err := ln.Accept()
        if err != nil { return }
        go func() { defer c.Close(); io.Copy(c, c) }()
    }
}
```

    go run echoserver.go 127.0.0.1:9000

## 2. QUIC run (the default transport)

    # proxy: client port 7000, agent tunnel on 8443/udp (QUIC)
    ./bin/ochyros proxy --client-addr 127.0.0.1:7000 \
        --tunnel-addr 127.0.0.1:8443 --upstream 127.0.0.1:9000 \
        --cert-dir ./dev-certs --debug-addr 127.0.0.1:8080 &

    # agent dials OUT to the proxy over QUIC
    ./bin/ochyros agent --proxy 127.0.0.1:8443 \
        --allow 127.0.0.1:9000 --cert-dir ./dev-certs --debug-addr 127.0.0.1:8081 &

    # connect to the proxy's client port; bytes echo back THROUGH the agent
    (printf 'hello\n'; sleep 1) | nc -w 3 127.0.0.1 7000

**Observed output** (actual run, this milestone):

    $ (printf 'hello\n'; sleep 1) | nc -w 3 127.0.0.1 7000
    hello

    $ curl -s 127.0.0.1:8081/metrics | grep ochyros_tunnel_up
    ochyros_tunnel_up{transport="quic"} 1

The `sleep 1` keeps `nc`'s stdin open long enough for the echoed byte to come
back before EOF tears the connection down — macOS's BSD `nc` has no `-q`
flag, so a piped `printf | nc` alone closes the socket the instant stdin
hits EOF, before the reply arrives. This is an `nc` quirk, not a tunnel
issue; a real client (or `nc` on Linux with `-q1`) doesn't need the sleep.

Kill both background processes before the next run:

    kill %1 %2   # or: pkill -f 'bin/ochyros (proxy|agent)'

## 3. Yamux run (the TCP fallback transport)

Same demo, `--transport yamux` on **both** proxy and agent. `--tunnel-addr`
is still a `host:port`, but yamux carries it over plain TCP+TLS instead of
QUIC/UDP:

    ./bin/ochyros proxy --client-addr 127.0.0.1:7001 \
        --tunnel-addr 127.0.0.1:8444 --upstream 127.0.0.1:9000 \
        --cert-dir ./dev-certs --debug-addr 127.0.0.1:8082 --transport yamux &

    ./bin/ochyros agent --proxy 127.0.0.1:8444 \
        --allow 127.0.0.1:9000 --cert-dir ./dev-certs --debug-addr 127.0.0.1:8083 \
        --transport yamux &

    (printf 'hello-yamux\n'; sleep 1) | nc -w 3 127.0.0.1 7001

**Observed output** (actual run, this milestone):

    $ (printf 'hello-yamux\n'; sleep 1) | nc -w 3 127.0.0.1 7001
    hello-yamux

    $ curl -s 127.0.0.1:8083/metrics | grep ochyros_tunnel_up
    ochyros_tunnel_up{transport="yamux"} 1

Both transports round-tripped a byte through the same reverse-dial path;
only the wire underneath (QUIC/UDP vs. yamux/TCP+TLS) changed, exactly as
the `tunnel.Transport` abstraction intends.

## 4. Metrics

    curl 127.0.0.1:8080/metrics | grep ochyros_   # proxy side
    curl 127.0.0.1:8081/metrics | grep ochyros_   # agent side

`ochyros_tunnel_up{transport=...}` flips to `1` once the agent's dial (or
`DialRace` when a TCP transport is also configured) succeeds; the proxy side
tracks `ochyros_tunnel_streams_open` per client connection currently piping
bytes.

## 5. PQC handshake cost

`go test -bench=Handshake -benchmem ./internal/tlsutil/` compares the
hybrid post-quantum key exchange (`X25519MLKEM768`, ochyros's default
`CurvePreferences`) against classical `X25519` alone, both over the same
mTLS dev PKI:

    goos: darwin
    goarch: arm64
    pkg: github.com/zufardhiyaulhaq/ochyros/internal/tlsutil
    cpu: Apple M4
    BenchmarkHandshakeHybridPQC-10      3000    397522 ns/op   114248 B/op   973 allocs/op
    BenchmarkHandshakeClassical-10      4116    296122 ns/op    81279 B/op   960 allocs/op

Hybrid PQC costs roughly **+101µs (~+34%)** and **+33KB (~+40%)** per
handshake versus classical X25519 alone, on this hardware. Both curve sets
complete the TLS 1.3 handshake in a single round trip (`X25519MLKEM768` is a
single-flight hybrid KEM — the client sends both the classical and PQC key
shares in its first flight, and the server responds in kind) — there is no
extra initial-flight round trip from adding PQC, only extra bytes/CPU on
the flights that already exist. QUIC's 1-RTT handshake (its `crypto/tls`
integration follows the same TLS 1.3 flight structure) sees the same
per-handshake cost, not an additional RTT.

## Notes / gotchas hit while running this

- The client TLS config's `ServerName` must be `"proxy"` (the dev leaf's
  CN/DNS name) — the CLI sets this automatically after `LoadClientTLS`.
- Ctrl-C (or `kill`, i.e. SIGTERM) cancels `cmd.Context()` via
  `signal.NotifyContext` in `main.go`; both `proxy` and `agent` shut down
  cleanly (the proxy closes its listeners, the agent's `RunSupervised` loop
  returns `context.Canceled`, which surfaces as a non-zero exit and cobra
  usage — expected shutdown noise, not a tunnel failure).
