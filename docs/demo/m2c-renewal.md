# M2c demo — certificate renewal end to end

This walks M2c — agent certificate **renewal** — through its full lifecycle as
real binaries, building directly on the M2b enrollment demo. An agent that
already holds a host identity uses its **current** cert to authenticate an mTLS
`RenewService.Renew` call, which mints the next-generation cert; the agent
atomically swaps it into place. Each renew advances a monotonic **generation**
counter the auth server keeps per SPIFFE identity (`0 → 1 → 2 …`), and that
counter is the anti-rollback anchor: a stale cert whose generation is *below*
the stored value — a snapshot restore, a restored backup, a replayed old
identity — is refused. The demo proves both halves: two successful renewals
(`0 → 1 → 2`), then a **replay** of the saved generation-0 identity that the
server rejects and logs as `result=replay`.

All output below was captured by actually running the built binary
(`./bin/ochyros`, not `go run`) with stdout and stderr redirected to separate
files so the exact bytes on each stream — and the real exit code — could be
checked, including with `xxd`. As in M2b, `cmd/ochyros/main.go` sets `cobra`'s
`SilenceErrors`/`SilenceUsage` and, on a non-nil error, does a bare
`fmt.Fprintln(os.Stderr, err)` then `os.Exit(1)` — no `"Error: "` prefix, no
`"exit status 1"` trailer (that trailer is something `go run` adds; it does not
come from the binary itself). So the replay transcript below is exactly one
line of stderr, nothing on stdout, and a real nonzero exit code shown
separately.

## 0. Build

    make build

    $ ls -la bin/
    -rwxr-xr-x@ 1 zufardhiyaulhaq staff 22989842 ochctl
    -rwxr-xr-x@ 1 zufardhiyaulhaq staff 28354402 ochyros

## 1. Bootstrap + serve (both listeners)

Everything for this run lives under `/tmp/ochc-*` (outside the repo, deleted at
the end). `auth` brings up two gRPC servers in one process: `--listen` is the
mTLS control plane (M2a) — which as of M2c **also serves `RenewService`** — and
`--join-listen` is the one-way-TLS join listener (M2b).

    ./bin/ochyros auth --trust-domain ochyros.local \
        --ca-dir /tmp/ochc-ca --bootstrap-out /tmp/ochc-boot --data /tmp/ochc.db \
        --listen 127.0.0.1:8444 --join-listen 127.0.0.1:8443 > /tmp/ochc-server.log 2>&1 &
    sleep 2

On first run this mints the CA at `/tmp/ochc-ca` and writes the operator
credential to `/tmp/ochc-boot`:

    $ ls -la /tmp/ochc-boot/
    -rw-r--r--@ admin.crt
    -rw-------@ admin.key
    -rw-r--r--@ ca.crt
    -rw-r--r--@ server.crt
    -rw-------@ server.key

Both listeners are up:

    $ lsof -nP -iTCP:8444 -sTCP:LISTEN
    ochyros 95702 zufardhiyaulhaq  9u  IPv4 ... 127.0.0.1:8444 (LISTEN)

    $ lsof -nP -iTCP:8443 -sTCP:LISTEN
    ochyros 95702 zufardhiyaulhaq 10u  IPv4 ... 127.0.0.1:8443 (LISTEN)

## 2. Mint a single-use join token

    $ ./bin/ochctl --creds /tmp/ochc-boot tokens add --roles host --ttl 1h --uses 1
    token l7v7mrar created (roles=[host] ttl=1h0m0s uses=1)

    Agent join config:
      join-address: 127.0.0.1:8443
      ca-pin:       sha256:7072974e4507ecfcd9ef0202c169b2ded5db001e4302facdc9907ac22ba72617
      token:        l7v7mrar.kuJp1CzZgz_XnBqF5Kvdpcy5-y8ifjwMB16jamKJtmU

## 3. Agent joins — the generation-0 identity

The agent enrolls exactly as in M2b: dials the pinned join listener, sends the
token plus a self-signed CSR, receives a signed **generation-0** host cert, and
persists it to `--identity-dir`. This is the cert we'll renew.

    $ ./bin/ochyros join --join-address 127.0.0.1:8443 --auth-address 127.0.0.1:8444 \
        --ca-pin sha256:7072974e4507ecfcd9ef0202c169b2ded5db001e4302facdc9907ac22ba72617 \
        --token l7v7mrar.kuJp1CzZgz_XnBqF5Kvdpcy5-y8ifjwMB16jamKJtmU \
        --host-id demo-node-1 --identity-dir /tmp/ochc-id
    enrolled: identity written to /tmp/ochc-id
    mTLS proof: authenticated ResourceService call succeeded

    $ echo "exit=$?"
    exit=0
    # stderr: (empty)

    $ ls -la /tmp/ochc-id/
    -rw-r--r--@ ca.crt
    -rw-r--r--@ tls.crt
    -rw-------@ tls.key

**Server log (captured live):**

    join method=token host_id="demo-node-1" token_id="l7v7mrar" spiffe=spiffe://ochyros.local/host/demo-node-1 result=ok

Now **save a copy of this generation-0 identity** aside — this is the "stale
cert" (snapshot / old backup) we replay at the end, once the on-disk identity
has moved on:

    $ cp -r /tmp/ochc-id /tmp/ochc-id-gen0

## 4. Renew: generation 0 → 1

`ochyros renew` loads the current identity, dials the **mTLS** control plane
with it (so the renewal call is itself authenticated by the very cert being
rotated), sends a fresh CSR, receives the next-generation cert, and atomically
swaps it in.

    $ ./bin/ochyros renew --identity-dir /tmp/ochc-id --auth-address 127.0.0.1:8444
    renewed: generation 0 → 1

    $ echo "exit=$?"
    exit=0
    # stderr: (empty)

## 5. Renew again: generation 1 → 2

A second renew advances the counter once more. That this call **succeeds** is
itself the proof that the freshly-issued generation-1 cert authenticates on the
mTLS listener — a renew is an authenticated `RenewService.Renew` call, so a
successful `1 → 2` renewal means the generation-1 identity was accepted by mTLS.
The on-disk identity at `/tmp/ochc-id` is now at generation 2.

    $ ./bin/ochyros renew --identity-dir /tmp/ochc-id --auth-address 127.0.0.1:8444
    renewed: generation 1 → 2

    $ echo "exit=$?"
    exit=0
    # stderr: (empty)

**Server log after both renewals (captured live):**

    renew result=ok sid="spiffe://ochyros.local/host/demo-node-1" gen=1
    renew result=ok sid="spiffe://ochyros.local/host/demo-node-1" gen=2

## 6. Replay — the saved generation-0 identity is rejected

Here is the anti-rollback guarantee. `/tmp/ochc-id-gen0` still holds the
original generation-0 cert (presented generation `0`), but the server's stored
generation for this SPIFFE identity is now `2`. Renewing with that stale cert
asks the server to go *backwards* — it refuses.

    $ ./bin/ochyros renew --identity-dir /tmp/ochc-id-gen0 --auth-address 127.0.0.1:8444 ; echo "exit=$?"

**stdout:** (empty)

**stderr (exact, single line — no `"Error: "` prefix, no `"exit status 1"`
trailer, confirmed byte-for-byte with `xxd`):**

    rpc error: code = PermissionDenied desc = generation not accepted; re-join to recover

**exit code:**

    exit=1

The word **"replay" never appears in the client's error** — the client is told
only the generic, oracle-free `generation not accepted; re-join to recover`,
byte-identical to every other generation-rejection reason (anomaly, no
identity), so a stale caller cannot read the trailer to learn *which* check
tripped. The `result=replay` classification lives **only in the auth server's
log**, as an operator alarm:

**Server log (captured live):**

    renew result=replay sid="spiffe://ochyros.local/host/demo-node-1" presented=0 — likely snapshot restore; re-join to recover

(The dash there is a real em-dash `—`, U+2014, confirmed with `xxd` as bytes
`e2 80 94`.) `presented=0` is the generation carried by the replayed cert; the
server compares it against the stored `2` and rejects. Nothing was minted, and
the stale copy on disk is left untouched — the operator's remedy is exactly
what the message says: **re-join to recover**.

The full server log for the whole run, in order:

    join method=token host_id="demo-node-1" token_id="l7v7mrar" spiffe=spiffe://ochyros.local/host/demo-node-1 result=ok
    renew result=ok sid="spiffe://ochyros.local/host/demo-node-1" gen=1
    renew result=ok sid="spiffe://ochyros.local/host/demo-node-1" gen=2
    renew result=replay sid="spiffe://ochyros.local/host/demo-node-1" presented=0 — likely snapshot restore; re-join to recover

## 7. Shutdown + cleanup

    pkill -f 'bin/ochyros auth'
    rm -rf /tmp/ochc-ca /tmp/ochc-boot /tmp/ochc-id /tmp/ochc-id-gen0 /tmp/ochc.db /tmp/ochc-server.log

No `/tmp/ochc-*` artifacts or listening ports are left behind once this
completes — verified after this run with `lsof -nP -iTCP:8443 -sTCP:LISTEN` and
`lsof -nP -iTCP:8444 -sTCP:LISTEN` (both empty) and `ls /tmp | grep ochc-` (no
matches).

## Notes / gotchas hit while running this

- **The renew call authenticates with the cert it is rotating.** `ochyros
  renew` dials the mTLS control plane (`:8444`) with the *current* identity and
  calls `RenewService.Renew`; the server derives the caller's SPIFFE identity
  and current generation from the verified client cert, not from anything in
  the request body. So a successful `1 → 2` renewal is simultaneously the proof
  that the generation-1 cert authenticates — there's no separate "prove the new
  cert works" step needed for that generation.
- **The client message is oracle-free; only the server log says "replay."** A
  generation that's below the stored value (replay/snapshot restore) and other
  generation faults (anomaly, no stored identity) all return the *identical*
  `PermissionDenied: generation not accepted; re-join to recover` to the
  client. The distinguishing `result=replay ... — likely snapshot restore`
  line is written server-side only (`internal/auth/renew.go`), as an operator
  alarm. Don't expect the word "replay" on the agent's stderr; it isn't there
  by design.
- **`go run` would lie about the exit trailer.** As in M2b, the replay
  transcript is exactly one line of stderr and a separate `exit=1`; run via the
  built binary, not `go run` (which appends its own `exit status 1`). The bytes
  were checked with `xxd` — the stderr line ends in a single `\n` with no
  trailer, and the server-log em-dash is a genuine U+2014.
- **The integration test drives the identical code paths.**
  `internal/auth/renew_integration_test.go`'s `TestRenewEndToEnd` bootstraps the
  CA, stands up both listeners, enrolls, renews `0 → 1 → 2`, asserts the
  generation-2 identity still authenticates a `ResourceService.List`, then
  asserts a replayed generation-1 identity's `Renew` is
  `codes.PermissionDenied` — the same sequence demoed here as binaries, run
  under `-race`.
- `CGO_ENABLED=0 go build ./...` succeeds — same pure-Go sqlite backend path as
  M2a/M2b.
