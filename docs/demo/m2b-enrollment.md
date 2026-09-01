# M2b demo — agent enrollment end to end

This walks M2b — agent enrollment — through its full lifecycle as real
binaries: `ochyros auth` serves both the mTLS control plane (`:8444`, from
M2a) and a second, one-way-TLS **join listener** (`:8443`); `ochctl tokens
add` mints a single-use join token and prints the CA pin the agent needs;
`ochyros join` enrolls a brand-new agent using **only** `{join-address,
ca-pin, token, host-id}` — no pre-shared cert, no prior trust — persists the
issued identity to disk, and then proves that identity by making an
authenticated `ResourceService.List` call over the mTLS listener. Then two
negatives: the single-use token is refused on replay, and a wrong CA pin
makes the agent refuse to join at all.

All output below was captured by actually running the built binary
(`./bin/ochyros`, not `go run`) with stdout and stderr redirected to
separate files so the exact bytes on each stream — and the real exit code —
could be checked, including with `xxd` to confirm no invisible characters.
`cmd/ochyros/main.go` sets `cobra`'s `SilenceErrors`/`SilenceUsage` and, on a
non-nil error, does a bare `fmt.Fprintln(os.Stderr, err)` followed by
`os.Exit(1)` — no `"Error: "` prefix, no `"exit status 1"` trailer (that
trailer is something `go run` adds; it does not come from the binary
itself). So the negative-path transcripts below are exactly one line of
stderr, nothing on stdout, and a real nonzero exit code shown separately.

## 0. Build

    make build

    $ ls -la bin/
    -rwxr-xr-x@ 1 zufardhiyaulhaq staff 22986706 ochctl
    -rwxr-xr-x@ 1 zufardhiyaulhaq staff 28296658 ochyros

## 1. Bootstrap + serve (both listeners)

Everything for this run lives under `/tmp/ochb-*` (outside the repo, deleted
at the end). `ochyros.local` is a valid trust domain (lowercase, DNS-format,
contains a dot). `auth` now brings up **two** gRPC servers on one process:
`--listen` is the mTLS control plane (M2a), `--join-listen` is the
one-way-TLS join listener M2b adds — presenting a server cert but requiring
no client cert, since the caller is authenticated by the single-use join
token in the request instead.

    ./bin/ochyros auth --trust-domain ochyros.local \
        --ca-dir /tmp/ochb-ca --bootstrap-out /tmp/ochb-boot --data /tmp/ochb.db \
        --listen 127.0.0.1:8444 --join-listen 127.0.0.1:8443 &
    sleep 1

On first run this mints the CA at `/tmp/ochb-ca` and writes the operator
credential to `/tmp/ochb-boot`, exactly as in M2a:

    $ ls -la /tmp/ochb-boot/
    -rw-r--r--@ admin.crt
    -rw-------@ admin.key
    -rw-r--r--@ ca.crt
    -rw-r--r--@ server.crt
    -rw-------@ server.key

Both listeners are up:

    $ lsof -nP -iTCP:8444 -sTCP:LISTEN
    COMMAND   PID            USER   FD   TYPE   ... NAME
    ochyros 71723 zufardhiyaulhaq    9u  IPv4    ... 127.0.0.1:8444 (LISTEN)

    $ lsof -nP -iTCP:8443 -sTCP:LISTEN
    COMMAND   PID            USER   FD   TYPE   ... NAME
    ochyros 71723 zufardhiyaulhaq   10u  IPv4    ... 127.0.0.1:8443 (LISTEN)

## 2. Mint a single-use join token

`ochctl tokens add` (over the existing M2a mTLS admin connection) applies the
token resource and then prints everything an operator hands to a new agent:
the join address, the CA pin, and the token itself. The pin is a public
value — `sha256:` + hex of the CA root's `RawSubjectPublicKeyInfo` — safe to
paste into chat, a ticket, or a provisioning script; it's the token that's
the secret.

    $ ./bin/ochctl --creds /tmp/ochb-boot tokens add --roles host --ttl 1h --uses 1
    token arvhokoi created (roles=[host] ttl=1h0m0s uses=1)

    Agent join config:
      join-address: 127.0.0.1:8443
      ca-pin:       sha256:54852bd2fb27785bd1bbd621d017cee224c328a176b9613f9367a80df8d14f76
      token:        arvhokoi.LpDUI8klOBl3BtHjrhEQPP-rb7Bfu7F52Cf1gNh1gRk

## 3. Agent joins — enroll, persist, prove

The agent has never talked to this control plane before. It dials the join
listener over TLS, verifying the server **only** by checking the presented
chain against the pinned CA hash (no prior trust store, no client cert of
its own yet), sends the token plus a self-signed CSR as proof of possession,
receives back a signed host cert, and writes it to `--identity-dir`. `join`
then immediately re-dials the mTLS listener (`:8444`) **with that new
identity** and makes a real `ResourceService.List` call — the acceptance
proof that the issued cert actually authenticates.

    $ ./bin/ochyros join --join-address 127.0.0.1:8443 --auth-address 127.0.0.1:8444 \
        --ca-pin sha256:54852bd2fb27785bd1bbd621d017cee224c328a176b9613f9367a80df8d14f76 \
        --token arvhokoi.LpDUI8klOBl3BtHjrhEQPP-rb7Bfu7F52Cf1gNh1gRk \
        --host-id demo-node-1 --identity-dir /tmp/ochb-id
    enrolled: identity written to /tmp/ochb-id
    mTLS proof: authenticated ResourceService call succeeded

Exit code and stream capture, confirmed separately:

    $ echo "exit=$?"
    exit=0
    # stderr: (empty)

    $ ls -la /tmp/ochb-id/
    -rw-r--r--@ ca.crt
    -rw-r--r--@ tls.crt
    -rw-------@ tls.key

**Server log (captured live):**

    join method=token host_id="demo-node-1" spiffe=spiffe://ochyros.local/host/demo-node-1 result=ok

The identity persisted at `/tmp/ochb-id` is the SPIFFE identity
`spiffe://ochyros.local/host/demo-node-1` — a real host cert this agent can
reuse on every future start (`EnsureIdentity` loads it straight off disk
instead of re-joining once `tls.crt` exists).

## 4. Negative 1 — the single-use token is spent

The token minted in step 2 had `--uses 1`, and `demo-node-1`'s join consumed
it. A second agent (fresh identity dir, so it can't just load a cached cert)
trying to join with the **same** token is refused, and nothing is written:

    $ ./bin/ochyros join --join-address 127.0.0.1:8443 --auth-address 127.0.0.1:8444 \
        --ca-pin sha256:54852bd2fb27785bd1bbd621d017cee224c328a176b9613f9367a80df8d14f76 \
        --token arvhokoi.LpDUI8klOBl3BtHjrhEQPP-rb7Bfu7F52Cf1gNh1gRk \
        --host-id demo-node-2 --identity-dir /tmp/ochb-id2 ; echo "exit=$?"

**stdout:** (empty)

**stderr (exact, single line — no `"Error: "` prefix, no `"exit status 1"`
trailer):**

    rpc error: code = PermissionDenied desc = join denied

**exit code:**

    exit=1

    $ ls -la /tmp/ochb-id2/
    ls: /tmp/ochb-id2/: No such file or directory

**Server log (captured live):**

    join method=token host_id="demo-node-2" result=denied reason=token

Note the error is the same generic `PermissionDenied: join denied` regardless
of *why* the token failed (spent, expired, malformed, wrong secret) — no
oracle for an attacker to distinguish "wrong secret" from "already used."

## 5. Negative 2 — a wrong CA pin refuses the join outright

A fresh token (`nyqyr3i7`) with the **correct** pin swapped for a bogus one.
The agent never even reaches the point of sending its token or CSR — the
join fails during the TLS handshake itself, client-side, because the
server's presented chain doesn't contain a cert matching the pinned hash:

    $ ./bin/ochctl --creds /tmp/ochb-boot tokens add --roles host --ttl 1h --uses 1
    token nyqyr3i7 created (roles=[host] ttl=1h0m0s uses=1)

    Agent join config:
      join-address: 127.0.0.1:8443
      ca-pin:       sha256:54852bd2fb27785bd1bbd621d017cee224c328a176b9613f9367a80df8d14f76
      token:        nyqyr3i7.8PihJRlyE5Zw86Nz5-6dQSeIFAxieJ33uNV7LIO8NVA

    $ ./bin/ochyros join --join-address 127.0.0.1:8443 --auth-address 127.0.0.1:8444 \
        --ca-pin sha256:deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef \
        --token nyqyr3i7.8PihJRlyE5Zw86Nz5-6dQSeIFAxieJ33uNV7LIO8NVA \
        --host-id demo-node-3 --identity-dir /tmp/ochb-id3 ; echo "exit=$?"

**stdout:** (empty)

**stderr (exact, single line — the dash is a real em-dash `—`, U+2014, as
the code prints it, confirmed byte-for-byte with `xxd`):**

    rpc error: code = Unavailable desc = connection error: desc = "transport: authentication handshake failed: enroll: no pinned CA in presented chain — refusing to join"

**exit code:**

    exit=1

    $ ls -la /tmp/ochb-id3/
    ls: /tmp/ochb-id3/: No such file or directory

**Server log:** nothing new was appended — the request never reached the
`Join` RPC handler at all, confirming the refusal really happens client-side
during the handshake, not as a server-side rejection.

As proof the wrong-pin attempt never touched the token (a handshake failure
burns nothing), `nyqyr3i7` still shows its full remaining use afterward:

    $ ./bin/ochctl --creds /tmp/ochb-boot tokens ls
    nyqyr3i7	roles=[host]	expires=2026-09-01T14:56:06Z	uses=1

## 6. Shutdown + cleanup

    pkill -f 'bin/ochyros auth'
    rm -rf /tmp/ochb-ca /tmp/ochb-boot /tmp/ochb-id /tmp/ochb-id2 /tmp/ochb-id3 /tmp/ochb.db /tmp/ochb-server.log

No `/tmp/ochb-*` artifacts or listening ports are left behind once this
completes — verified after this run with `lsof -nP -iTCP:8443 -sTCP:LISTEN`
and `lsof -nP -iTCP:8444 -sTCP:LISTEN` (both empty) and `ls /tmp | grep
ochb-` (no matches).

## Notes / gotchas hit while running this

- The join listener (`join.ServerTLS`) presents **leaf + intermediate +
  root** in its chain, not just the leaf — that's what lets an agent pin the
  *root* cert and still have `verifyPinned` find it "in the presented
  chain." Pinning only works because the extra certs are there; a client
  that already trusts the root the normal way simply ignores them.
- The two negatives fail at genuinely different layers: a spent/invalid
  token fails inside the `Join` RPC (`PermissionDenied`, logged
  server-side); a wrong CA pin fails during the TLS handshake itself, before
  any RPC is even attempted (`Unavailable`, nothing logged server-side). The
  demo output above shows both signatures for real, not just asserts them.
- `ochyros`'s root command sets `SilenceErrors`/`SilenceUsage` (see
  `cmd/ochyros/main.go`) and on error just does
  `fmt.Fprintln(os.Stderr, err)` then `os.Exit(1)` — there is no `"Error:
  "` prefix and no `"exit status 1"` trailer on the binary's own output;
  that trailer only appears if you invoke it via `go run` (which wraps a
  nonzero exit in its own message). The transcripts above were captured
  against the built binary with stdout/stderr redirected to separate files
  and inspected with `xxd`, specifically to avoid that mistake.
- `ochyros join` folds enrollment and the mTLS proof into one command:
  `EnsureIdentity` (join + persist), then a second dial to `--auth-address`
  with the freshly-minted cert. `internal/join/integration_test.go`'s
  `TestEnrollEndToEnd` exercises the identical sequence — bootstrap, mint
  token, stand up both listeners, join, assert the identity is persisted,
  make the authenticated `ResourceService.List` call, then both negatives —
  as a Go test against the same server/client code paths driven here as
  binaries.
- `CGO_ENABLED=0 go build ./...` succeeds — same pure-Go sqlite backend path
  as M2a.
