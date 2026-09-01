# M2a demo — control plane end to end

This walks the M2a control plane through its full lifecycle as real binaries:
`ochyros auth` self-bootstraps a CA and an operator credential, serves
`ResourceService`/`WatchService` over mutual TLS on a real TCP listener, and
`ochctl` drives it — apply, get, list, a live watch event, and a `--since`
resume that proves a change made while nobody was watching still arrives,
gap-free, once a watcher resumes past it.

## 0. Build

    make build

    $ ls -la bin/
    -rwxr-xr-x@ 1 zufardhiyaulhaq staff 16962866 ochctl
    -rwxr-xr-x@ 1 zufardhiyaulhaq staff 28111602 ochyros

## 1. Bootstrap + serve

Everything for this run lives under `/tmp/och-*` (outside the repo, deleted
at the end). `ochyros.local` is a valid trust domain — lowercase, DNS-format,
contains a dot — and is **immutable once bootstrapped**: `RunBootstrap` opens
(or creates) the CA keyed to the trust domain passed on the first run and
never re-mints the admin/server certs on subsequent runs, so changing
`--trust-domain` against an existing `--ca-dir` will not retroactively
"rename" the domain of certs already minted.

    ./bin/ochyros auth --trust-domain ochyros.local \
        --ca-dir /tmp/och-ca --bootstrap-out /tmp/och-boot \
        --data /tmp/och.db --listen 127.0.0.1:8444 &

On first run this mints the CA at `/tmp/och-ca` and writes the operator
credential to `/tmp/och-boot`:

    $ ls -la /tmp/och-boot/
    -rw-r--r--@ admin.crt     # operator's mTLS client cert (spiffe://ochyros.local/user/admin)
    -rw-------@ admin.key     # operator's private key (0600)
    -rw-r--r--@ ca.crt        # trust bundle ochctl verifies the server against
    -rw-r--r--@ server.crt    # auth server's host cert (DNS SAN "localhost")
    -rw-------@ server.key

`admin.crt` + `admin.key` + `ca.crt` in the bootstrap directory **are** the
operator credential — `ochctl --creds <dir>` just points at this directory
(`admin.crt`/`admin.key` for its client cert, `ca.crt` as the trusted root)
to authenticate as that admin identity over mTLS.

    $ lsof -nP -iTCP:8444 -sTCP:LISTEN
    COMMAND   PID  ... TYPE DEVICE SIZE/OFF NODE NAME
    ochyros 95312  ... IPv4    ...      0t0      TCP 127.0.0.1:8444 (LISTEN)

## 2. Apply / get / list

    $ ./bin/ochctl --creds /tmp/och-boot apply role dev '{"env":"prod"}'
    applied role/dev revision=1

    $ ./bin/ochctl --creds /tmp/och-boot get role dev
    role/dev revision=1 spec={"env":"prod"}

    $ ./bin/ochctl --creds /tmp/och-boot list role
    role/dev revision=1

All three are real gRPC calls over the mTLS connection `ochctl` dials with
the admin cert from `/tmp/och-boot`, `ServerName "localhost"` (the server's
DNS SAN), TLS 1.3, and the hybrid PQC curve `X25519MLKEM768`.

## 3. A live watch event

Start a watcher, then apply a change from another shell — the running watch
prints the event as soon as it commits:

    ./bin/ochctl --creds /tmp/och-boot watch role &

    $ ./bin/ochctl --creds /tmp/och-boot apply role dev '{"env":"staging"}'
    applied role/dev revision=2

**Watch output (captured live):**

    rev=2 role/dev deleted=false spec={"env":"staging"}

## 4. `--since` resume: gap-free after a drop

The watch above was stopped (simulating a client disconnect). A change is
then applied **while nobody is watching** — this is "the gap":

    $ ./bin/ochctl --creds /tmp/och-boot apply role dev '{"env":"canary"}'   # note the revision
    applied role/dev revision=3

    # no watcher running here — the next apply happens in the gap
    $ ./bin/ochctl --creds /tmp/och-boot apply role dev '{"env":"prod-v2"}'
    applied role/dev revision=4

A new watch resuming from `--since 3` (the last revision the dropped watcher
had seen) must still deliver revision 4 — the change that happened during the
gap — without the caller having to do anything else:

    ./bin/ochctl --creds /tmp/och-boot watch role --since 3 &

**Watch output (captured live, delivered immediately on connect — no new
apply needed to trigger it):**

    rev=4 role/dev deleted=false spec={"env":"prod-v2"}

This is the resume path `internal/backend/watch.go`'s `Watch` implements:
resuming with a non-zero `since` skips the snapshot and starts the cursor at
`since`, then self-wakes once subscribed so any backlog (`changesAfter`
between `since` and "now") drains immediately, even if no further live
change ever arrives. `internal/auth/integration_test.go`'s
`TestControlPlaneEndToEnd` exercises exactly this sequence — apply, get,
watch a live change, drop the stream, mutate during the gap, resume
`since=firstRev`, and assert the missed change is what arrives — as a
Go test against the same server/client code paths driven here as binaries.

## 5. Shutdown + cleanup

    kill %1                                    # or: pkill -f 'bin/ochyros auth'
    rm -rf /tmp/och-ca /tmp/och-boot /tmp/och.db

No `/tmp/och-*` artifacts or listening port are left behind once this
completes — verified after this run with `lsof -nP -iTCP:8444` (empty) and
`ls /tmp | grep och-` (no matches).

## Notes / gotchas hit while running this

- `watchSvc.Watch` (in `internal/auth/server.go`) only streams the *live*
  channel `Backend.Watch` returns — it does not replay the initial snapshot
  slice as `WatchEvent`s. So a `since=0` watch only sees resources that
  change **after** the watch call starts; anything already committed before
  that is visible via `get`/`list`, not via the watch stream. The
  integration test's watch is opened *before* its first `apply` for exactly
  this reason.
- `ochyros auth`'s `--trust-domain` flag is required and, per `RunBootstrap`,
  effectively write-once against a given `--ca-dir`/`--bootstrap-out` pair —
  re-running with a different trust domain against the same directories does
  not remint the CA or credentials.
- `CGO_ENABLED=0 go build ./...` succeeds — the sqlite backend used here is
  the pure-Go build tag path, not `mattn/go-sqlite3`/cgo.
