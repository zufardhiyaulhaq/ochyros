# 25 — Control Plane & Storage

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: Postgres is the source of truth. The **watch stream** is a
> **revision log consumed through a resume cursor**: the control plane tails the
> database (`LISTEN/NOTIFY` as a wake-up *hint*, polling as the always-works
> fallback) and streams ordered deltas to agents over gRPC. Delivery is
> **snapshot-then-stream with no gap**; a reconnecting agent resumes from its last
> revision. Singleton tasks are serialized by `Lease` leader election
> ([20](20-kubernetes-deployment.md)).

## Why this doc exists

The phrase "on the watch stream" appears in nearly every other document — roles
and policy ([06](06-authorization.md)), locks ([06](06-authorization.md)), the CA
trust bundle ([05](05-credential-lifecycle.md)), proxy membership and agent
inventory ([09](09-proxy-topology.md)) — but the mechanism was never designed.
It is the push backbone of the system, and its worst failure is silent: if a
**lock** meant to terminate a compromised session is dropped in transit, nothing
errors — the session simply lives on. That single failure mode is why this is
worth designing deliberately rather than discovering during an incident.

## The database is not the fan-out

The scary mental image is 10,000 agents each holding a `LISTEN` on Postgres. That
is **not** the architecture. There are two layers, and the database is only in the
first:

```
  Postgres ──watch──▶ control plane (≈3 replicas) ──gRPC stream──▶ 10k agents
           ▲                                        ▲
   only ~3 readers here                   the fan-out is HERE, and it is
   → LISTEN/NOTIFY or even                gRPC-from-memory, not a DB feature
   a 1s poll is trivial load
```

**Agents never touch the database.** They stream from the control plane over the
existing tunnel / `ochyros-api` channel ([02](02-transport-and-multiplexing.md)).
So the database's watch primitive only ever serves the handful of control-plane
replicas. The hard part is therefore not the DB mechanism — it is the
**revision-cursor semantics** that keep an agent consistent when it reconnects to
a *different* replica. That work is identical whatever store sits underneath.

## What flows on the watch stream

| Resource | Consumer | Latency requirement |
|---|---|---|
| **Locks** | Agents | **Seconds** — must terminate live sessions ([06](06-authorization.md)) |
| Role / policy definitions | Agents, proxies | Seconds; agents serve from cache meanwhile |
| CA trust bundle | Agents, clients | Minutes ([05](05-credential-lifecycle.md)) |
| Proxy membership | Agents | Seconds ([09](09-proxy-topology.md)) |
| Agent inventory | Proxies | Seconds |

Locks set the latency bar. Everything else tolerates the same path comfortably.

## The revision log

Every mutation to a watched resource gets a **monotonic revision** (a Postgres
`BIGINT` sequence) and appends a row to an append-only change log. The current
state lives in normal tables; the log carries the ordered stream of changes.

```sql
-- monotonic across ALL watched resources, so ordering is global
CREATE SEQUENCE watch_revision;

CREATE TABLE changes (
    revision   BIGINT PRIMARY KEY DEFAULT nextval('watch_revision'),
    resource   TEXT NOT NULL,          -- 'role' | 'lock' | 'ca_bundle' | 'member' | 'inventory'
    key        TEXT NOT NULL,          -- resource identity
    value      JSONB,                  -- new value; NULL = tombstone (deletion)
    committed  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ON changes (revision);
```

A write and its change-log row happen in **one transaction** — the transactional
outbox pattern. There is no window in which the state changed but the log did not.

## Delivery: snapshot, then stream, no gap

A fresh consumer needs the full current state *and* then every change after it,
with nothing lost in between. Take both from the **same transaction**:

```go
func (s *Store) Watch(ctx context.Context, prefix string, since int64) (*Snapshot, <-chan Change, error) {
    tx, _ := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
    var snap *Snapshot
    var at int64
    if since == 0 {
        snap = readCurrentState(tx, prefix)          // full state …
        at   = maxRevision(tx)                        // … as of THIS revision
    } else {
        at = since                                    // resume: no snapshot needed
    }
    tx.Commit()
    ch := s.streamChangesAfter(ctx, prefix, at)      // revision > at, in order
    return snap, ch, nil
}
```

Because the snapshot's revision and the stream's starting point come from one
consistent read, a change can never slip between them.

## Resume after a disconnect

This is the property naive `LISTEN/NOTIFY` lacks, and the reason locks are
reliable here. An agent whose stream drops for 30s reconnects and says *"I am at
revision N"*; the control plane streams `N+1…`. No snapshot, no gap, no missed
lock.

```
agent cache at revision 4187
   │  (watch stream drops — network blip)
   ▼
reconnect → Watch(since = 4187)
   ▼
control plane streams 4188, 4189, …   ← including the lock committed at 4188
```

## `LISTEN/NOTIFY` is a hint, never the mechanism

The control-plane replicas keep their in-memory cache fresh from Postgres. They
learn "there is something new past your cursor" via `LISTEN/NOTIFY` — but the
notification carries **only the new revision number**, not the payload:

```sql
-- trigger on `changes`: NOTIFY watch, '<revision>'
```

This sidesteps both of `LISTEN/NOTIFY`'s failure modes: the 8 KB payload cap
(we send an integer) and the drop-if-no-listener problem (a missed NOTIFY is
harmless — the **cursor is the truth**, and the next NOTIFY or a periodic poll
advances the replica anyway).

| Approach | Verdict |
|---|---|
| Pure `LISTEN/NOTIFY` as delivery | ❌ Drops across disconnects → **misses locks**. Never do this. |
| Pure polling | ⚠️ Reliable but adds latency; fine as the fallback, not ideal alone |
| **NOTIFY hint + cursor'd log (chosen)** | ✅ Low latency *and* replay-safe |

**Polling must always be supported**, because the standalone `--demo` backend is
SQLite ([D-43](../DECISIONS.md)), which has no `NOTIFY`. A replica with no
notification primitive polls `SELECT max(revision)` on a short interval. That
`LISTEN/NOTIFY` is only an optimization is what keeps the design portable across
backends.

## Ordering

The single global sequence means changes apply in **commit order** everywhere. A
lock committed at revision 4188 and a role edit at 4189 are applied in that order
by every consumer — no reordering, no "did the lock or the grant win?" ambiguity.

## Compaction

The change log grows without bound, so it must be trimmed. Keep the current-state
tables as the durable snapshot and delete change rows below the **slowest
connected cursor**, or below a fixed window (say, 24h), whichever is more
conservative.

A consumer that has fallen further behind than the retained window cannot be
served a contiguous stream. It receives a **`revision too old`** signal and
re-snapshots — the same pattern as etcd compaction and Kubernetes'
`resourceVersion` "too old" error. Log-compaction is a singleton task (below).

## Cache, staleness, and outage behavior

Agents apply deltas into an in-memory cache and track the highest revision
applied. This is where the availability decisions ([D-13](../DECISIONS.md),
[D-33](../DECISIONS.md)) become concrete:

| Situation | Behavior |
|---|---|
| Control plane reachable | Cache fresh; normal operation |
| Control plane unreachable, cache < `max_staleness` | **Serve from cache**, emit a warning ([06](06-authorization.md)) |
| Control plane unreachable, cache > `max_staleness` | Governed by `lock_mode` — `strict` refuses, `best_effort` serves |
| Never connected (cold start) | **Fail closed** — refuse all connections |
| Database down | Control plane serves reads from cache/replicas; **writes rejected**; the watch stalls; agent caches age and the metric alarms — but existing sessions and cached policy keep working |
| Reconnect lands on a *different* replica | Seamless — the revision cursor makes every replica interchangeable |

The revision applied by each consumer feeds the existing observability
([17](17-observability.md)): `policy_cache_age_seconds` and
`watch_stream_lag_seconds` are how a *silently dead* watch becomes visible before
it matters. Alert well below `max_staleness`.

## Leader election — the singleton tasks

Most control-plane work runs on every replica. A few operations must run in
exactly one place at a time, serialized by `coordination.k8s.io/Lease`
([20](20-kubernetes-deployment.md), [D-74](../DECISIONS.md)):

```
CA rotation phase advancement        [05]  — must be strictly ordered
expired-lock garbage collection      [06]
session recording finalization       [10]
SCIM reconciliation                  [19]
change-log compaction                this doc
```

Outside Kubernetes, the same election runs on a Postgres advisory lock rather
than a Lease — one code path, two lock providers, behind the same interface.

## Backend interface impact

The `Backend.Watch` signature ([13](13-extensibility.md)) gains the resume
cursor:

```go
Watch(ctx context.Context, prefix string, sinceRevision int64) (*Snapshot, <-chan Change, error)
```

Each backend implements it with its native primitive; the cursor semantics are
the portable contract on top:

| Backend | Revision source | Notify primitive | Notes |
|---|---|---|---|
| **Postgres** (default) | `BIGINT` sequence | `LISTEN/NOTIFY` + poll | This document |
| etcd | Native `mod_revision` | Native watch | Thinner — resume and compaction are built in. Audit still needs SQL. |
| DynamoDB | Stream sequence number | DynamoDB Streams | Managed-AWS deployments |
| SQLite | `rowid` / sequence | **Poll only** | Standalone / `--demo` |

> **Why not etcd as the default, given its watch is native?** Because audit and
> compliance need *queries* ([22](22-compliance.md)) that a key-value store cannot
> serve, and etcd's size limits (~8 GB total, ~1.5 MB per value) make it a dead
> end for anything that grows. Audit therefore lives in Postgres regardless — and
> once Postgres is required, adding etcd means operating a **third** store
> (Postgres + object storage + etcd). The watch fan-out isn't on the database
> anyway (see above), so etcd would solve a problem we do not have. It stays a
> first-class *backend*, never the default. ([D-43a](../DECISIONS.md).)

## Backup & restore

The operational half that [20](20-kubernetes-deployment.md) left for the non-k8s
path.

| Asset | Strategy |
|---|---|
| **Postgres** | Managed PITR (RDS / Cloud SQL) preferred; `pg_dump` + WAL archiving for standalone |
| **Object storage** (recordings) | Bucket versioning + object lock ([10](10-audit-and-recording.md)) |
| **CA keys** | Per custody tier ([03](03-identity-and-pki.md)) — the root's backup ceremony is decided at key-generation time ([D-81](../DECISIONS.md)) |

> **Restore resets revisions — plan for it.** Restoring Postgres to an earlier
> point rewinds the `watch_revision` sequence, so agents holding a *higher*
> revision than the restored maximum would never see another update (nothing is
> `> N`). On restore, stamp a new **store epoch**; a consumer that sees a changed
> epoch discards its cursor and re-snapshots — the same recovery path as
> `revision too old`. Without this, a restore silently freezes every agent's
> policy at the moment of the backup.

## Open questions

- Do we expose the store epoch as an explicit field on every `Change`, or derive
  it from a control-plane restart identifier?
- Is a single global revision sequence a write-throughput bottleneck at very high
  churn, or do we shard the log per resource kind and merge on read?
- Should proxies consume the same watch API as agents, or a narrower membership-
  only feed?
- How aggressively do we compact — a fixed 24h window, or track the true slowest
  cursor and risk one stuck agent pinning the log?
- Does the Postgres advisory-lock election need fencing tokens to be safe against
  a paused leader, or is the Lease model's `RenewDeadline` sufficient parity?
