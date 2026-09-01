# 21 — Moderated Sessions

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: Build it. A session subject to `require_session_join` **does not
> start** until a qualifying moderator is present, and terminates or pauses if
> they leave. The agent owns this gate, like every other access decision.

## What it is

Two or more people in one session:

| Mode | Sees output | Can type | Can terminate | Satisfies a requirement |
|---|---|---|---|---|
| **operator** | ✅ | ✅ | ✅ (own session) | — (this is the subject) |
| **moderator** | ✅ | ✅ | ✅ | ✅ **Yes** |
| **peer** | ✅ | ✅ | ❌ | ❌ |
| **observer** | ✅ | ❌ | ❌ | ❌ |

The point is **dual authorization for the riskiest actions**: JIT
([14](14-identity-mapping-and-jit.md)) decides *whether* you get in; moderation
means someone watches while you are there. They compose — a `prod-admin` access
request that is also moderated is a genuinely strong control.

## Policy

Two halves. The **target** role declares what it requires:

```yaml
kind: role
metadata: { name: prod-admin }
spec:
  options:
    require_session_join:
      - name: "prod requires an SRE present"
        roles: ['sre']                 # structured match, not an expression — [D-30]
        kinds: ['ssh', 'k8s']
        count: 1
        modes: ['moderator']
        on_leave: terminate            # terminate | pause
```

The **moderator's** role declares what they may join:

```yaml
kind: role
metadata: { name: sre }
spec:
  allow:
    join_sessions:
      - name: "SRE may moderate production"
        roles: ['prod-admin']
        kinds: ['ssh', 'k8s', 'db']
        modes: ['moderator', 'observer']
```

> **Self-moderation must be impossible.** The operator can never satisfy their own
> `require_session_join`. Enforce in the evaluator, not the UI — same rule as
> self-approval on access requests ([14](14-identity-mapping-and-jit.md)).

## Lifecycle

The agent is authoritative ([D-03](../DECISIONS.md)), so the gate lives there — **the
shell is not started until the moderator arrives.**

```
operator: och ssh alice@prod-db-1
   │
   ▼
agent: verify cert → locks → RBAC → sees require_session_join
   │
   ├─▶ state = PENDING_MODERATOR        ← PTY NOT allocated, no process spawned
   │   emit session.start {state: pending, required: {...}}
   │   operator's terminal: "waiting for a moderator (SRE)…  [ctrl-c to cancel]"
   │
   ▼
notify eligible moderators   (Slack, och sessions ls --invites, webhook)
   │
   ▼
moderator: och join 01HQ8F… --mode=moderator
   │   proxy routes by session ID → the SAME agent, the SAME session
   │   agent verifies: role allows join + joiner holds a required role + not the operator
   │
   ▼
agent: requirement satisfied → forkpty → shell starts
   emit session.join, session.start {state: active}
   │
   ├── moderator disconnects ──▶ on_leave: terminate → kill + reason
   │                             on_leave: pause     → freeze stdin, warn both
   │
   └── moderator presses the terminate key ──▶ session killed, reason recorded
```

Routing a join by session ID needs the proxy to know which agent holds it — that
is inventory the control plane already carries ([09](09-proxy-topology.md)).

## Implementation

### Output fan-out

Extend the recorder tee ([07](07-ssh-access.md)) from a fixed `MultiWriter` to a
dynamic, mutex-guarded set:

```go
type fanout struct {
    mu      sync.RWMutex
    sinks   map[sessionID]*bufferedSink   // operator, each moderator, recorder
}

func (f *fanout) Write(p []byte) (int, error) {
    f.mu.RLock(); defer f.mu.RUnlock()
    for _, s := range f.sinks { s.offer(p) }   // non-blocking
    return len(p), nil
}
```

> **A slow moderator must never degrade the operator's session — but a moderator
> who cannot see the session is not moderating.** Resolve with a bounded
> per-sink buffer: overflow is treated as *the moderator having left*, which
> triggers `on_leave`. Do not silently drop output and keep the session running.

Write to the operator's sink first, then the rest; never block the PTY read loop.

### Input merge

Only `operator`, `peer`, and `moderator` may write to the PTY. Two people typing
at once produces garbage, so:

- Default: **last-writer-wins**, with a visible marker in the recording of who
  typed what (`session.command` attribution)
- The moderator's **terminate** is *not* a keystroke on stdin — it travels on the
  **control stream** (stream 0 of the native protocol, [07](07-ssh-access.md)), so
  it cannot be swallowed by a full-screen TUI the operator is running

That last point matters: if terminate were a magic key sequence on stdin, `vim` or
`less` would eat it, and the moderator's kill switch would fail exactly when it is
most needed.

### Liveness

A moderator whose laptop sleeps *looks* present. Track liveness on the control
stream keepalive, not on TCP state:

```
moderator control-stream ping   10s
missed pings                    2   → treated as departed → on_leave fires
```

## Failure modes

| Situation | Handling |
|---|---|
| No moderator available at 03:00 | **This is what break-glass is for** ([14](14-identity-mapping-and-jit.md)). Do not weaken moderation; provide a separate, loudly-alarmed path. |
| Moderator's laptop sleeps | Control-stream liveness, above |
| Moderator joins then immediately leaves | `on_leave` fires. Session dies. Correct. |
| Operator waits forever | `pending_timeout` (default 10m), then cancel with a clear message |
| Moderator's connection is slow | Bounded buffer → treated as departure |
| Agent restarts mid-session | Session dies. Moderated sessions are not resumable. |
| Two moderators, one leaves | Requirement re-evaluated against `count`; still satisfied → continue |

## Audit

An auditor asking "was this session moderated?" needs a definitive answer, not an
inference from two separate events.

```
session.start     { state: pending, required: {...} }
session.join      { user, mode: moderator, satisfies_requirement: true }
session.leave     { user, mode, reason: disconnected|explicit }
session.start     { state: active, moderators: [...] }
session.terminate { by: moderator, moderator: bob, reason: "..." }
session.end       { moderated: true, moderators_present: [...], coverage: "full" }
```

`coverage` is the field that matters: **`full`** means a qualifying moderator was
present for the entire active duration; **`partial`** means moderation lapsed and
the session was paused/resumed. Recordings additionally mark join/leave points so
replay shows who was watching when.

## UX

```
$ och ssh alice@prod-db-1
⏳ This session requires a moderator (role: sre).
   Notified: #sre-oncall · 3 eligible moderators
   Waiting… (ctrl-c to cancel, timeout 10m)

✅ bob joined as moderator
alice@prod-db-1:~$
```

```
$ och sessions ls --invites
SESSION       OPERATOR  TARGET       WAITING  REASON
01HQ8F2K3N4P  alice     prod-db-1    2m14s    INC-4471

$ och join 01HQ8F2K3N4P --mode=moderator
Moderating alice's session on prod-db-1. Ctrl-] to terminate.
alice@prod-db-1:~$ psql -U postgres
```

## Interaction with the rest of the design

| Doc | Interaction |
|---|---|
| [06](06-authorization.md) | `require_session_join` is a role *option*; most-restrictive-wins across roles |
| [07](07-ssh-access.md) | Fan-out extends the recorder tee; terminate rides the control stream |
| [08](08-kubernetes-access.md) | Applies to `kubectl exec` — same gate, same fan-out over the upgraded connection |
| [10](10-audit-and-recording.md) | `coverage` field; join/leave markers in the recording |
| [14](14-identity-mapping-and-jit.md) | Composes with JIT; break-glass is the no-moderator escape hatch |
| [22](22-compliance.md) | Maps to NIST **AC-3(2) dual authorization** and **AU-14 session audit** |

## Open questions

- Should `peer` mode (collaborative pairing, no moderation semantics) ship in the
  same release, or later? It shares all the plumbing.
- Explicit control handoff instead of last-writer-wins for input?
- Should a moderator be able to *redact* a region of the recording (a password
  typed by mistake)? Tempting, but it conflicts with tamper-evidence
  ([10](10-audit-and-recording.md)).
- Notification: build a Slack integration, or emit webhooks and let operators wire
  it? (Leaning webhooks + a reference Slack plugin.)
