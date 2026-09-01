# 10 — Audit & Session Recording

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: Two independent streams. Structured events to the control plane's
> backend; session recordings chunked to object storage. **Both produced at the
> agent**, never at the proxy.

## Two streams, different shapes

| | **Structured events** | **Session recordings** |
|---|---|---|
| Shape | Small JSON documents | Large append-only byte streams |
| Volume | Thousands/day | Megabytes per session |
| Storage | Postgres / OpenSearch | S3 / GCS / filesystem |
| Queried by | "Who accessed prod last week?" | "Replay alice's session from Tuesday" |
| Retention | Years | Months |
| Loss tolerance | **None** | Low |

Conflating them means either your database holds terminal blobs or your object
store is your query engine. Keep them separate.

## Why record at the agent

```go
go io.Copy(io.MultiWriter(channel, recorder), ptmx)
```

One line, at the point where the PTY already exists ([07](07-ssh-access.md)).

Recording at the **proxy** would require it to terminate the session protocol,
which means holding a key that can impersonate users — directly contradicting
[06](06-authorization.md). The agent already terminates the protocol, already has
the identity, and already knows the RBAC context. Record there.

The one cost: the agent must buffer and upload. Handle it as below.

## Event schema

```json
{
  "event": "session.start",
  "version": 1,
  "id": "01HQ8F2K3N4P5Q6R7S8T9V0W1X",
  "time": "2026-08-30T14:22:31.442Z",
  "cluster": "acme.example",
  "request_id": "01HQ8F2K3N4P5Q6R7S8T9V0W1X",
  "user": {
    "spiffe_id": "spiffe://acme.example/user/alice",
    "name": "alice",
    "roles": ["developer", "oncall"],
    "traits": {"groups": ["eng"]},
    "access_request_id": null,
    "mfa_verified": true
  },
  "source": {"addr": "203.0.113.9", "proxy_id": "proxy-2"},
  "target": {
    "kind": "node",
    "spiffe_id": "spiffe://acme.example/agent/node/9f2b...",
    "hostname": "node-7",
    "labels": {"env": "prod", "team": "payments"}
  },
  "session": {"id": "01HQ8F...", "login": "ubuntu", "recorded": true}
}
```

### Event catalogue

| Event | Emitted by | Notes |
|---|---|---|
| `cert.issue` | control plane | Every user and host cert. The provenance record. |
| `agent.join` | control plane | Success **and failure**, with the join method |
| `user.login` / `user.login.failure` | control plane | IdP, MFA method |
| `access_request.*` | control plane | create / approve / deny / expire |
| `session.start` / `session.end` | agent | Duration, exit code, recording ref |
| `session.join` / `session.leave` | agent | Moderated sessions |
| `session.command` | agent | For `exec` (non-interactive) — the command string |
| `kube.request` | kube agent | Verb, resource, namespace, response code |
| `port_forward` | agent | Every forwarded connection |
| `sftp` | agent | Every file operation, with the path |
| `access.denied` | agent, proxy | **With the reason.** See below. |
| `lock.created` / `lock.deleted` | control plane | |
| `ca.rotation.phase` | control plane | |

**Always emit `access.denied` with a machine-readable reason.** "Access denied"
with no server-side explanation is the largest single source of support load in
systems of this shape.

```json
{"event":"access.denied","reason":"no_matching_allow_rule",
 "detail":"no role grants login 'root' on labels {env:prod}",
 "evaluated_roles":["developer"]}
```

### Delivery

Events go over the agent's inventory stream to the control plane
([09](09-proxy-topology.md)), which writes them to the backend.

```
buffer         on-disk ring buffer at the agent, 100 MB cap
on backpressure  keep serving sessions; buffer events
on buffer full   drop OLDEST, increment a dropped-events counter, alarm
never            block a user session because the audit pipeline is slow
```

Blocking sessions on audit delivery converts an audit outage into a total outage.
Buffer, alarm, and accept bounded loss — but make the loss *visible*.

> If a deployment genuinely requires "no access without audit," that is a
> `lock_mode: strict`-style policy decision ([06](06-authorization.md)), set
> deliberately per role — not the default.

## Session recordings

### Format

Use **asciicast v2** (asciinema) as the on-disk format for terminal sessions.

| | asciicast v2 | Custom protobuf |
|---|---|---|
| Spec | Public, stable, trivially simple | Ours to maintain |
| Existing players | `asciinema play`, `asciinema-player` (web) | Build one |
| Format | JSONL: header line, then `[time, "o", "data"]` | Whatever we choose |
| Interop / export | Users can take recordings elsewhere | Locked in |

```jsonl
{"version":2,"width":120,"height":40,"timestamp":1756563751,"env":{"TERM":"xterm-256color"}}
[0.248291,"o","alice@node-7:~$ "]
[1.401337,"o","ls -la\r\n"]
[1.502114,"o","total 24\r\ndrwxr-xr-x 3 alice alice 4096 Aug 30 14:22 .\r\n"]
```

Resize events (`"r"`) are part of the spec — emit them on `window-change` or
replay breaks on any session where the user resized their terminal.

Being able to hand a customer a file that plays in a standard player, with no
vendor tooling, is worth more than any efficiency we would gain from a custom format.

### Upload

```
chunk size     5 MB or 30s, whichever first
transport      multipart upload to object storage, via the control plane
               (agents should not need direct object-store credentials)
on failure     spool to local disk, retry with backoff
finalize       on session.end, write a manifest with the chunk list + total duration
```

Streaming upload during the session (rather than only at the end) means a session
that ends in a machine crash is still mostly recoverable.

### Storage layout

```
recordings/
  <cluster>/<yyyy>/<mm>/<dd>/<session-id>/
      manifest.json        duration, chunk list, per-chunk hashes
      000000.cast          chunk 0
      000001.cast          chunk 1
```

Date-partitioned so retention is a prefix delete, not a scan.

### Encryption at rest

The **agent** records ([D-10](../DECISIONS.md)); the object store holds. "At rest"
means those stored chunks — the proxy never sees a recording.

- **Default: server-side encryption on the bucket (SSE-KMS).** An operator
  setting, not our code — document it in the install guide, and warn in
  `ochctl status` when the bucket reports no encryption.
- Agents never hold object-store credentials (uploads go via the control
  plane), so key access stays with the control plane's IAM role.
- **v2 option:** client-side envelope encryption under a PQC KEM — recordings
  are sensitive for a decade, the harvest-now problem applied to storage
  ([16](16-cryptography.md)).

## Integrity

Recordings are evidence. Assume someone will eventually dispute one.

- **Per-chunk SHA-256**, listed in the manifest
- **Manifest hash chained** into the `session.end` event, which lives in the
  event store — so tampering requires modifying both systems
- Object storage with **versioning and object lock** where compliance demands it
- Consider signing manifests with a dedicated audit key (deferred to v2)

Do **not** claim tamper-*proof*. It is tamper-*evident*, and only if the two
stores have independent access control.

## Replay

```sh
och sessions ls --user=alice --since=7d
och play 01HQ8F2K3N4P5Q6R7S8T9V0W1X
och play --export=cast 01HQ8F... > session.cast   # plays in asciinema
```

Replay is a read against object storage, gated by RBAC
(`rules: [{resources: [session], verbs: [read]}]` in [06](06-authorization.md)).
**Viewing a recording is itself an audited event** — `session.replay`.

## What not to record

- **Never log credentials.** Terminal recordings capture whatever is typed,
  including a mistyped password at a `sudo` prompt. Document this; it is inherent
  to terminal recording, not a bug we can fix.
- Do not record `pods/log` output as a session — it is already in the cluster.
- `kube.request` on every `get`/`list`/`watch` is high volume. Sample or aggregate
  read-only verbs if needed, but **never sample writes or `exec`**.

## Open questions

- Retention policy: per-cluster, or per-role on the target?
- Do we need real-time streaming of live sessions to an observer (SOC use case)?
- Structured "command extraction" from recordings — parse what was typed into
  discrete commands? Useful for search, unreliable in the presence of TUIs.
- PII: recordings may contain regulated data. Do we need selective redaction?
