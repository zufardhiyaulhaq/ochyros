# 06 — Authorization

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: Label-based roles, resolved at the enforcement point from a
> locally cached policy. **The agent is authoritative.** The proxy filters for
> UX and rejects early, but is never a security boundary.

## Role model

Roles are resources in the control plane, not code.

```yaml
kind: role
version: v1
metadata:
  name: developer
spec:
  allow:
    logins: ['{{external.username}}', 'ubuntu']     # templated from IdP traits
    node_labels:
      env: ['staging', 'dev']                        # label SELECTORS, not IDs
      team: ['{{external.team}}']
    kubernetes_labels:
      env: ['dev']
    kubernetes_groups: ['developers']                # what we impersonate as
    kubernetes_resources:
      - kind: pod
        namespace: 'dev-*'
        name: '*'
        verbs: ['get', 'list', 'watch']
    rules:
      - resources: [session, event]
        verbs: [list, read]
  deny:
    node_labels:
      compliance: ['pci']                            # deny ALWAYS wins
    kubernetes_resources:
      - kind: secret
        namespace: '*'
        name: '*'
        verbs: ['*']
  options:
    max_session_ttl: 8h
    require_session_mfa: true
    record_session: true
    lock_mode: best_effort
```

### Four principles

**1. Match on labels, never on identifiers.** A role that names `node-7` is dead
the moment the fleet autoscales. Agents advertise labels from static config,
cloud metadata (instance tags), or the output of a periodic command.

```yaml
# agent config
labels:
  static:
    env: prod
    team: payments
  dynamic:
    - name: kernel
      command: ["uname", "-r"]
      period: 1h
    - name: region
      command: ["/opt/ochyros/aws-region.sh"]
      period: 24h
```

**Dynamic labels are attacker-controlled if the host is compromised.** Never let
a label a host asserts about itself grant *more* access. Prefer cloud-provider
tags read by the control plane over host-asserted labels for anything privileged.

**2. Deny always wins.** Evaluate all deny rules first. A deny match short-circuits
regardless of how many allows match. Deny rules should not support templating —
they must be statically analyzable.

**3. Traits template into role fields.** `{{external.groups}}`, `{{external.email}}`
come from IdP claims. One role definition serves many users.

**4. Roles are additive.** A user with `[developer, oncall]` gets the union of
allows, minus the union of denies.

## Where enforcement happens

| Decision | Where | Security boundary? |
|---|---|---|
| Should alice get a cert, with which roles? | Control plane | ✅ Yes |
| Which nodes appear in `och ls`? | Proxy | ❌ **No.** UX filtering. Hiding ≠ denying. |
| May this stream be routed to node-7? | Proxy | ⚠️ Defense in depth. Cheap early reject. |
| May alice log in as `root` here? | **Agent** | ✅ **Authoritative** |
| May alice `exec` into this pod? | **Kube agent** | ✅ **Authoritative** |
| Is this live session still permitted? | Agent, watching locks | ✅ Must terminate in-flight sessions |

### Why the agent must be authoritative

**The proxy is the internet-facing component.** If compromising it grants access
to every node, it is a single point of total failure.

When the agent independently validates the user cert against the User CA and
independently evaluates policy, a compromised proxy can only:

- route bytes it was already routing
- deny service

It **cannot** become alice. The agent terminates the client's mTLS end to end
([02](02-transport-and-multiplexing.md)), so the proxy never sees a usable
credential, cannot assert an identity, and cannot read or tamper the session it
relays.

This has one hard consequence: **never introduce a mode where the proxy re-signs
user identities.** Teleport's "recording proxy" mode for agentless SSH does
exactly that, and it is a knowing downgrade. If we add it, label it as such in
the docs and default it off. See [07](07-ssh-access.md).

## Policy distribution and caching

Certs carry **role names**. Definitions come from the watch stream.

```
control plane ──push──▶ proxy   (roles, locks, agent inventory)
              ──push──▶ agent   (roles, locks, CA bundle)
                          │
                          └── in-memory cache, authoritative for local decisions
```

Why not put definitions in the cert? Because editing a role would then take up to
one TTL to take effect. With names in the cert and definitions from the cache,
a role edit applies to the next action in an already-open session.

### Availability behavior

The agent must not require a synchronous call to the control plane per connection.
It decides from cache. That raises the question of what to do when the cache is
stale.

| Control plane state | Agent behavior |
|---|---|
| Reachable | Normal. Cache is fresh. |
| Unreachable, cache < `max_staleness` | **Serve from cache.** Emit a warning event. |
| Unreachable, cache > `max_staleness` | Depends on `lock_mode` (below) |
| Never connected (cold start) | **Refuse all connections.** Fail closed. |

A control-plane blip must not lock everyone out of everything — that is its own
severity-1. Default `max_staleness: 12h`.

## Locks — the out-of-band kill switch

Short TTLs are not *instant* revocation. Twelve hours is a long time during an
incident. Locks close that gap.

```yaml
kind: lock
metadata:
  name: incident-4471
spec:
  target:
    user: alice                 # or: role, node, mfa_device, login, access_request
  message: "Credential suspected compromised — INC-4471"
  expires: "2026-08-31T00:00:00Z"    # omit for permanent
```

Locks are distributed on the watch stream and enforced by agents, **including
termination of live sessions.** A lock that only blocks new connections is not a
kill switch.

```go
// agent, on receiving a lock
for _, s := range sessions.Matching(lock.Target) {
    s.Terminate("locked: " + lock.Message)   // write the reason to the user's terminal
}
```

### `lock_mode` — the availability/security dial

| Mode | Behavior when the agent cannot reach the control plane | Use for |
|---|---|---|
| `strict` | **Refuse all connections.** Better to be down than to miss a lock. | PCI hosts, production databases, anything privileged |
| `best_effort` | Serve on cached lock data. | Everything else. **Default.** |

Configurable per role; the strictest mode among a user's roles wins. This is a
genuine trade-off with no correct answer — make it explicit and let operators own it.

## MFA: login vs per-session

These are different mechanisms answering different questions. Conflating them is
why per-session MFA sounds redundant when you already have SSO.

| | **Login MFA** | **Per-session MFA** |
|---|---|---|
| When | Once, at `och login` | On every connection to a protected target |
| Answers | "Is this the right person?" | "Is that person **physically present, right now**?" |
| Satisfied by Google/Okta SSO? | ✅ **Yes** — if the IdP enforced MFA, we are done | ❌ **No** — the IdP cannot answer this |
| Threat addressed | Stolen password | **Stolen `~/.ochyros/keys/` — cert exfiltration** |

**If your IdP already enforces MFA, login MFA is done.** We read it from the
assertion (`amr`/`acr` claims) and set `mfa_verified` in the cert. We do not ask
again.

### Why per-session MFA is not redundant

A 12h certificate sits in `~/.ochyros/keys/`. Malware, a backup, a cloned disk, or
a stolen laptop yields **12 hours of that user's full access**. SSO MFA does not
help — it already happened, hours ago, and the attacker is not repeating it.

Per-session MFA makes **possession of the cert file insufficient**. Each connection
to a protected target requires a fresh signature from hardware that is physically
present.

### It is a touch, not a code

> **Do not use TOTP for this.** A 6-digit code is phishable (an attacker's page
> asks for it and relays it in real time), requires typing, and proves nothing
> about hardware presence. At every connection it is also intolerable UX.

**WebAuthn/FIDO2** — YubiKey, Touch ID, Windows Hello, a phone passkey:

```
$ och ssh alice@prod-db-1
Touch your security key… ✓
alice@prod-db-1:~$
```

About one second, no typing. The assertion is **origin-bound**, which makes it
phishing-resistant in a way TOTP structurally cannot be.

### Mechanics

```
1. agent rejects: "per-session MFA required for this target"
2. client requests a challenge, authenticated by its EXISTING 12h cert
3. control plane issues a WebAuthn challenge
4. user touches the key; client returns the assertion
5. control plane verifies, then issues a certificate that is:
      • single-use
      • scoped to EXACTLY ONE target
      • TTL ~60 seconds
6. client connects with that cert; agent validates and marks it consumed
```

The single-use, target-scoped cert is the important part: even intercepted, it is
worth one connection to one host for one minute.

### No device-management dependency

This is enforced by the access system itself, and users self-enroll their keys
(`och mfa add`). No Jamf, no Intune — which matters for contractors, distributed
teams, and any machine you do not own. It is a weaker guarantee than hardware
device attestation ([19](19-identity-integrations.md)) but has near-zero rollout
cost.

### Where to require it

Not everywhere — that is how a control gets disabled.

```yaml
options:
  require_session_mfa: true
```

| Target | Require? |
|---|---|
| `env=prod`, customer-data databases | ✅ Yes |
| Anything reached via an access request | ✅ Yes |
| Break-glass ([14](14-identity-mapping-and-jit.md)) | ✅ **Always** |
| staging, dev | ❌ No |

Most-restrictive-wins across roles, so picking up one MFA-requiring role turns it
on everywhere for that user — surface this in `och status`.

## Evaluation order (at the agent)

```
1.  Verify the cert chain against the current User CA        → reject
2.  Check cert validity window and generation                → reject
3.  Check locks (user, roles, login, node)                   → reject
4.  Resolve role names → definitions from cache              → reject if unknown
5.  Evaluate ALL deny rules                                  → reject on any match
6.  Evaluate allow rules                                     → reject if none match
7.  Check options (max_session_ttl, require_session_mfa)     → reject
8.  Emit session.start, proceed
```

Every rejection emits an audit event carrying the reason. "Access denied" with no
server-side explanation is the single most common source of support load in
systems like this.

## Open questions

- ~~Role conditions / policy language~~ ✅ Resolved ([D-30](../DECISIONS.md)):
  **structured matchers** (role lists, trait matches, regex) in v1 — no
  expression language. `where` is reserved so CEL can be added later without a
  breaking change, and only ever in `allow` ([D-15](../DECISIONS.md)).
- ~~Cedar or OPA?~~ ✅ Resolved: bespoke evaluator, swappable via `Authorizer`
  ([13](13-extensibility.md)).
- ~~Approval workflow~~ ✅ Resolved: plugins over the API + signed webhooks
  ([D-86](../DECISIONS.md)).
