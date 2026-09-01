# 05 — Credential Lifecycle

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: Machines renew (protected by a generation counter). Humans
> re-authenticate. CA rotation is a five-phase operator-driven process with a
> mandatory rollback window.

## Two different things people conflate

| | **Renewal** | **CA rotation** |
|---|---|---|
| What changes | The leaf certificate | The CA keypair itself |
| Frequency | Hours | Yearly, or after a suspected compromise |
| Who drives it | Automatic | An operator, deliberately |
| Difficulty | Trivial | The hardest operation in the system |
| Blast radius if wrong | One agent reconnects | The entire fleet is bricked |

## Agent renewal

Easy, because the agent already has mTLS. It authenticates with the cert it is
replacing.

```
agent  ──mTLS with current cert──▶  control plane
       "here is a new public key, reissue my identity"
       ◀── new cert, same SPIFFE ID, generation+1
```

```
TTL                  24h
renew at             50–70% of TTL, jittered
jitter               ttl * (0.5 + rand()*0.2)
on failure           exponential backoff, retry until expiry, ALARM
```

Renew at half-life, never at 90%. You want several retry opportunities inside
the remaining validity. **Jitter is not optional** — without it, a fleet that all
started at deploy time renews in the same second and stampedes the CA.

Generate a **new keypair** every renewal. Free key rotation, bounded exposure
for a leaked key.

## Replay detection: the generation counter

A monotonic counter in a cert extension, incremented on every renewal. The
control plane records the highest generation seen per identity.

```
                  stored   presented
normal renewal:     17    →    17      ✅ issue 18, store 18
stale/replayed:     18    →    17      ❌ LOCK the identity, alarm
```

A cert presenting an *older* generation can only mean the identity was copied and
is being used from two places. That is exfiltration, and it is otherwise very hard
to detect with certificates. Respond by locking the identity, not by ignoring it.

**Expect false positives from operations, not attackers:**

| Trigger | Why it looks like theft |
|---|---|
| VM restored from a snapshot | Old identity file, old generation |
| Identity file baked into an AMI or container image | Every instance shares a generation |
| Naive backup/restore of `/var/lib/ochyros` | Same |

Mitigations: exclude the identity directory from images and backups; make
re-joining cheap ([04](04-agent-enrollment.md)) so the recovery is
"delete the file and restart," not a support ticket. Emit a clearly worded audit
event that names snapshot-restore as the likely cause.

**With attestation join methods you can skip renewal entirely** and simply
re-join each cycle. That removes the generation counter, the expiry cliff, and
the snapshot false-positive in one move. Strongly preferred for agents.

## Human renewal: re-authenticate

**No refresh tokens for humans, by design.** The cert expires, the user runs
`och login`, SSO happens again. That is precisely the mechanism that makes IdP
deprovisioning take effect.

Two things make a 12h TTL painless:

**The re-auth is usually invisible.** The user still has a live session with the
IdP, so it is a browser tab flashing open and closed — no password, no MFA touch.
It becomes visible only when the IdP session has also expired, which is exactly
when you want it to.

**Access requests are the one exception.** `och request create --roles=dba`
re-issues a cert carrying additional roles, authenticated by the user's *current
valid cert* plus an approval — not a full re-login.

```
alice (12h cert, role=developer)
   │  och request create --roles=dba --reason="INC-4471"
   ▼
approval (another human, or auto-approve rules)
   │
   ▼
new cert: roles=[developer, dba], TTL 1h (default), request_id in an extension
```

Short TTL on elevated certs. Every action taken under one is tagged with the
request ID in the audit log.

**Never give humans renewable certs.** "Renew forever without re-auth" converts a
12h credential back into a permanent one and defeats the entire model.

## Machine users (bots)

For CI and automation that cannot do interactive SSO:

| | Config |
|---|---|
| Join | Attestation (`github`, `iam`, `kubernetes`) — never a shared secret |
| Cert TTL | 1h |
| Renewal | Auto, generation-protected — or just re-join, which is better |
| Roles | Scoped hard. A CI bot gets exactly one deploy role. |

## CA rotation

> **Scope note ([D-23a](../DECISIONS.md)):** with the two-tier hierarchy, the
> frightening version of this procedure applies only to **root** rotation, which
> happens roughly once a decade. **Rotating an intermediate requires no
> trust-bundle change at the edge** — the root still validates the chain — so the
> routine yearly rotation is: mint a new intermediate from the root, start issuing
> from it, let old leaves expire. No five-phase dance, no stranded agents.
>
> Everything below describes **root** rotation.

A root CA cannot be swapped atomically across a fleet. Five phases, driven by an
operator, with rollback available until the last one.

```
standby ──▶ init ──▶ update_clients ──▶ update_servers ──▶ standby ──▶ complete
                            │                   │              │
                            └───────────────────┴──────────────┘
                                      rollback available
```

| Phase | What happens | What is at risk |
|---|---|---|
| **init** | Generate the new CA. Publish **both** CAs in the trust bundle. Issue nothing from the new one. | Nothing. Purely additive. |
| **update_clients** | Start issuing **client** certs from the new CA. Servers still present old-CA certs, trust both. | Clients with new certs must be accepted by servers — they are, because servers trust both. |
| **update_servers** | Start issuing **host/server** certs from the new CA. Agents see the change on the watch stream and request reissuance. | Agents that are offline do not get reissued. |
| **standby** | Everything is on the new CA. **The old CA is still trusted.** | Nothing. This is the soak period. |
| **complete** | Remove the old CA from the trust bundle. | Point of no return. Any straggler on an old cert is locked out. |

### The invariant that makes this safe

> **Always add trust before switching issuance. Only remove trust at the very end.**

At no instant is the trust bundle missing something in active use. Get this
backwards — remove old trust before everything is reissued — and you brick the
fleet.

### The failure mode to plan for

An agent that was powered off during `update_servers` boots after `complete`. It
holds an old-CA host cert that nobody trusts. It is locked out and must re-enroll.

Mitigations, in order:

1. **Track per-agent rotation state.** `ochctl agents ls` shows which CA
   generation each agent holds. Do not run `complete` until every expected agent
   has checked in.
2. **Soak in `standby` for at least one full expected downtime cycle** — a week
   is not unreasonable if you have laptops or intermittently-powered edge nodes.
3. **Make re-enrollment automatic.** With attestation joining
   ([04](04-agent-enrollment.md)) a locked-out agent simply re-joins itself.
   This turns a fleet-wide incident into a log line.

Point 3 is the real answer. If re-join is free, CA rotation stops being scary.

### Operator interface

```sh
ochctl auth rotate --ca=user --phase=init
ochctl auth rotate --ca=user --phase=update_clients
ochctl auth rotate --ca=user --phase=update_servers
ochctl auth rotate --ca=user --phase=standby
ochctl auth rotate --ca=user --phase=rollback     # any time before complete
ochctl auth rotate --ca=user --phase=complete

ochctl auth rotate --ca=user --grace-period=48h   # auto-advance on a timer
ochctl auth status                                # per-agent CA generation
```

Rotate the Host CA and the User CA **separately**. Never both at once — if
something goes wrong you want to know which one broke.

## Runbook: suspected CA compromise

```
1.  Lock everything that used the compromised CA        [06]
2.  init          — new CA published, both trusted
3.  update_clients + update_servers immediately (skip the soak; you are on fire)
4.  complete as soon as agent check-in confirms coverage
5.  Force re-authentication of all users (invalidate sessions at the IdP)
6.  Audit-log review for the exposure window
```

Accept that step 4 will strand some agents. With attestation joining they
recover themselves.

## Open questions

- Should generation-counter violations lock automatically or only alarm? (Leaning
  auto-lock for bots, alarm-only for node agents, where snapshot restore is common)
- Do we need per-agent rotation scheduling to avoid reissuance storms at 10k+ scale?
- Backup/restore story for CA keys held in KMS
