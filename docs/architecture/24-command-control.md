# 24 — Command Control

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: Layered, with each layer's real strength stated honestly.
> **Terminal-stream command matching is advisory only and must never be described
> as prevention.** Genuine enforcement comes from not granting a shell, from sudo
> policy, and from the kernel.

## What FreeIPA actually does — and does not do

FreeIPA's command capability is **centrally managed sudo rules**, distributed to
hosts via SSSD:

```
who (user/group) × where (hostgroup) × what (sudo command group)
                 × as whom (runAsUser) × options (NOPASSWD, …)
```

**It controls privilege escalation, not commands.** FreeIPA does not stop you
typing `rm -rf /home/alice` in your own shell. It stops you running
`sudo systemctl stop postgres` unless a rule permits it.

That distinction is the whole subject. Getting it wrong produces a feature that
looks like a security control and is not one.

## Why you cannot filter an interactive shell

> **It is not possible to reliably extract commands from an interactive PTY byte
> stream.** Any design that depends on this is theatre.

The agent sees bytes, not commands:

| Evasion | Why stream matching fails |
|---|---|
| Line editing | Backspace, arrows, and history mean the bytes seen ≠ the command run |
| Shell features | Aliases, functions, `$VAR`, `$(...)`, globbing — all expand *after* you see them |
| Encoding | `bash -c "$(echo cm0gLXJmCg== \| base64 -d)"` |
| TUI escapes | `vim` → `:!sh`, `less` → `!sh`, `man`, `awk`, `find -exec` |
| Any interpreter | `python3`, `perl`, `ssh localhost` — one hop and you see nothing |

An attacker bypasses all of it in seconds. **Stream matching stops accidents and
generates alerts. It does not stop attackers.** Same category as self-reported
device posture ([D-21c](../DECISIONS.md)).

## The five layers

| # | Layer | Prevents? | Enforced by | Use for |
|---|---|---|---|---|
| **1** | **No shell — operations only** | ✅ **Strongest** | Ochyros agent | The right default for production |
| **1b** | **Command request + approval** | ✅ **Strongest, per action** | Ochyros agent + a human | Non-routine production changes |
| **2** | Command allowlist on `exec` | ✅ Non-interactive only | Ochyros agent | CI, scripts, automation |
| **3** | **Sudo policy distribution** | ✅ Privilege escalation | `sudo` (setuid) | The FreeIPA model |
| **4** | **eBPF `execve` enforcement** | ✅ Kernel-level, best-effort | Linux LSM | Interactive sessions |
| **5** | Terminal-stream matching | ❌ **Advisory only** | — | Alerting, recording annotation |

Build 1, 2, and 3 first. They are real. Add 4 for interactive sessions that must
be constrained. Ship 5 only with an unambiguous label.

---

### Layer 1 — Don't grant a shell

The strongest control, and the most under-used: grant **operations**, not access.

```yaml
kind: role
metadata: { name: nginx-operator }
spec:
  allow:
    node_labels: { role: ['web'] }
    operations:
      - name: restart-nginx
        command: ['/usr/bin/systemctl', 'restart', 'nginx']
        runas: root
      - name: tail-errors
        command: ['/usr/bin/journalctl', '-u', 'nginx', '-n', '{{lines}}']
        params:
          lines: { type: int, min: 1, max: 1000 }
  options:
    allow_interactive: false        # ★ no PTY, no shell, ever
```

```sh
$ och run restart-nginx --host=web-1
$ och run tail-errors --host=web-1 --lines=200
$ och ssh web-1
access denied: role nginx-operator does not permit interactive sessions
             available operations: restart-nginx, tail-errors
```

No PTY is allocated, no shell is spawned, arguments are **typed and validated**
rather than interpolated into a string. There is no escape because there is
nothing to escape from.

> **Parameters must be `exec`'d as an argv array, never through a shell.**
> `--lines="200; rm -rf /"` must be impossible by construction. Validate type and
> range; never build a command string.

For most routine production access — restart a service, read logs, run a
migration — this is sufficient *and* strictly safer than a shell plus filtering.

### Layer 1b — Command requests: submit, approve, execute

The dynamic counterpart to `operations`. Where `operations` are pre-approved by
policy, a **command request** is approved case-by-case — and the approver sees
*the exact action*, not a capability envelope.

This is a third access-request granularity alongside role and resource requests
([14](14-identity-mapping-and-jit.md)), and it is the finest-grained of the three:

| Granularity | Approver is asked | What they can actually evaluate |
|---|---|---|
| Role | "alice wants `dba` for 2h" | A capability envelope. Anything within it. |
| Resource | "alice wants `dba` on `db-prod-3`" | Narrower envelope |
| **Command** | "alice wants to run `systemctl restart postgres` on `db-prod-3`" | ✅ **The action itself** |

#### Flow

```
alice: och exec request --hosts='role=web,env=prod' \
         -- systemctl restart nginx
   │
   ├─ selector RESOLVED NOW → frozen host list [web-1 … web-7]
   ├─ argv canonicalised, SHA-256 computed
   └─ state = PENDING
   │
   ▼  notification → Slack / PagerDuty / web  [14]
bob:  reviews — sees exact argv, the 7 frozen hosts, alice's reason
      och exec approve 01HQ8F… --reason="CHG-1234"
   │
   ▼  control plane issues an EXECUTION GRANT — signed, single-use, 15m TTL
      binds { argv_hash, host_list, user, max_runtime }
   │
alice: och exec run 01HQ8F…          (or clicks Execute in the web UI)
   │
   ▼  each agent INDEPENDENTLY verifies the grant signature   ← [D-03]
      resolves the OS user, PAM account stage  [15]
      exec's the argv — NO PTY, stdin from /dev/null
   │
   ▼  output streamed back per host, stored as a recording  [10]
```

#### Three things that will break this if done naively

**1. TOCTOU — the approved command must be the executed command.**

Canonicalise the argv, hash it at submission, and bind the approval to that hash.
The agent re-computes the hash and refuses on mismatch. **No late binding of any
kind** — no parameters supplied at execution time, no variable expansion, no
"edit before running." If any part of the command can change after approval, the
approval means nothing.

**2. Freeze the target set at approval time.**

A label selector is not a host list. `role=web,env=prod` may match 7 hosts when
bob approves and 200 after an autoscaling event. **Resolve the selector at
approval and freeze the result into the grant.** Bob approved seven hosts;
exactly those seven run it. A host that has since disappeared is reported as
skipped, never substituted.

**3. Argv, not a shell string.**

```sh
och exec request -- systemctl restart nginx        # argv. Safe by construction.
och exec request --shell -- 'journalctl -u nginx | grep error'
                  ▲ runs via /bin/sh -c — the approver sees this flagged, loudly
```

Users think in shell strings, and pipes are legitimately needed. So allow shell
mode — but **display it to the approver as shell mode**, because the risk profile
is completely different. The system's job is not to hide the risk; it is to make
sure the approver sees it.

#### Execution constraints

```
no PTY                stdin from /dev/null; a command that prompts must fail, not hang
max_runtime           default 300s, hard kill on expiry, partial output retained
output cap            10 MB per host, truncated with a marker; full text in the
                      recording store [10]
concurrency           bounded fan-out across hosts; --serial for risky changes
partial failure       per-host exit codes; one host failing does not abort the rest
                      (--fail-fast to opt in)
```

The **execution grant is verified by the agent, not trusted from the proxy.** It
is signed by the control plane and bound to `{argv_hash, host, user, expiry}` —
the same single-use, narrowly-scoped pattern as per-session MFA
([D-83](../DECISIONS.md)). A compromised proxy cannot fabricate one.

#### What it does not solve

> **An approver who does not understand the command is not a control.**
> `dd if=/dev/zero of=/dev/sda` looks innocuous to someone who does not read it
> carefully. Command requests move the risk from *access control* to *human
> comprehension*.

Mitigations, none of them complete: restrict approvers to roles with relevant
expertise; annotate known-dangerous binaries and patterns in the review UI; run
the layer-4 deny list against the request **at submission** so obviously-bad
commands are rejected before a human ever sees them; keep the diff small by
discouraging `--shell`.

And note that a command request can still be `bash -c '…'`. Apply the same
`exec_commands` allowlist and eBPF deny rules to this path — this flow is not
exempt from the other layers.

#### Approval fatigue is the real failure mode

If every routine action needs a human, people batch ten commands into one script
and get *that* approved — which defeats the purpose entirely. So:

- Promote frequently-approved commands into **`operations`** (layer 1), where they
  are pre-approved by policy
- Auto-approve low-risk commands with the same rules as
  [14](14-identity-mapping-and-jit.md) (read-only, on-call, matching a template)
- Track approval latency; if it is routinely over a few minutes, the policy is
  wrong, not the users

#### Scope note: this pulls the web UI forward

Approvers are frequently on a phone, and "click Execute, watch the output" is a
web interaction. The **full web console is a committed deliverable — milestone
M8** ([12](12-tech-stack-and-roadmap.md), [D-96](../DECISIONS.md)).

Build **CLI-first** (`och exec request|approve|run|logs`); the minimal
review-and-execute web surface lands alongside command requests, and the full
console follows at M8. The API and the signed webhooks
([14](14-identity-mapping-and-jit.md)) are the same ones the Slack plugin uses,
so every UI view is a thin client over an interface that must exist anyway.

### Layer 2 — Allowlist non-interactive `exec`

For `och ssh host -- <command>` and CI, the agent sees the exact command in the
SSH `exec` request ([07](07-ssh-access.md)) before anything runs:

```yaml
allow:
  exec_commands:
    - '/usr/bin/kubectl get *'
    - '/opt/deploy/rollout.sh *'
  options:
    allow_interactive: false      # ← REQUIRED for this to mean anything
```

**This is only a control when `allow_interactive: false`.** With a shell
available, the user runs `bash` and the allowlist is decoration. Reject a role
that sets `exec_commands` without disabling interactive sessions — a config that
looks protective but is not is worse than none.

### Layer 3 — Sudo policy (the FreeIPA model)

Real, because `sudo` is setuid and reads a policy the user cannot modify.

**If the host is already IPA/AD-joined, do nothing.** SSSD delivers sudo rules
already ([15](15-host-identity-and-pam.md)); Ochyros governs *who reaches the
host*, the directory governs *what they may escalate to*. Two systems, clean
separation, no integration to build.

Where there is no directory, the agent can render sudoers from role definitions:

```yaml
allow:
  sudo_rules:
    - commands: ['/usr/bin/systemctl restart nginx', '/usr/bin/journalctl *']
      runas: root
      nopasswd: true
```

Written to `/etc/sudoers.d/ochyros-<user>` on session start, removed on session
end. Validate with `visudo -c` before installing — a malformed sudoers file can
lock out every user on the host, including root.

### Layer 4 — eBPF `execve` enforcement

The only mechanism that genuinely constrains an *interactive* session, because it
runs in the kernel and sees every `execve` regardless of how it was invoked.

```yaml
options:
  exec_policy:
    mode: enforce            # observe | enforce
    deny:
      - { binary: '/usr/bin/nc' }
      - { binary: '/bin/*', argv_match: 'rm -rf /*' }
    deny_action: kill        # kill | block
```

Hook the LSM `bprm_check_security` path; on match, kill the process and emit an
audit event correlated by session ID. This is what Tetragon and Falco do —
consider using Tetragon rather than writing our own eBPF.

**Honest limits:** requires a recent kernel with BPF LSM enabled; adds a
kernel-dependency to what is otherwise a portable Go binary; races are possible
(a process may do damage before the kill lands); it does not see actions taken
*inside* an already-running interpreter. It is best-effort — but it is real,
which layer 5 is not.

Start in `observe` mode. You will discover that legitimate work runs binaries
nobody predicted.

### Layer 5 — Terminal-stream matching (advisory)

```yaml
options:
  command_alerts:
    - { pattern: 'rm -rf /', severity: critical, action: alert }
    - { pattern: 'DROP TABLE', severity: high, action: alert }
```

```
action: alert    ✅ emit an event, page, annotate the recording
action: block    ❌ DO NOT IMPLEMENT — implies a guarantee that does not exist
```

Genuinely useful for detection and for marking recordings so a reviewer can jump
to the interesting moment. **Document it as detection. Never as prevention.**
If the UI or docs imply blocking, someone will rely on it.

---

## Kubernetes and databases

The same problem, with better primitives — because those protocols are structured
where a terminal stream is not:

| Target | Mechanism |
|---|---|
| **Kubernetes** | `kubernetes_resources` on `pods/exec` — deny the subresource and there is no shell to filter ([08](08-kubernetes-access.md)) |
| **Database** | `db_users` / `db_names`; and because we parse the wire protocol, statement-level rules are actually feasible ([23](23-target-types.md)) |

`kubectl exec` denial is a *real* control and costs nothing to implement — it is
just an RBAC rule. Prefer it to filtering the shell it would have given you.

## Audit

Where prevention is impossible, detection is not:

```
session.command    { command, source: exec|ebpf|stream, blocked: bool }
session.alert      { pattern, severity, session_id, recording_offset_ms }
sudo.invoke        { command, runas, result }
```

`recording_offset_ms` matters: it lets a reviewer jump straight to the moment in
the replay rather than scrubbing. Correlate eBPF events by session ID via
`loginuid` ([15](15-host-identity-and-pam.md)) — which is exactly why
`pam_loginuid` is in the PAM stack.

## Recommendation

```
production, routine    Layer 1  — operations, no shell.       ★ start here
production, ad hoc     Layer 1b — command request + approval  ★ instead of a shell
CI / automation        Layer 2  — exec allowlist + no shell
IPA/AD-joined hosts    Layer 3 — SSSD already does it. Nothing to build.
break-glass shells     Layer 4 observe→enforce, + full recording + moderation [21]
everywhere             Layer 5 alerts, clearly labelled as detection
```

The pattern worth internalising: **the answer to "prevent this command" is
usually "do not grant a shell," not "filter the shell."** Filtering a shell you
have already granted is the weakest option available and the one that feels
safest.

## Open questions

- Do we write our own eBPF LSM programme, or depend on Tetragon? (Leaning
  Tetragon — this is deep kernel work and they have done it.)
- Should `operations` support composition (an operation calling a script with
  validated params), or stay strictly argv arrays?
- Sudoers rendering conflicts with configuration management that owns
  `/etc/sudoers.d/`. Detect and refuse, or take ownership of a namespaced file?
- Does statement-level database policy belong here or in [23](23-target-types.md)?
- Command requests: should a rejected command be retryable as an edited version,
  or must an edit be a new request? (New request — an edit invalidates the review.)
- Should multi-host command requests support staged rollout (canary → wave 2 →
  rest) with a checkpoint between waves?
