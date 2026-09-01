# 15 — Host Identity, NSS & PAM

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: The agent resolves the target OS user through **NSS**, so any
> directory the host already trusts (FreeIPA, AD, LDAP via SSSD) works with no
> Ochyros-specific integration. **PAM account+session stages** are invoked by
> default. Host user auto-provisioning is available but off by default.

## The gap this closes

[07](07-ssh-access.md) says "look up the OS user and drop privileges." That hides
several real questions:

- What if `alice` does not exist as a POSIX user on this host?
- Who creates her home directory?
- Where do supplementary groups come from?
- How does `auditd` correlate kernel-level events back to *her*, not to `sshd`?
- What if the host's own directory (FreeIPA HBAC) says she may not log in here?

Ochyros authorizes **whether alice may open a session**. The host still has its own
opinion about **what alice is** once she is in. Both must be satisfied.

```
  Ochyros RBAC                    Host identity
  ───────────                    ─────────────
  may alice reach                who is alice on
  this node, as login X?         this box? (uid, gid,
  [06]                           groups, home, shell)
        │                              │
        └──────────► agent ◄───────────┘
                       │
                 forkpty as that uid
```

## User resolution: NSS does the work

The agent calls `user.Lookup(login)`, which goes through **NSS**
(`/etc/nsswitch.conf`). If the host is enrolled in a directory, that lookup
already resolves directory users:

```
# /etc/nsswitch.conf on a FreeIPA-enrolled host
passwd:  files sss
group:   files sss
shadow:  files sss
```

**This is why there is no "FreeIPA connector" to build.** SSSD is already
answering `getpwnam("alice")`. The agent inherits it for free.

> `os/user` in Go uses cgo for NSS by default, but a `CGO_ENABLED=0` static
> binary falls back to **parsing `/etc/passwd` directly**, which silently misses
> every SSSD/LDAP user. Either build with cgo, or call `getent passwd` /
> libnss via a helper. **This will bite you** — it fails only on directory-joined
> hosts, which are exactly the enterprise ones.

### Provisioning modes

| Mode | Behavior | Use for |
|---|---|---|
| `require` **(default)** | User must already exist. Reject with a clear message if not. | Config-managed fleets |
| `directory` | Resolve via NSS/SSSD. Nothing to create. | FreeIPA, AD, LDAP shops |
| `create` | Create the OS user on demand from cert traits; add to configured groups | Immutable / autoscaled infra |
| `create-ephemeral` | As `create`, then **delete the user and home on session end** | CI runners, untrusted multi-tenant |
| `shared` | Everyone logs in as a fixed account (`ubuntu`) | Legacy. Attribution comes only from recording. |

```yaml
# role
options:
  create_host_user_mode: create
  create_host_user_groups: ['docker', 'wheel']
  create_host_user_shell: /bin/bash
  create_host_user_default_shell: /bin/sh
```

`create` mode writes to `/etc/passwd` and `/etc/group`, so it needs the agent to
run as root and it conflicts with configuration management that owns those files.
Document the conflict; it is a common support issue.

> **`shared` mode destroys per-user attribution at the OS layer.** `auditd`,
> file ownership, and process accounting all show `ubuntu`. Session recording
> partially compensates, but a compromised host's own logs will not tell you who
> did what. Discourage it.

## PAM

PAM is how a Linux host expresses "what happens when a user starts a session" —
home directory creation, resource limits, `loginuid` for audit correlation,
`pam_access` host restrictions, SELinux context, session logging.

**Teleport supports PAM, and so should we.** Without it, sessions bypass every
host-level policy the operator configured.

```yaml
# agent config
ssh_service:
  pam:
    enabled: true
    service_name: ochyros          # → /etc/pam.d/ochyros
    use_pam_auth: false           # ← see below
    environment:
      OCHYROS_USER: "{{.Username}}"
```

### Which PAM stages, and why

| Stage | Call | Run it? | What it gives you |
|---|---|---|---|
| **auth** | `pam_authenticate` | ❌ **Off by default** | Password/OTP check. **Redundant** — we already authenticated by certificate. Enabling it means the user is challenged twice. |
| **account** | `pam_acct_mgmt` | ✅ **Yes** | Host-level authorization: `pam_access`, FreeIPA **HBAC rules**, account expiry, `pam_time`. The host's own veto. |
| **session** | `pam_open_session` / `pam_close_session` | ✅ **Yes** | `pam_mkhomedir` (home dir), `pam_limits` (ulimits), `pam_loginuid` (**audit correlation**), `pam_systemd` (a real session scope), SELinux context |

```
/etc/pam.d/ochyros
────────────────────────────────────────────────
account    required     pam_access.so
account    sufficient   pam_sss.so              ← FreeIPA HBAC evaluated here
account    required     pam_unix.so

session    required     pam_loginuid.so         ← auditd can attribute actions
session    required     pam_limits.so
session    optional     pam_mkhomedir.so skel=/etc/skel umask=0022
session    optional     pam_sss.so
session    required     pam_unix.so
```

**`pam_loginuid` matters more than it looks.** It sets the kernel's immutable
`loginuid` on the session's process tree, which is what lets `auditd` attribute a
`setuid` or a file write back to the human. Without it, host-level audit and
Ochyros's session recording cannot be correlated, and you have two disconnected
stories about the same event.

### Account-stage failure is a denial

If `pam_acct_mgmt` fails, **reject the session** — do not log a warning and
continue. FreeIPA HBAC saying "alice may not log into `db-prod-3`" is a real
authorization decision made by a system the operator chose to trust.

This means access is the **intersection** of two policies:

```
effective access = Ochyros RBAC ∩ host PAM/HBAC
```

Surface this clearly in the denial message, or you will get bug reports saying
"Ochyros says I have access but it doesn't work":

```
access denied on db-prod-3: host policy rejected the session
  (PAM account stage: pam_sss.so → HBAC rule denied)
  Ochyros RBAC allowed this. Contact your directory administrator.
```

### Implementation

- `github.com/msteinert/pam` — cgo bindings. **PAM requires cgo**; there is no
  pure-Go implementation, and there cannot be, because PAM modules are `.so`
  files loaded into the process.
- This forces `CGO_ENABLED=1` for the Linux agent build — which conveniently also
  fixes the NSS problem above. Ship a `nopam` build tag for a static binary
  without directory or PAM support.
- Run the PAM stack in a **separate short-lived child process** rather than in the
  agent's address space. Third-party PAM modules are arbitrary C that can leak,
  block indefinitely, or crash — do not let one take the agent down with it.
- Timeout the PAM child aggressively (10s). A hung LDAP lookup inside
  `pam_sss.so` must not wedge session establishment.

## FreeIPA: what "integration" actually means

There is no single connector. Three independent layers, each solved by an
existing mechanism:

```
┌─ 1. SSO / who is alice, globally ──────────────────────────┐
│  FreeIPA fronted by Keycloak (or any OIDC/SAML bridge)     │
│  → Ochyros auth_connector maps IPA groups → Ochyros roles    │
│  → [14] identity mapping. Nothing IPA-specific.            │
└────────────────────────────────────────────────────────────┘
┌─ 2. POSIX identity on the host ────────────────────────────┐
│  Host enrolled with `ipa-client-install`; SSSD provides    │
│  NSS. Agent's user.Lookup() resolves IPA users.            │
│  → Nothing to build. Requires cgo. See the NSS note above. │
└────────────────────────────────────────────────────────────┘
┌─ 3. Host-level authorization & session setup ──────────────┐
│  PAM: pam_sss.so evaluates HBAC rules in the account       │
│  stage; pam_mkhomedir + pam_loginuid in the session stage. │
│  → Enable PAM. Nothing IPA-specific.                       │
└────────────────────────────────────────────────────────────┘
```

The same three layers cover **Active Directory** (SSSD or winbind), plain
**LDAP**, and any other directory. Building to NSS+PAM rather than to FreeIPA
specifically is what makes that true — resist the urge to write a FreeIPA client.

### Kerberos is deliberately out of scope

FreeIPA is Kerberos-based, and users may expect ticket forwarding (GSSAPI) so
that in-session `kinit`-authenticated tools work. We do **not** support this in
v1:

- It requires forwarding a delegatable TGT, which is a credential with a much
  longer life than our session — directly against [D-05](../DECISIONS.md)
- It is a well-known lateral-movement primitive

Users needing Kerberos inside a session should `kinit` there. Revisit only with a
concrete customer requirement and a constrained-delegation design.

## Non-Linux and minimal hosts

| Host | Works? |
|---|---|
| Distroless / scratch container with a shell | ✅ Needs `/dev/ptmx` + devpts mounted. No sshd, no PAM. |
| Alpine (musl) | ✅ PAM optional; musl NSS is limited — prefer `require` mode |
| A host with no `sshd` installed | ✅ **Native mode never uses sshd.** See [07](07-ssh-access.md). |
| BSD | ⚠️ PTY and PAM differ. Not v1. |
| Windows | ⚠️ ConPTY, no PAM/NSS. Separate design. (D-62) |

**To be explicit, because it is a common misreading: "SSH access" in these docs
means the SSH *wire protocol*, not the OpenSSH *software*.** The agent is a
static-ish Go binary that implements the protocol itself.

## Audit

Emit resolved host identity on `session.start`, so the audit trail joins to
host-level logs:

```json
"host_identity": {
  "login": "alice", "uid": 1274, "gid": 1274,
  "groups": ["alice", "docker"],
  "home": "/home/alice",
  "source": "sss",             // files | sss | created | shared
  "created_by_ochyros": false,
  "pam": { "enabled": true, "service": "ochyros", "account_result": "success" },
  "loginuid": 1274             // ← the join key for auditd correlation
}
```

## Open questions

- Do we need `create-ephemeral` cleanup to be crash-safe (a reaper for users left
  behind by an agent that died mid-session)?
- Should host user creation honor uid/gid from cert traits, so uids are stable
  across an autoscaled fleet? (Yes, probably — inconsistent uids break NFS.)
- Is `pam_systemd` session registration worth the systemd dependency? (It gives
  correct `loginctl` sessions and cgroup placement.)
- Should we expose PAM `account` denial reasons verbatim, or is that an
  information leak about host policy?
