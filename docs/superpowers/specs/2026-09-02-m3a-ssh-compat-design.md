# M3a — SSH-Compat Shell + Session Routing Design

**Status:** approved (brainstorm), not yet implemented.
**Milestone:** M3a — the first slice of M3 (SSH / VM console; see `docs/MILESTONE.md`, M3). Builds on M1 (reverse tunnel) and M2 (CA, host + user identities, enrollment, renewal, `och login`).
**Architecture references:** `docs/architecture/07-ssh-access.md`, `docs/architecture/15-host-identity-and-pam.md`; decisions D-04, D-34, D-35, D-35a, D-54, D-55, D-56.

## 1. Goal & scope

Make `ssh alice@node-7.acme` — plain OpenSSH, via `ProxyCommand` — give a real interactive shell, terminated **end-to-end at the agent** (the proxy relays encrypted bytes and never sees inside, D-04). This slice also builds the **session-routing groundwork** every later M3/M5 protocol reuses: the proxy learns which agent serves which node and routes to it.

**In scope (this slice):**
- **Proxy session routing:** the agent→proxy tunnel upgraded to real **host-cert mTLS**; `Tunnel.PeerIdentity()` exposes the verified `spiffe://<td>/host/<id>`; a proxy **tunnel registry** `map[hostID]Tunnel` (replaces M1's single tunnel); a client→proxy routing preamble naming the node.
- **Agent in-process SSH server** (`x/crypto/ssh`, no `sshd`, D-35a): `PublicKeyCallback` validates the client's SSH user cert against the **SSH User CA**; PTY, shell/exec, `window-change`, `exit-status`, `signal`, env allowlist; **`require`-mode** host-user resolution (`user.Lookup`) + privilege drop (setuid).
- **SSH certificate issuance:** the user- and host-intermediate keys double as **SSH CAs**; `och login` **dual-issues** an SSH user cert; the control plane issues each agent an **SSH host cert**; both distributed via the join/renew round-trips.
- **Client CLIs:** `och proxy ssh` (the `ProxyCommand` shim) and `och config ssh` (emit `~/.ssh/config` + `known_hosts @cert-authority`).
- Telemetry + audit (`session.start`/`session.end`/`exec`, allow/deny with reason), unit + in-process integration tests, a demo with the real `ssh` binary.

**Authorization in M3a:** the agent accepts any **valid** SSH user cert (chains to the SSH User CA + within its validity window) and allows the requested OS login — **no per-login RBAC yet** (M4), mirroring M2a's "any valid cert is allowed." Empty cert principals ⇒ valid for any login.

**Explicitly out of scope (later slices):**
- **Native protocol + `och ssh`** (end-to-end mTLS client↔agent + framed sub-streams) — **M3b**.
- **PAM (account+session), NSS-directory resolution, and `directory`/`create`/`create-ephemeral`/`shared` provisioning** (`docs/architecture/15`) — **M3c** (cgo-gated).
- Session **recording** (M6; M3a leaves an `io.Writer` tee seam), **joining/moderation** (M7), **port-forwarding** (D-68), **SFTP** subsystem, **agentless** mode, **agent/x11 forwarding**.
- Per-login **RBAC**, cert principals, `och ls` (M4).

## 2. Architecture

```
ssh alice@node-7.acme            (OpenSSH; ~/.ssh/config written by `och config ssh`)
  └ ProxyCommand: och proxy ssh --node node-7       stdio ⇄ proxy client listener
       ├ writes client preamble {protocol:"ssh", node:"node-7"}, then relays raw bytes
       proxy: registry[node-7] → that agent's Tunnel; OpenStream; write DialRequest{Protocol:"ssh"}; pipe (never inspects)   ← D-04
            agent: DialRequest.Protocol=="ssh" → sshsrv.Serve(stream)
                   ssh.NewServerConn: PublicKeyCallback (SSH user cert vs SSH User CA); AddHostKey(SSH host cert)
                   session channel: pty-req → user.Lookup(alice) → forkpty as alice → /bin/bash -l
   SSH is end-to-end client↔agent: userauth needs alice's key; SSH self-secures. A compromised proxy can't read/impersonate.
```

**New/changed packages:**

| Package | Responsibility |
|---|---|
| `internal/ca` | +`SignSSHUser`/`SignSSHHost` + `SSHUserCAAuthorizedKey`/`SSHHostCAAuthorizedKey` (intermediate keys as `ssh.Signer`s) |
| `internal/tunnel` | +`Tunnel.PeerIdentity()`; tunnel listener requires+verifies the agent host cert |
| `internal/wire` | `DialRequest.Protocol=="ssh"`; new `ClientHello` (client→proxy routing preamble) |
| `internal/proxy` | tunnel **registry** `map[hostID]Tunnel`; SSH client routing by node |
| `internal/hostid` | `Resolve(login)` (`user.Lookup`, require mode) + `StartPTY` (env allowlist, privilege drop) |
| `internal/sshsrv` | the agent SSH server + session core (pty-req/shell/exec/window-change/signal/exit-status/env) |
| `internal/agent` | preamble dispatch (`"ssh"` → `sshsrv`); load SSH host cert + SSH User CA |
| `internal/login` | `och login` dual-issues the SSH user cert (added to the sealed payload) |
| `proto` + control plane | `JoinResponse`/`RenewResponse` gain `ssh_host_cert` + `ssh_user_ca` |
| `cmd/och` | `proxy ssh`, `config ssh` |
| `cmd/ochyros` | agent SSH wiring |

**Reused unchanged:** the M1 tunnel transports (QUIC/yamux) + race/reconnect, `enroll` identity persistence + `RenewLoop`, the join/renew RPCs (fields added), `ca` two-tier hierarchy, `identity.SpiffeID`.

**New deps (pure-Go, CGO stays off in M3a):** `golang.org/x/crypto/ssh` (already in the `x/crypto` module) and `github.com/creack/pty`.

## 3. SSH certificate issuance (`internal/ca` + control plane)

The **user-intermediate** and **host-intermediate** ECDSA P-384 keys (already present) double as SSH CAs via `ssh.NewSignerFromSigner`:

```go
// SignSSHUser certifies userKey as an SSH user cert (empty principals ⇒ valid for any login
// in M3a; RBAC/principals are M4), keyID = the Ochyros SPIFFE user id, signed by the user CA.
func (ca *CA) SignSSHUser(userKey ssh.PublicKey, keyID string, ttl time.Duration) (*ssh.Certificate, error)
// SignSSHHost certifies hostKey as an SSH host cert (principals = hostID), signed by the host CA.
func (ca *CA) SignSSHHost(hostKey ssh.PublicKey, hostID string, ttl time.Duration) (*ssh.Certificate, error)
func (ca *CA) SSHUserCAAuthorizedKey() []byte  // "ecdsa-sha2-nistp384 AAAA…" (user intermediate)
func (ca *CA) SSHHostCAAuthorizedKey() []byte  // host intermediate
```
`ssh.Certificate.SignCert(rand, signer)` signs; validity is `[now-5m, now+ttl]`; user certs get `CertType=UserCert` and empty `ValidPrincipals`; host certs get `CertType=HostCert` and `ValidPrincipals=[hostID]`.

**Distribution (reuses M2 round-trips):**
- `JoinResponse`/`RenewResponse` gain `ssh_host_cert` (the agent's SSH host cert, marshaled authorized-key line) and `ssh_user_ca` (the SSH User CA authorized-key line). The join/renew server mints the host cert over the CSR's public key (same key as the X.509 host cert) and fills both fields. The agent persists them beside its identity and reloads on renew — so the SSH host cert renews in lockstep with the X.509 host cert (M2c `RenewLoop`).
- `och login` dual-issues: the login `CallbackHandler`, after `SignUser` (X.509), also calls `SignSSHUser` over the same Ed25519 login key and adds the marshaled SSH cert to the sealed payload; the client writes it out (see §6).

## 4. Session routing (`internal/tunnel` + `internal/proxy` + `internal/wire`)

- **Tunnel mTLS:** the proxy's tunnel `Listener` TLS config now sets `ClientAuth=RequireAndVerifyClientCert` with `ClientCAs`=the Host CA root; the agent dials the tunnel presenting its enrolled host cert (`enroll.Identity.TLS`). (M1 threw away certs; M3a authenticates the agent to the proxy.)
- **`Tunnel.PeerIdentity() (identity.SpiffeID, bool)`** — a new interface method; QUIC and yamux tunnels each read their `tls.ConnectionState().VerifiedChains[0][0]` leaf SAN and parse the SPIFFE id. The proxy uses it as the registry key.
- **Registry:** the proxy keeps `map[hostID]Tunnel` (guarded), populated on `acceptTunnels` (from `PeerIdentity`) and pruned when a tunnel closes. The M1 single-`current`-tunnel field is replaced. The node id the client names **is** the host id (`spiffe://td/host/<hostID>` → `<hostID>`).
- **Preambles:** `wire.ClientHello{Protocol, Node, RequestID}` is written by `och proxy ssh` and read by the proxy's client handler (length-prefixed JSON, same framing as `DialRequest`, bounded by `MaxPreambleBytes`). The proxy resolves `Node`→tunnel, `OpenStream`, writes `wire.DialRequest{Protocol:"ssh", RequestID}`, and pipes. `DialRequest.Protocol` already exists; `"ssh"` is a new value. An unknown node → the proxy closes the client conn with a logged error.

## 5. Agent SSH server + host identity (`internal/sshsrv` + `internal/hostid`)

**`sshsrv.Server`** (constructed with the SSH User CA authorized key, the agent's SSH host cert `ssh.Signer`, an env allowlist, and a `hostid` resolver):
- `Serve(stream net.Conn, req wire.DialRequest, sessionID string) error`: `ssh.NewServerConn(stream, cfg)`.
  - `cfg.PublicKeyCallback`: the offered key must be an `*ssh.Certificate`, `CertType==UserCert`; validate with an `ssh.CertChecker{IsUserAuthority: matches the SSH User CA}` (`CheckCert` — signature + validity window; empty principals pass for any `conn.User()`). Reject non-certs / wrong CA / expired. Put the cert `KeyId` (Ochyros user id) into `Permissions.Extensions["ochyros-user"]` for audit.
  - `cfg.AddHostKey(hostCertSigner)`.
  - Accept only `"session"` channels; reject others. Per session, handle requests: `pty-req` (parse term + `cols/rows` + modes), `env` (allowlist only), `shell`, `exec` (`sh -c <cmd>`; audit the command), `window-change` (`pty.Setsize`), `signal` (forward to the process group), `exit-status` (send on exit). `subsystem` rejected.
- The login is `conn.User()`. Emit `session.start` (with host identity), then `session.end` (exit status + duration).

**`hostid`:**
```go
type User struct { Login string; Uid, Gid uint32; Home, Shell string; Groups []uint32; Source string }
func Resolve(login string) (*User, error)   // user.Lookup; require mode: error if absent
type SessionSpec struct { Command []string; PTY bool; Term string; Cols, Rows uint16; Env map[string]string }
func Start(u *User, s SessionSpec, allowEnv []string, out io.Writer) (ptmx *os.File, wait func() (int, error), setsize func(cols, rows uint16) error, err error)
```
`Start` builds `exec.Cmd` (`u.Shell -l` for a shell, `sh -c <cmd>` for exec), env = `HOME/SHELL/USER/LOGNAME/TERM/PATH/OCHYROS_SESSION_ID` + allowlisted, `Dir=u.Home`, and — **when the agent runs as root** — `SysProcAttr{Setsid:true, Setctty:true, Credential:{Uid,Gid,Groups}}` (the privilege drop). When not root and `u.Uid != geteuid()`, it logs a warning and runs as the current user (dev mode). `pty.Start` (creack/pty). The PTY output is copied to `out` (an `io.Writer` seam; M6 will tee a recorder here). `setsize` wraps `pty.Setsize`.

**CGO/NSS caveat (documented, not fixed here):** a `CGO_ENABLED=0` static binary's `user.Lookup` parses `/etc/passwd` directly and misses SSSD/LDAP users; M3a targets `require`-mode/local users, and the cgo NSS/PAM path is M3c.

## 6. Client CLIs (`cmd/och`)

- **`och proxy ssh --node <node> [--proxy <addr>]`** — the `ProxyCommand` shim. Dials the proxy client listener, writes `wire.ClientHello{Protocol:"ssh", Node:<node>, RequestID}`, then relays `os.Stdin→conn` and `conn→os.Stdout`. OpenSSH runs this and speaks the SSH protocol over its stdio.
- **`och config ssh [--proxy <addr>] [--domain <d>] [--keys-dir <dir>] [--out ~/.ssh/config]`** — writes a managed block (delimited by `# BEGIN ochyros`/`# END ochyros`, idempotent):
  ```
  Host *.<domain>
    ProxyCommand och proxy ssh --node %h --proxy <addr>
    IdentityFile <keys-dir>/id_ed25519
    CertificateFile <keys-dir>/id_ed25519-cert.pub
    PubkeyAuthentication yes
  ```
  and appends a `known_hosts` line `@cert-authority *.<domain> <SSH-Host-CA-authorized-key>` so plain `ssh` trusts any agent host cert (no per-node pinning). The SSH Host CA key comes from the file `och login` saved.
- **`och login`** additionally writes: `id_ed25519` (the login Ed25519 key in **OpenSSH** private-key format), `id_ed25519-cert.pub` (the dual-issued SSH user cert), and `ssh_host_ca.pub` (the SSH Host CA authorized key, carried in the sealed payload so `och config ssh` can emit the `@cert-authority` line). Native `och ssh` is M3b.

## 7. Telemetry & audit (ships in-slice)

- **Metrics:** `ochyros_ssh_sessions_total{result}`, `ochyros_ssh_sessions_active`, session-duration histogram.
- **Audit (logged; a real sink is later):** `session.start` `{session_id, user, host_id, login, host_identity{login,uid,gid,groups,home,source}, pty}`; `session.end` `{session_id, exit_status, duration_ms}`; `exec` `{session_id, command}`; and every auth allow/deny with a **reason** (D-09).

## 8. Security invariants (tested)

- The proxy **never terminates or reads** the SSH session (D-04): it routes on the client preamble (metadata) and relays ciphertext; SSH authenticates + encrypts client↔agent.
- The agent authenticates the client **only** by an SSH user cert that chains to the SSH User CA and is within validity; a non-cert key, a wrong-CA cert, or an expired cert is rejected.
- The agent tunnel is authenticated to the proxy by the agent's **host cert** (mTLS); the registry key is the **verified** SPIFFE host id, never a client-asserted value.
- Privilege is dropped to the resolved OS user (setuid) before the shell runs (when root); `env` is **allowlisted**, never passed through arbitrarily.
- Host resolution is `require` mode: an absent OS user is a clean denial, not an auto-create.

## 9. Testing

- **`ca`:** `SignSSHUser`/`SignSSHHost` produce certs that pass `ssh.CertChecker` against `SSHUserCAAuthorizedKey`/`SSHHostCAAuthorizedKey`; an expired cert fails; a cert from a different CA fails.
- **`tunnel`:** `PeerIdentity` returns the agent's SPIFFE host id over a real host-cert-mTLS tunnel (QUIC and yamux); a tunnel with no/invalid client cert is refused by the listener.
- **`wire`:** `ClientHello` round-trips; oversized preamble rejected.
- **`proxy`:** registry add/lookup/prune by hostID; the SSH route selects the tunnel for the named node; an unknown node errors cleanly; two agents register independently.
- **`hostid`:** `Resolve` of the current user; an absent user errors; `Start` runs `echo hi` (exec) → output `hi\n` + exit status 0; `setsize` changes the winsize (`TIOCGWINSZ` readback); the real setuid path is a root-only integration test (skipped when not root).
- **`sshsrv`:** an in-process `x/crypto/ssh` **client** over `net.Pipe`: a cert signed by a test SSH User CA is accepted; an unsigned key, a wrong-CA cert, and an expired cert are rejected; `exec "echo hi"` → stdout `hi` + `exit-status` 0; a `shell` with `pty-req` + `window-change`; `env` outside the allowlist dropped; a non-`session` channel rejected.
- **Integration (in-process):** an enrolled agent (host cert) dials the proxy (registry) → an `x/crypto/ssh` client holding a dual-issued SSH user cert connects via the proxy → the agent runs `exec echo hi` → status 0; the SSH host cert validates against the SSH Host CA.
- **Demo doc** (`docs/demo/m3a-ssh.md`) with the **real `ssh` binary**: `och login`, `och config ssh`, then `ssh alice@node-7.acme` → a shell (colors, tab completion, resize) and `ssh node-7.acme 'echo hi'` → `hi`.

## 10. Within-M3a build order

1. `internal/ca` SSH issuance (`SignSSHUser`/`SignSSHHost` + CA-authorized-key accessors) + tests.
2. `internal/tunnel` `PeerIdentity` + host-cert-mTLS listener/dialer + tests.
3. `internal/wire` `ClientHello` + `Protocol:"ssh"` + tests.
4. `internal/proxy` tunnel registry + SSH routing by node + tests.
5. `internal/hostid` `Resolve` + `Start`/privilege-drop + tests.
6. `internal/sshsrv` SSH server + session core + `PublicKeyCallback` + tests.
7. `proto` `ssh_host_cert`/`ssh_user_ca` fields + join/renew server minting + agent load/persist + agent preamble dispatch (`"ssh"`→`sshsrv`).
8. `internal/login` dual-issue SSH user cert; `och login` writes ssh key/cert/host-CA files.
9. `cmd/och proxy ssh` + `cmd/och config ssh`.
10. In-process integration test + `docs/demo/m3a-ssh.md`.

## 11. Global constraints (inherited)

Module `github.com/zufardhiyaulhaq/ochyros`, **go 1.25**; **`CGO_ENABLED=0`** stays buildable in M3a (cgo NSS/PAM is M3c); new external deps limited to `github.com/creack/pty` (`golang.org/x/crypto/ssh` is already in the depended-on `x/crypto` module); two-tier CA + generation extension unchanged; trust domain immutable; the locked invariants hold — agents accept no inbound (D-02), the proxy never terminates a user session's TLS or asserts identity (D-03/D-04), no long-lived credentials (D-05), deny wins (D-08); telemetry + audit ship in-slice; `go test -race` green. **NO COMMIT** — all work stays uncommitted; the user commits each slice manually.
