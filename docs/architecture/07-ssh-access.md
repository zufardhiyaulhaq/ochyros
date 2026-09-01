# 07 — SSH / VM Console Access

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: Ship **two session protocols** behind the same handler interface:
> a **native protocol over QUIC streams** as the default, and the **SSH wire
> protocol** as a compatibility mode for OpenSSH tooling. The agent terminates
> both itself — it never requires `sshd`.

## "SSH" here means the protocol, not OpenSSH

**The agent does not need OpenSSH installed.** It implements the SSH wire protocol
in-process using a Go library. No `/usr/sbin/sshd`, no port 22, no `/etc/ssh`, no
openssh package, no shelling out to `ssh`.

A distroless container with a shell and `/dev/ptmx` runs it fine. What the agent
actually needs from the host:

```
/dev/ptmx + devpts mounted     to allocate a PTY
a binary to exec               a shell, or anything else
the ability to setuid          or run as the target user already
```

The only mode that needs OpenSSH installed is **agentless**, which is an opt-in
on-ramp for hosts you cannot put an agent on. See
[15](15-host-identity-and-pam.md) for minimal-host support.

## What a "shell stream" actually is

Two facts, and once you have both the design is obvious.

### 1. A stream is a `net.Conn`

Not a file, not a message queue. A bidirectional byte channel with an independent
lifetime, virtualized over one transport connection. Both `quic.Stream` and
`yamux.Stream` present as `net.Conn`. Ten streams over one connection behave like
ten separate TCP connections.

### 2. A shell, from the network's point of view, is also just a byte channel

When bash runs in a terminal, its stdin/stdout/stderr are wired to a
**pseudoterminal** — a kernel device with two ends:

```
   ┌──────────────┐                        ┌──────────────┐
   │  PTY MASTER  │◀─── kernel plumbing ──▶│  PTY SLAVE   │
   │   (an fd)    │                        │  /dev/pts/3  │
   └──────┬───────┘                        └──────┬───────┘
          │                                       │
   the agent holds this            bash's stdin/stdout/stderr.
                                   bash believes it is a real terminal:
                                   echo, line discipline, Ctrl-C→SIGINT,
                                   window size, colors.
```

**Whatever you `write()` to the master arrives at bash as keystrokes. Whatever
bash prints comes out of the master as bytes.**

So a shell *is* a file descriptor. And a stream is effectively a file descriptor.
The agent's job is to connect them:

```go
stream, _ := tunnel.AcceptStream()                        // a net.Conn
ptmx, _ := pty.Start(exec.Command("/bin/bash", "-l"))     // the master fd

go io.Copy(ptmx, stream)   // network bytes → keystrokes
go io.Copy(stream, ptmx)   // shell output  → network bytes
```

**That is a working remote shell.** Four lines. Raw-mode `nc` against it gives a
real bash prompt with tab completion and colors.

## So why do we need SSH at all?

Because raw bytes cannot express **out-of-band** information. The byte stream is
fully occupied carrying terminal data. Everything below needs its own channel:

- "my terminal is 120×40" — and the user just resized to 100×30
- `TERM=xterm-256color`
- run `ls -la` and exit (exec) vs give me an interactive shell (shell)
- the command exited with status 137
- stderr, kept separate from stdout
- also open an SFTP session on this same connection
- port forwarding, agent forwarding

So we need a framing layer that multiplexes control alongside data. SSH's
connection protocol (RFC 4254) is exactly that.

```
what's on the wire inside one "alice's shell" stream:

  ──▶ CHANNEL_OPEN          "session"
  ◀── CHANNEL_OPEN_CONFIRM
  ──▶ CHANNEL_REQUEST       "pty-req"  term=xterm-256color 120x40
  ──▶ CHANNEL_REQUEST       "shell"
  ──▶ CHANNEL_DATA          "l"                     ← alice types
  ◀── CHANNEL_DATA          "l"                     ← echo
  ──▶ CHANNEL_DATA          "s\r"
  ◀── CHANNEL_DATA          "bin  etc  var\r\n$ "
  ──▶ CHANNEL_REQUEST       "window-change" 100x30  ← resized
  ◀── CHANNEL_REQUEST       "exit-status" 0
  ◀── CHANNEL_CLOSE
```

`CHANNEL_DATA` is copied to and from the PTY master. Everything else is control.

## Two protocols, one handler interface

We are already inside mTLS with hybrid PQC key exchange
([16](16-cryptography.md)). Running SSH inside it means doing key exchange and
encryption **twice**. And now that QUIC gives us native stream multiplexing
([02](02-transport-and-multiplexing.md)), SSH's channel layer is redundant too.

| | **Native protocol** | **SSH wire protocol** |
|---|---|---|
| Multiplexing | Framed sub-streams inside one e2e TLS session | SSH channels |
| Crypto | One end-to-end TLS 1.3, client↔agent | SSH's own, client↔agent |
| Safe vs a compromised proxy | ✅ can't read, tamper, or impersonate | ✅ same — SSH self-secures |
| `ssh` / `scp` / `rsync` interop | ❌ | ✅ Via `ProxyCommand` |
| VS Code Remote-SSH, JetBrains Gateway | ❌ | ✅ |
| SFTP, port forwarding | Build each | Free |
| Implementation | ~200 lines of framing | `x/crypto/ssh` |
| Protocol surface to audit | Small | Larger |

**Decision: ship both**, as two `ProtocolHandler` implementations
([13](13-extensibility.md)).

- **Native is the default** for `och ssh`. It drops the SSH transport and channel
  layers, but still runs inside an **end-to-end mTLS 1.3 session to the agent** —
  which is what proves the client holds the user key and keeps the session
  unreadable to the proxy ([02](02-transport-and-multiplexing.md)). That
  end-to-end TLS is mandatory; what we avoid is the *additional* SSH-in-TLS
  doubling.
- **SSH is the compatibility mode**, selected by `och proxy ssh` for
  `ProxyCommand` and by anything speaking OpenSSH.

This is not gold-plating: the OpenSSH interop is the single biggest adoption
unlock ([11](11-client.md)), and the native protocol is a few hundred lines on top
of a standard TLS server on a relayed tunnel stream. Refusing to choose costs
less than choosing wrong.

### Native protocol sketch

The session is **one end-to-end mTLS 1.3 channel to the agent**
([02](02-transport-and-multiplexing.md) — this is the possession proof and the
tamper protection). Inside it, logical channels are lightweight framed
sub-streams:

```
tag 0   control   JSON messages: Start, Resize, Signal, Exit
tag 1   stdin     raw bytes
tag 2   stdout    raw bytes
tag 3   stderr    raw bytes  (only when no PTY — a PTY merges them)
```

These cannot be per-fd QUIC streams end-to-end: the session is relayed through
the proxy over a single tunnel stream, so multiplexing is framed within the one
TLS channel. HOL isolation *between different sessions* comes from the QUIC
tunnel ([09](09-proxy-topology.md)); within one interactive session it is a
non-issue.

```go
type Control struct {
    Type string          // "start" | "resize" | "signal" | "exit"
    Start *struct {
        Login string; Command []string; PTY bool
        Term string; Cols, Rows uint16; Env map[string]string
    }
    Resize *struct{ Cols, Rows uint16 }
    Signal *struct{ Name string }
    Exit   *struct{ Status int; Signal string }
}
```

Everything the SSH connection protocol expresses, without the transport layer we
do not need.

### What you need to understand about SSH (compatibility mode)

| Layer | Needed? |
|---|---|
| RFC 4253 transport — kex, ciphers, MACs | ❌ `x/crypto/ssh` handles it entirely |
| RFC 4252 auth — `PublicKeyCallback`, `ssh.Certificate`, principals, validity | ✅ Yes. An afternoon. |
| RFC 4254 connection — channels, `pty-req`, `shell`/`exec`, `window-change`, `exit-status` | ✅ Yes. An afternoon. |

## Compatibility mode: the agent IS the SSH server

**No local dial. Nothing listening on port 22. `sshd` is not installed, used, or
required.** The agent performs the server side of the SSH handshake directly on a
tunnel stream.

> SSH compat mode is **already possession-safe** without the passthrough
> machinery the native and kube paths need — because SSH authenticates and
> encrypts end-to-end between the client and the agent. A compromised proxy
> relaying these bytes can neither impersonate the user (userauth needs the
> private key) nor read/tamper the session (SSH has its own integrity). SSH *is*
> the end-to-end secure layer here. See [02](02-transport-and-multiplexing.md).

```
stream ──▶ agent's in-process x/crypto/ssh server ──▶ forkpty ──▶ bash
```

```go
func (a *Agent) handleSSH(stream net.Conn, req DialRequest) error {
    cfg := &ssh.ServerConfig{
        PublicKeyCallback: a.checkUserCert,   // validate against User CA + RBAC
    }
    cfg.AddHostKey(a.hostSigner)              // signed by the Host CA

    conn, chans, reqs, err := ssh.NewServerConn(stream, cfg)
    if err != nil { return err }
    go ssh.DiscardRequests(reqs)

    for ch := range chans {
        if ch.ChannelType() != "session" {
            ch.Reject(ssh.UnknownChannelType, "")
            continue
        }
        go a.serveSession(conn, ch)
    }
    return nil
}
```

### Starting the shell

```go
cmd := exec.Command(shell, "-l")
cmd.Env = []string{
    "HOME=" + u.HomeDir, "SHELL=" + shell, "USER=" + u.Username,
    "TERM=" + ptyReq.Term, "PATH=/usr/local/bin:/usr/bin:/bin",
    "OCHYROS_SESSION_ID=" + sessionID,
}
cmd.Dir = u.HomeDir
cmd.SysProcAttr = &syscall.SysProcAttr{
    Setsid:  true,
    Setctty: true,
    Credential: &syscall.Credential{
        Uid: uid, Gid: gid, Groups: supplementaryGroups,   // ← drop privileges
    },
}
ptmx, err := pty.Start(cmd)          // github.com/creack/pty → forkpty(3)
defer ptmx.Close()

go io.Copy(ptmx, channel)                                   // keystrokes in
go io.Copy(io.MultiWriter(channel, recorder), ptmx)         // out, TEED to the recorder
```

That `io.MultiWriter` is the entire session recording implementation. It is the
strongest argument for terminating SSH at the agent rather than the proxy — see
[10](10-audit-and-recording.md).

### Channel requests to handle

| Request | Action |
|---|---|
| `pty-req` | Parse term + dimensions + modes. Allocate the PTY. |
| `shell` | Start the login shell. |
| `exec` | Start `sh -c <cmd>`. **Audit the command string.** |
| `subsystem` (`sftp`) | Start the in-process SFTP server. RBAC-gated separately. |
| `window-change` | `TIOCSWINSZ` ioctl on the PTY master. |
| `signal` | Forward to the process group. |
| `env` | **Allowlist only.** Never pass arbitrary env through. |
| `exit-status` | Send on process exit. |

### Non-session channels

| Channel type | Gate |
|---|---|
| `direct-tcpip` (local port forward) | `port_forwarding` + **target allowlist** — default off |
| `forwarded-tcpip` (remote forward) | Default off |
| `auth-agent@openssh.com` | `forward_agent` — default off |
| `x11` | Not supported |

### Port forwarding: supported, but restricted by target

Port forwarding is genuinely needed — database GUI clients, local development
against remote services, debuggers. **We support it** ([D-68](../DECISIONS.md)).

But a boolean is the wrong granularity, because it is the difference between "you
may tunnel to Postgres" and "you may tunnel anywhere in the VPC":

```yaml
kind: role
spec:
  allow:
    port_forward_targets:
      - { hosts: ['db-*.internal'], ports: ['5432'] }
      - { hosts: ['redis-*.internal'], ports: ['6379'] }
  options:
    port_forwarding: true
```

Deny wins here too — a `deny.port_forward_targets` entry blocks a host regardless
of allows.

> **Port forwarding is an audit hole by nature:** it tunnels arbitrary bytes
> through a recorded session, and the recording shows nothing useful about them.
> The mitigations are the target allowlist above and a **per-connection audit
> event** — never a claim that the traffic is recorded.

```json
{"event":"port_forward","session_id":"01HQ…","user":"alice",
 "remote_host":"db-prod-3.internal","remote_port":5432,
 "bytes_in":81920,"bytes_out":2048,"duration_ms":45120}
```

Off by default. Turning it on is a deliberate act, per role.

## Agentless mode: proxy to an existing `sshd`

For fleets where installing an agent is not yet possible.

```
stream ──▶ agent ──▶ net.Dial("tcp","127.0.0.1:22") ──▶ sshd ──▶ forkpty ──▶ bash
```

```
# /etc/ssh/sshd_config
TrustedUserCAKeys /etc/ssh/ochyros_user_ca.pub
```

`sshd` then natively accepts our user certs — no PAM module, no patching. Note
this requires issuing **SSH-format** certs in addition to X.509 for these hosts,
the one exception to the X.509-only rule in [03](03-identity-and-pki.md).

| | Native | Agentless |
|---|---|---|
| Install an agent | Required | Not required |
| Session recording | At the agent, one line | Requires the **proxy** to terminate and re-establish SSH |
| Proxy holds a user-impersonating key | ❌ No | ✅ **Yes — security downgrade** |
| Fine-grained RBAC context | Full | Limited to what the cert encodes |
| Port forwarding control | Ours | `sshd`'s |

**If we ship recording for agentless mode, the proxy must hold a key that can
impersonate any user to `sshd`.** That contradicts the core property in
[06](06-authorization.md). Ship agentless *without* recording by default, document
the trade-off loudly, and require an explicit opt-in flag for recording-proxy mode.

## Session recording, joining, moderation

**Recording** — tee the PTY output. Format and storage in
[10](10-audit-and-recording.md).

**Joining** — a second client attaches to a live session. The agent fans the PTY
output out to N writers and merges input from writers holding a write role.

```yaml
join_sessions:
  - roles: ['auditor']
    kinds: ['ssh', 'k8s']
    modes: ['observer']       # observer | moderator | peer
```

**Moderation** — `require_session_join` forces a moderator to be present before
the session starts, and terminates it if they leave. This is the control for
break-glass production access.

## OpenSSH interop for clients

The client does not need to reimplement SSH. Emit an OpenSSH config:

```
# ~/.ssh/config  (generated by: och config ssh)
Host *.ochyros.example.com
  ProxyCommand och proxy ssh --cluster=acme %h:%p
  IdentityFile ~/.ochyros/keys/acme/alice
  CertificateFile ~/.ochyros/keys/acme/alice-cert.pub
  PubkeyAuthentication yes
```

Now plain `ssh`, `scp`, `rsync`, `git`, VS Code Remote-SSH, and Ansible all work
unmodified. This is a significant adoption unlock — prioritize it.

## Open questions

- SFTP: implement in-process (`pkg/sftp`) or shell out? In-process gives per-path RBAC.
- Do we need `ssh-agent` forwarding at all, or does it exist only to enable
  behavior we would rather forbid?
- Recording format for non-PTY `exec` — same stream, or structured?
