# M3b — Native Session Protocol + `och ssh` Design

**Status:** approved (brainstorm), not yet implemented.
**Milestone:** M3b — the native-protocol slice of M3 (SSH / VM console; see `docs/MILESTONE.md`, M3). Builds on M3a (routing groundwork, `hostid` PTY/privilege-drop core, SSH-compat server) and M2d (`och login` user identity).
**Architecture references:** `docs/architecture/07-ssh-access.md` (§ "Native protocol sketch"), `docs/architecture/02-transport-and-multiplexing.md`; decisions D-04, D-35.

## 1. Goal & scope

Ship the **default** M3 session protocol: `och ssh alice@node-7` opens a real interactive shell over an **end-to-end mTLS 1.3 channel to the agent**, relayed by the proxy. The agent — not the proxy — terminates the client's mTLS and authenticates the X.509 user cert; that termination IS the possession proof and keeps the session unreadable/untamperable by the proxy (D-04). Inside the one TLS channel, a lightweight framed protocol carries control + stdin + stdout.

**In scope (this slice):**
- `internal/session`: the **native protocol** — a tag+length **frame codec**, the `Control` messages (Start/Resize/Signal/Exit), the **agent half** (`Serve`: terminate client mTLS, run the session via `hostid`), and the **client half** (`RunSession`: dial, handshake, stream, resize, exit).
- Proxy routing of `Protocol:"session"` (the proxy stays a dumb relay); agent dispatch of `"session"` streams.
- `och ssh [user@]node [command]` — the interactive client (raw local terminal, `SIGWINCH`→resize, exit status).
- Native-session metrics + audit events; unit + in-process integration tests; a demo.

**Authorization (M3b):** the agent accepts any **valid X.509 user cert** (chains to the User CA) and runs the requested OS login — **no per-login RBAC yet** (M4), identical to M3a. The OS login comes from `Control.Start.Login`; `hostid.Resolve` (require mode) resolves it.

**PTY decision:** M3b runs **both** interactive shells and `command` execution over a **PTY** (`ssh -t` semantics; stdout/stderr merged on tag 2), reusing `hostid.Start` unchanged. **Non-PTY exec with separate stderr (tag 3) is deferred** — the protocol reserves the tag.

**Explicitly out of scope (later):** non-PTY exec / tag-3 stderr; SFTP, port-forwarding (D-68), agent/x11 forwarding; recording (M6; the `hostid` `io.Writer` seam is already present); session joining/moderation (M7); PAM + NSS-directory + provisioning modes (M3c); per-login RBAC (M4). SSH-compat mode (M3a) is unchanged and coexists.

## 2. Architecture

```
och ssh alice@node-7
  enroll.LoadIdentity(dir) → id.TLS (X.509 user cert from `och login`)
  dial proxy → ClientHello{Protocol:"session", Node:"node-7"}
     proxy: registry[node-7] → agent tunnel; OpenStream; DialRequest{Protocol:"session"}; relay bytes, never reads   ← D-04
        agent: DialRequest.Protocol=="session" → session.Serve(prefixConn)
               tls.Server(stream): present host cert; RequireAndVerifyClientCert vs User CA root  ← terminates client mTLS = possession proof
  client: tls.Client(stream): present id.TLS; InsecureSkipVerify + custom verify (chain→CA root AND leaf SPIFFE id == host/node-7)
  ── inside the one e2e mTLS 1.3 channel: framed protocol ──
  → frame(tag0 control{Start: Login:"alice", PTY:true, Term, Cols, Rows, Env})
  stdin →frame(tag1)          frame(tag2)→ stdout          (tag3 stderr reserved; PTY merges)
  → frame(tag0 control{Resize}) on SIGWINCH    → control{Signal}    ← control{Exit: status}
        agent: control{Start} → hostid.Resolve("alice") + hostid.Start(PTY) → pipe frames↔PTY; Resize→setsize; ← Exit on process exit
```

**New/changed packages:**

| Package | Responsibility |
|---|---|
| `internal/session/frame.go` | frame codec: `[tag uint8][len uint32 BE][payload]`, `MaxFrame`, a mutex-guarded `frameWriter` |
| `internal/session/control.go` | `Control`/`StartMsg`/`ResizeMsg`/`SignalMsg`/`ExitMsg` (JSON, tag-0 payload) |
| `internal/session/server.go` | `Serve` — agent half: terminate mTLS, run via `hostid`, pump frames |
| `internal/session/client.go` | `RunSession` + `TerminalControl` interface + `ClientConfig` — client half |
| `internal/agent` (agent.go/run.go) | `SessionHandler` iface + `Config.Session`/`Options.Session` + dispatch `Protocol=="session"` |
| `internal/proxy/registry.go` | `route` accepts `"session"`; the routed handler writes `DialRequest{Protocol: hello.Protocol}` |
| `cmd/och/ssh.go` | `och ssh [user@]node [command]` (x/term raw terminal + resize) |
| `cmd/ochyros/agent.go` | build the session server TLS from `id` + thread into `Options.Session` |
| `internal/telemetry` | native-session metrics |

**Reused unchanged:** `internal/hostid` (`Resolve`/`Start`/setsize — the PTY + privilege-drop + env-allowlist core), the proxy registry + `PeerIdentity` routing, `enroll.LoadIdentity`/`Identity`, the CA root, `wire.ClientHello`/`DialRequest` + the agent's `prefixConn` preamble handling.

**New dep:** `golang.org/x/term` (pure-Go) — client raw-terminal mode + `GetSize`.

## 3. Frame codec (`internal/session/frame.go`)

```go
const (
    TagControl uint8 = 0
    TagStdin   uint8 = 1
    TagStdout  uint8 = 2
    TagStderr  uint8 = 3
)
const MaxFrame = 1 << 20 // 1 MiB per frame — bounds a peer's allocation

type Frame struct { Tag uint8; Payload []byte }

// WriteFrame writes [tag][len uint32 BE][payload]; ReadFrame reads one, len<=MaxFrame.
func WriteFrame(w io.Writer, tag uint8, payload []byte) error
func ReadFrame(r io.Reader) (Frame, error)

// frameWriter serializes concurrent WriteFrame calls on one conn (both halves have
// concurrent producers — interleaved partial frames would corrupt the stream).
type frameWriter struct { mu sync.Mutex; w io.Writer }
func (fw *frameWriter) write(tag uint8, payload []byte) error
```
Reads are a single per-conn loop that dispatches by tag; only writes need the mutex.

## 4. Control messages (`internal/session/control.go`)

```go
type Control struct {
    Type   string     `json:"type"`             // "start" | "resize" | "signal" | "exit"
    Start  *StartMsg  `json:"start,omitempty"`
    Resize *ResizeMsg `json:"resize,omitempty"`
    Signal *SignalMsg `json:"signal,omitempty"`
    Exit   *ExitMsg   `json:"exit,omitempty"`
}
type StartMsg  struct { Login string; Command []string; PTY bool; Term string; Cols, Rows uint16; Env map[string]string }
type ResizeMsg struct { Cols, Rows uint16 }
type SignalMsg struct { Name string }
type ExitMsg   struct { Status int; Signal string }
```
A control frame is `TagControl` with a JSON `Control` payload. Helpers `writeControl(fw, Control)` / `readControl(payload) (Control, error)`.

## 5. Agent half (`internal/session/server.go`)

```go
// Serve terminates the client mTLS on stream (serverTLS presents the agent host cert and
// RequireAndVerifyClientCert vs the User CA root), reads control{Start}, runs the session
// via hostid, and pumps frames. allowEnv is the env allowlist; sessionID threads audit.
func Serve(stream net.Conn, serverTLS *tls.Config, allowEnv []string, m *telemetry.Metrics, sessionID string) error
```
Steps: `tls.Server(stream, serverTLS)`, handshake; extract the verified client user SPIFFE id from `ConnectionState().VerifiedChains[0][0]` (audit only). Read the first frame — must be `control{Start}`; else protocol error. `hostid.Resolve(Start.Login)` (deny→`control{Exit{Status:1}}` + audit `denied`). `hostid.Start(SessionSpec{Command, PTY, Term, Cols, Rows, SessionID, Env})`. Then concurrently: a read loop (`tag-1`→ptmx; `control{Resize}`→setsize; `control{Signal}` deferred/ignored in M3b) and `ptmx`→`tag-2` frames; on process exit send `control{Exit{Status}}` and close. Audit `session.start`/`session.end`; metrics on outcome (ok/denied/error) + active gauge + duration.

## 6. Client half (`internal/session/client.go`)

```go
type TerminalControl interface {
    MakeRaw() (restore func(), err error) // no-op restore when stdin isn't a tty
    Size() (cols, rows uint16, err error)
    OnResize(cb func(cols, rows uint16)) (stop func())
}
type ClientConfig struct {
    ProxyAddr, Node, Login string
    Command                []string
    IdentityDir            string
    Stdin                  io.Reader
    Stdout, Stderr         io.Writer
}
// RunSession dials the proxy, establishes the e2e mTLS session to the agent, runs the
// native protocol, and returns the remote exit status. The terminal is restored on every
// return path.
func RunSession(ctx context.Context, cfg ClientConfig, term TerminalControl) (status int, err error)
```
`TerminalControl` is injected so the whole client is testable with a fake (no real tty). Steps: `enroll.LoadIdentity(IdentityDir)`; dial `ProxyAddr` + `wire.WriteClientHello{Protocol:"session", Node}`; `tls.Client` presenting `id.TLS` with `InsecureSkipVerify:true` + a custom `VerifyPeerCertificate` that (a) verifies the presented chain against a pool built from `id.CABundlePEM` and (b) checks the leaf's single SPIFFE URI == `spiffe://<td>/host/<Node>`; handshake. Interactive (no `Command`, stdin is a tty): `term.MakeRaw()` (defer restore), `term.Size()`. Send `control{Start{Login, Command, PTY:true, Term:os.Getenv("TERM"), Cols, Rows}}`; `term.OnResize` → `control{Resize}`. Pump `Stdin`→`tag-1` and `tag-2`→`Stdout` / `tag-3`→`Stderr`; on `control{Exit}` restore + return `Status`.

## 7. `och ssh` (`cmd/och/ssh.go`)

`och ssh [user@]node [command...] [--proxy 127.0.0.1:8022] [--identity-dir ./user-identity]`. `user@node` → `Login=user`; bare `node` → `Login` = the local `os/user.Current().Username`. Build a real `TerminalControl` over `golang.org/x/term` (`term.IsTerminal`/`MakeRaw`/`GetSize`; `OnResize` via `signal.Notify(SIGWINCH)`); when stdin is not a terminal, `MakeRaw` is a no-op and `Size` returns 80×24. Call `RunSession`; `os.Exit(status)`.

## 8. Proxy routing + agent dispatch

- `internal/proxy/registry.go`: `route` accepts `hello.Protocol ∈ {"ssh","session"}`; the routed handler writes `wire.DialRequest{Protocol: hello.Protocol, RequestID: hello.RequestID}` (generalized — still a dumb relay, D-04). `"tcp"` stays on the M1 fixed-upstream path.
- `internal/agent`: add `SessionHandler` interface (`Serve(stream net.Conn, sessionID string) error`), `Config.Session`/`Options.Session`, and a `Protocol=="session"` branch in `handle` (mirrors the existing `"ssh"` branch: the `prefixConn` presenting the buffered preamble bytes then the raw stream).
- `cmd/ochyros/agent.go`: build the session server's `serverTLS` (present `id.TLS`, `ClientAuth: RequireAndVerifyClientCert`, `ClientCAs` from `id.CABundlePEM`, `MinVersion TLS1.3`, `X25519MLKEM768`), wrap it in a tiny adapter satisfying `SessionHandler` that calls `session.Serve`, and pass it as `Options.Session`.

## 9. Telemetry & audit

- **Metrics** (mirroring the M3a ssh-session metrics, added to `telemetry.Metrics`): `ochyros_native_sessions_total{result}`, `ochyros_native_sessions_active`, `ochyros_native_session_duration_seconds`.
- **Audit** (logged): `session.start` `{session_id, protocol:"native", user, host_id, login, host_identity{...}, pty}`, `session.end` `{session_id, exit_status, duration_ms}`, and auth allow/deny with a reason (D-09).

## 10. Security invariants (tested)

- The proxy **relays ciphertext** and never terminates or reads the native session (D-04); it routes on the `ClientHello` metadata only.
- The **agent** terminates the client mTLS and accepts only an X.509 user cert that **chains to the User CA** (possession proof); a wrong-CA / non-chaining client cert is rejected at the handshake.
- The **client** rejects an agent whose host cert does not chain to the CA root **or** whose SPIFFE id != the requested node — a compromised proxy cannot impersonate the node.
- Privilege drop + env allowlist happen at the agent via the unchanged `hostid` core.
- The frame codec bounds every payload to `MaxFrame`; concurrent frame writes are serialized (no interleave corruption).

## 11. Testing

- **`frame`:** round-trip per tag; a `len > MaxFrame` header is rejected; concurrent `frameWriter.write` from N goroutines yields only whole, well-formed frames (a reader re-reads them intact).
- **`session` (server+client in-process):** a socketpair between client and agent, both wrapping a test CA's certs. `command "echo hi"` → `Stdout` contains "hi", status 0. Interactive: write to `Stdin` → echoed on `Stdout`. `Resize` → the agent calls setsize (a test hook records the dims). **Adversarial:** a client cert signed by a different CA → the agent handshake fails; an agent host cert with the wrong SPIFFE id → the client's verifier rejects.
- **`proxy`:** `route` resolves `"session"` to the node's tunnel; `"tcp"` still hits the M1 path; an unknown protocol errors.
- **`agent`:** `handle` dispatches a `"session"` preamble to the `Session` handler (stub), not the tcp path.
- **Integration (in-process, mirrors M3a `TestSSHEndToEnd`):** an enrolled agent (host cert) → tunnel → proxy → `RunSession` (with a dual-issued user identity) → `command "echo hi"` → status 0; and an interactive-echo smoke.
- **Demo doc** `docs/demo/m3b-och-ssh.md`: real binaries — `och login`, then `och ssh <user>@node-7` gives an interactive shell (colors, tab completion, correct resize), and `och ssh node-7 'echo hi'` → `hi`.

## 12. Within-M3b build order

1. `internal/session/frame.go` + `control.go` (codec + Control types) + tests.
2. `internal/session/server.go` (agent `Serve`) + tests (socketpair + test CA + hostid).
3. `internal/session/client.go` (`RunSession` + `TerminalControl`) + tests (fake terminal, client↔server in-process).
4. `internal/proxy` `"session"` routing + `internal/agent` `Session` dispatch + tests.
5. `cmd/och/ssh.go` (x/term) + `cmd/ochyros/agent.go` session-server wiring.
6. in-process integration test + native-session metrics + `docs/demo/m3b-och-ssh.md`.

## 13. Global constraints (inherited)

Module `github.com/zufardhiyaulhaq/ochyros`, **go 1.25**; **`CGO_ENABLED=0`** stays buildable (x/term is pure-Go; the cgo NSS/PAM path remains M3c). New external dep limited to `golang.org/x/term`. Two-tier CA + generation extension unchanged; trust domain immutable. Locked invariants hold — agents accept no inbound (D-02); the proxy never terminates a user session's TLS or asserts identity (D-03/D-04); no long-lived credentials (D-05); deny wins (D-08). Telemetry + audit ship in-slice; `go test -race` green. **NO COMMIT** — all work stays uncommitted; the user commits the slice manually.
