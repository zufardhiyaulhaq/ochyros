# 12 — Tech Stack & Roadmap

## Language: Go

Not a close call. Static binaries with no runtime dependency (agents must be
trivially deployable), first-class `crypto/tls` and `crypto/x509`, `net.Conn` as a
universal interface that lets a tunnel stream be handed to any library unmodified,
the `x/crypto/ssh` and `k8s.io/*` ecosystems, and goroutines that make 10k
concurrent connections unremarkable.

## Libraries

| Concern | Choice | Notes |
|---|---|---|
| Transport (primary) | `quic-go/quic-go` | **QUIC is the primary transport from day one** ([D-21](../DECISIONS.md)). Behind our own `Tunnel` interface. [02](02-transport-and-multiplexing.md) |
| Transport (fallback) | `hashicorp/yamux` | **Mandatory** yamux-over-TCP/443 fallback, raced with QUIC ([D-39a](../DECISIONS.md)). |
| SSH | `golang.org/x/crypto/ssh` | Server and client. Do not use a fork. |
| SSH server ergonomics | `gliderlabs/ssh` | Optional wrapper. Evaluate against using `x/crypto/ssh` directly. |
| PTY | `creack/pty` | `forkpty(3)` wrapper. Unix only — Windows needs ConPTY. |
| SFTP | `pkg/sftp` | In-process, so we can enforce per-path RBAC |
| Control-plane RPC | `google.golang.org/grpc` + protobuf | Also runs over tunnel streams |
| K8s request parsing | `k8s.io/apiserver/pkg/endpoints/request` | **Do not hand-roll.** [08](08-kubernetes-access.md) |
| K8s client | `k8s.io/client-go` | Impersonation via `rest.Config.Impersonate` |
| SPIFFE | `spiffe/go-spiffe/v2` | SVID parsing, `tlsconfig` helpers. [03](03-identity-and-pki.md) |
| CA (optional) | `smallstep/crypto` | Useful primitives; the full `certificates` server is more than we need |
| KMS signing | `crypto.Signer` + provider SDK | AWS/GCP KMS both expose a Signer |
| WebAuthn | `go-webauthn/webauthn` | MFA |
| OIDC / SAML | `coreos/go-oidc`, `crewjam/saml` | SSO |
| Backend | `pgx` (Postgres) | Start here. Abstract behind a `Backend` interface. |
| Object storage | `aws-sdk-go-v2/s3` + a small interface | S3, GCS, filesystem |
| Config | `koanf` or plain YAML + `go-playground/validator` | Avoid Viper's magic |
| CLI | `spf13/cobra` | Conventional |
| Logging | `log/slog` | Stdlib. Structured. |
| Metrics / tracing | `prometheus/client_golang`, OpenTelemetry | Trace a session end to end via `request_id` |
| Testing | stdlib + `testcontainers-go` | Real Postgres, real kind cluster in CI |

**Deliberately avoided:** custom crypto of any kind; a fork of OpenSSH; an
expression-language policy engine in v1 — structured condition matchers instead,
CEL deferred ([D-30](../DECISIONS.md)); service mesh dependencies.

## Milestones

Each should be independently demoable. Do not start the next until the previous
one is demonstrated end to end.

### M1 — Tunnel

> One byte, end to end, through an mTLS reverse tunnel — over both transports.

- Agent dials proxy over mTLS with **throwaway self-signed certs** (no CA yet)
- QUIC and yamux-over-TCP behind the `Tunnel` interface, **raced**
  ([D-39a](../DECISIONS.md)); proxy opens streams, agent accepts
- `DialRequest` header, then a byte pipe to a local `echo` listener
- Keepalives, reconnect with backoff + jitter

**Demo:** `nc` through the proxy reaches a service on a private VM.
**This is the highest-risk unknown. Prove the stream inversion first.**

### M2 — PKI and identity

> Real certificates, real joining, real login.

- Host CA + User CA; `crypto.Signer` interface from day one
- `join_method: token`, then `kubernetes` and `iam`
- CA pinning on join
- Agent renewal with jitter and a generation counter
- Postgres backend, watch stream (CA bundle + membership)
- `och login` with the localhost callback flow

**Demo:** an agent joins with zero secrets in its config; a human logs in via SSO
and holds a 12h cert.

### M3 — SSH

> A real interactive shell.

- `x/crypto/ssh` server in the agent, host key signed by the Host CA
- `PublicKeyCallback` validates the user cert against the User CA
- PTY, privilege drop, `window-change`, `exit-status`
- `och ssh`, and `och config ssh` for `ProxyCommand` interop

**Demo:** `och ssh alice@node-7` gives a working shell with colors, tab completion,
and correct resize. Plain `ssh` works too.

### M4 — RBAC

> Policy that actually denies things.

- `Role` resource; label selectors; trait templating; deny-wins
- Enforcement **at the agent**, from a watch-stream-fed cache
- Proxy-side filtering for `och ls`
- `access.denied` events with reasons
- Fail-closed on cold start; serve from cache during a control-plane blip

**Demo:** alice can reach `env=dev`, is denied on `env=prod`, and the CLI explains
exactly why and what to do.

### M5 — Kubernetes

> `kubectl` through the proxy.

- Kube agent; `jwks_uri` joining ([D-27](../DECISIONS.md)); Helm chart with no secrets
- Request parsing via `RequestInfoFactory`
- Impersonation; `kubernetes_resources` rules
- Upgrade handling for `exec` / `attach` / `port-forward`; streaming for `watch` / `logs -f`
- `och kube login` + exec credential plugin

**Demo:** `kubectl get pods -n dev` works; `kubectl get secrets` is denied;
`kubectl exec` works and is recorded; `kubectl logs -f` survives 30 idle minutes.

### M6 — Audit and recording

> Evidence.

- Event stream with an on-disk buffer at the agent
- asciicast v2 recordings, chunked upload to object storage
- `och sessions ls`, `och play`
- Per-chunk hashes chained into `session.end`

**Demo:** replay a session in `asciinema` with no vendor tooling.

### M7 — Hardening

> The things that make it operable.

- CA rotation, all five phases, with per-agent state tracking
- Locks, including live-session termination; `lock_mode`
- WebAuthn login MFA and per-session MFA
- Access requests with approval
- Session joining and moderation
- Rate limiting, `ochctl` operator surface, real docs

### M8 — Web console

> The full web UI, over the same API everything else uses. [D-96](../DECISIONS.md)

- Access requests: create, review, approve — including command requests
  ([24](24-command-control.md)) with the execute-and-watch-output flow
- Session replay in the browser (asciinema-player over the recording store)
- Audit browsing: events, filters, `access.denied` reasons
- Admin: roles, tokens, locks, agent inventory
- Strictly a **thin client over the public API** — no endpoint may exist only
  for the UI

**Demo:** approve and execute a command request from a phone; replay the
resulting recording in the browser.

Target types (databases, HTTP apps, cloud CLI, discovery) follow as **M9+** —
sequencing in [23](23-target-types.md).

## Repositories to study

Read before writing — **but check the licence first**: this project is Apache
2.0, and studying copyleft or source-available code to reimplement it invites
tainted-code claims. Teleport's recent versions are AGPL + proprietary — study
only the older Apache-2.0-tagged releases, or the docs; Boundary is BUSL — docs
only. SPIRE, frp, smallstep, Pomerium, and Kubernetes are Apache 2.0.

| Repo | Read for |
|---|---|
| `gravitational/teleport` | `lib/reversetunnel` (tunnel + agent pool), `lib/kube/proxy` (impersonation), `lib/srv` (SSH + recording), `lib/auth/join` (join methods), `lib/services` (role evaluation) |
| `hashicorp/boundary` | A different model — session brokering, workers request permission per-session. Good contrast for what we are *not* doing. |
| `pomerium/pomerium` | Identity-aware HTTP proxy. Smaller, cleaner codebase than Teleport for learning the shape. |
| `spiffe/spire` | Node attestation and SVID rotation done properly |
| `fatedier/frp` | Pure reverse-tunnel mechanics with no auth complexity — the clearest reference for M1 |
| `smallstep/certificates` | CA design, provisioners, ACME |
| `kubernetes/apiserver` | `endpoints/request` — the request parser we must reuse |

## Deliberately deferred

Naming them keeps scope honest:

- Database access (Postgres/MySQL/Mongo protocol proxying)
- Web application access and the JWT CA
- Windows / RDP
- Trusted clusters (federating two installs)
- Hardware device attestation (TPM-backed device trust for *clients*)
- Proxy peering ([09](09-proxy-topology.md))
- Anything resembling a mesh VPN ([01](01-connectivity-model.md))

## Biggest risks

| Risk | Mitigation |
|---|---|
| Kubernetes streaming (`exec`, `watch`) is fiddlier than it looks | Budget real time for M5. Test against ≥3 k8s versions with both SPDY and WebSocket. |
| CA rotation bricks a fleet | Make re-join automatic ([04](04-agent-enrollment.md)) so rotation stops being scary. Test with deliberately-offline agents. |
| Scope creep into databases and apps before SSH is solid | The tunnel makes them tempting. They are explicitly deferred. |
| Building a CA is security-critical work | Use standard primitives only. Get an external review before anyone runs this in production. |
| The proxy quietly becomes a trust boundary | Enforce the "agent is authoritative" rule in code review. Never merge a change that lets the proxy re-sign an identity. |
