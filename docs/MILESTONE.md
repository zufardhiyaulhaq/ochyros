# Ochyros — Milestones

The build plan for **Ochyros**, the reference implementation of the access
platform described in [`architecture/`](architecture/). Each milestone is
independently demoable; do not start the next until the previous one is
demonstrated end to end.

## How to read this repository (for humans and agents)

Three layers, deliberately separated:

| Layer | File(s) | Answers | Product-specific? |
|---|---|---|---|
| **Architecture** | [`architecture/`](architecture/) | *How* an identity-aware access platform works — mechanisms, the option space, trade-offs | ❌ Generic (Ochyros is the named reference in examples) |
| **Decisions** | [`DECISIONS.md`](DECISIONS.md) | *What* Ochyros chose from that option space, and why | ✅ Ochyros |
| **Milestones** | this file | *In what order* Ochyros is built | ✅ Ochyros |

**To turn a milestone into work:** read this file's entry for the milestone, then
the architecture docs and decisions it references, then produce a **detailed design
& plan document** for it that:

1. expands the deliverables into concrete tasks and the interfaces/types they need;
2. writes the acceptance criteria as tests **first** — unit tests are required and
   CI-gated ([D-100](DECISIONS.md));
3. sequences the tasks and names their dependencies;
4. flags any **open decision** ([DECISIONS.md](DECISIONS.md) 🌀 rows) that blocks
   the milestone before coding starts;
5. respects every 🔒 locked invariant — a plan that erodes one is wrong, not clever.

## Rules that apply to every milestone

These are not a milestone; they ship *with* each one:

- **Telemetry from day zero** — the metrics/traces for a milestone ship in that
  milestone, never bolted on later ([`architecture/17-observability.md`](architecture/17-observability.md)).
- **Unit tests required, CI-gated**, `go test -race`; security-critical packages
  add fuzz + adversarial tests ([D-100](DECISIONS.md), [`architecture/31-repository-build-release.md`](architecture/31-repository-build-release.md)).
- **Every access decision emits an audit event with a reason** ([D-09](DECISIONS.md)).
- **Fail closed** on the cold path; serve from cache on the degraded path
  ([D-13](DECISIONS.md), [D-33](DECISIONS.md)).
- The locked invariants hold throughout: agents accept no inbound ([D-02](DECISIONS.md));
  the agent is authoritative, the proxy never terminates a user session's TLS or
  asserts identity ([D-03](DECISIONS.md), [D-04](DECISIONS.md)); no long-lived
  credentials ([D-05](DECISIONS.md)); deny wins ([D-08](DECISIONS.md)).

---

## M1 — Tunnel

> One byte, end to end, through an mTLS reverse tunnel — over both transports.
> **The highest-risk unknown. Prove the stream inversion first.**

- **Deliverables:** agent dials proxy over mTLS with throwaway self-signed certs
  (no CA yet); QUIC and yamux-over-TCP behind the `Tunnel` interface, **raced**;
  proxy opens streams, agent accepts; `DialRequest` routing preamble; keepalives;
  reconnect with backoff + jitter.
- **Demo:** `nc` through the proxy reaches a service on a private VM, over QUIC and
  over the TCP fallback.
- **Depends on:** nothing.
- **Architecture:** [`02-transport-and-multiplexing.md`](architecture/02-transport-and-multiplexing.md), [`01-connectivity-model.md`](architecture/01-connectivity-model.md), [`09-proxy-topology.md`](architecture/09-proxy-topology.md)
- **Decisions:** D-01, D-02, D-21, D-22, D-39a, D-40

## M2 — PKI & identity

> Real certificates, real joining, real login. Also stands up the **watch stream**.

- **Deliverables:** Host + User CA behind `crypto.Signer`; two-tier hierarchy;
  `join_method: token`, then `kubernetes` (`jwks_uri`) and `iam`; CA pinning;
  agent renewal with jitter + generation counter; Postgres backend + the
  revision-log **watch stream**; `och login` localhost-callback (sealed-box).
- **Demo:** an agent joins with **zero secrets** in its config; a human logs in via
  SSO and holds a 12h cert.
- **Depends on:** M1.
- **Architecture:** [`03-identity-and-pki.md`](architecture/03-identity-and-pki.md), [`04-agent-enrollment.md`](architecture/04-agent-enrollment.md), [`05-credential-lifecycle.md`](architecture/05-credential-lifecycle.md), [`11-client.md`](architecture/11-client.md), [`25-control-plane-and-storage.md`](architecture/25-control-plane-and-storage.md)
- **Decisions:** D-05, D-06, D-07, D-12, D-23…D-29, D-43, D-43a, D-25a
- **Blocking open decisions:** [D-63](DECISIONS.md) (generation-violation response — resolved: auto-lock bots / alarm nodes), [D-64](DECISIONS.md) (single trust domain — resolved).

## M3 — SSH / VM console

> A real interactive shell, with possession proven at the agent.

- **Deliverables:** in-process SSH server + native protocol in the agent, both
  inside end-to-end client↔agent mTLS; `PublicKeyCallback` against the User CA;
  PTY, privilege drop, `window-change`, `exit-status`; `och ssh`; `och config ssh`
  for `ProxyCommand` interop.
- **Demo:** `och ssh alice@node-7` gives a working shell (colors, tab completion,
  correct resize); plain `ssh` works too.
- **Depends on:** M2.
- **Architecture:** [`07-ssh-access.md`](architecture/07-ssh-access.md), [`15-host-identity-and-pam.md`](architecture/15-host-identity-and-pam.md)
- **Decisions:** D-04, D-34, D-35, D-35a, D-54, D-55, D-56

## M4 — RBAC

> Policy that actually denies things, enforced at the agent from cache.

- **Deliverables:** `Role` resource; label selectors; trait templating; deny-wins;
  enforcement **at the agent** from the watch-fed cache; proxy-side `och ls`
  filtering; `access.denied` with reasons; fail-closed cold start; serve-from-cache
  during a blip; **`och debug policy`** dry-run.
- **Demo:** alice reaches `env=dev`, is denied on `env=prod`, and the CLI explains
  exactly why and what to do.
- **Depends on:** M2 (cache), M3 (a session to authorize).
- **Architecture:** [`06-authorization.md`](architecture/06-authorization.md), [`14-identity-mapping-and-jit.md`](architecture/14-identity-mapping-and-jit.md), [`17-observability.md`](architecture/17-observability.md)
- **Decisions:** D-08, D-13, D-15, D-30, D-30a, D-31, D-32, D-33, D-48, D-49

## M5 — Kubernetes

> `kubectl` through the proxy via impersonation.

- **Deliverables:** kube agent; `jwks_uri` join; Helm chart with no secrets;
  request parsing via `RequestInfoFactory`; impersonation; `kubernetes_resources`
  rules; upgrade handling for `exec`/`attach`/`port-forward`; streaming for
  `watch`/`logs -f`; `och kube login` + exec credential plugin; TLS passthrough so
  the kube agent terminates kubectl's mTLS.
- **Demo:** `kubectl get pods` works; `get secrets` denied; `exec` works and is
  recorded; `logs -f` survives 30 idle minutes.
- **Depends on:** M4.
- **Architecture:** [`08-kubernetes-access.md`](architecture/08-kubernetes-access.md), [`20-kubernetes-deployment.md`](architecture/20-kubernetes-deployment.md)
- **Decisions:** D-36, D-37, D-20, D-73…D-76

## M6 — Audit & recording

> Evidence, produced at the agent.

- **Deliverables:** event stream with an on-disk buffer at the agent; asciicast v2
  recordings, chunked upload **via the control plane** (agents hold no bucket
  creds); `och sessions ls`, `och play`; per-chunk hashes chained into
  `session.end`; leader-elected recording finalization.
- **Demo:** replay a session in `asciinema` with no vendor tooling.
- **Depends on:** M3 (PTY tee), M5 (kube exec recording).
- **Architecture:** [`10-audit-and-recording.md`](architecture/10-audit-and-recording.md), [`25-control-plane-and-storage.md`](architecture/25-control-plane-and-storage.md)
- **Decisions:** D-09, D-10, D-19, D-41, D-42

## M7 — Hardening

> The things that make it operable.

- **Deliverables:** CA rotation (all five phases, per-agent state); locks incl.
  live-session termination + `lock_mode`; WebAuthn login + per-session MFA; access
  requests + approval (plugins + webhooks); session joining + moderation; SCIM
  auto-lock; rate limiting; `ochctl` operator surface; real docs.
- **Demo:** lock a user mid-session and watch the session die; rotate a CA with a
  deliberately-offline agent that recovers by re-join.
- **Depends on:** M4, M6.
- **Architecture:** [`05`](architecture/05-credential-lifecycle.md), [`06`](architecture/06-authorization.md), [`14`](architecture/14-identity-mapping-and-jit.md), [`19`](architecture/19-identity-integrations.md), [`21-moderated-sessions.md`](architecture/21-moderated-sessions.md)
- **Decisions:** D-11, D-16, D-16a, D-50…D-53, D-77, D-82, D-83, D-84, D-86, D-87, D-88

## M8 — Web console

> The full web UI, over the same API everything else uses.

- **Deliverables:** access requests + approvals (incl. command requests); session
  replay in-browser; audit browsing; admin (roles, tokens, locks, inventory);
  served by the control plane, proxy passes through; live web terminal via a
  target-scoped credential.
- **Demo:** approve and execute a command request from a phone; replay the
  recording in the browser.
- **Depends on:** M7 (the surfaces it exposes).
- **Architecture:** [`30-web-console.md`](architecture/30-web-console.md), [`24-command-control.md`](architecture/24-command-control.md), [`29-api-reference.md`](architecture/29-api-reference.md), [`32-api-and-resource-model.md`](architecture/32-api-and-resource-model.md)
- **Decisions:** D-95, D-96, D-96a, D-1b…D-1g, D-103, D-104

## M9 — Databases (PostgreSQL first)

> Prove the database `ProtocolHandler` shape. One wire protocol at a time.

- **Deliverables:** Postgres wire proxy; secretless auth (mTLS / cloud IAM /
  injected); `db_labels`/`db_users`/`db_names`; **query-level audit**; local
  `pg_service.conf` listener so `psql`/GUI clients work.
- **Demo:** "every statement alice ran against prod last Tuesday" is one query.
- **Depends on:** M6 (audit), M7.
- **Architecture:** [`23-target-types.md`](architecture/23-target-types.md), [`13-extensibility.md`](architecture/13-extensibility.md)
- **Decisions:** D-46, D-61, D-90, D-90a

## M10 — HTTP applications

> Clientless access; needs the JWT CA + wildcard DNS.

- **Deliverables:** HTTP `ProtocolHandler`; clientless (browser) + tunneled modes;
  `Ochyros-Jwt-Assertion` signed against the JWKS; path/method rules.
- **Demo:** a contractor reaches Grafana in a browser with nothing installed.
- **Depends on:** M9 (handler shape).
- **Architecture:** [`23-target-types.md`](architecture/23-target-types.md), [`03-identity-and-pki.md`](architecture/03-identity-and-pki.md)
- **Decisions:** D-91
- **Blocking open decision:** [D-92](DECISIONS.md) — clientless browser session vs the possession model. **Must be resolved before M10.**

## M11 — Generic TCP · M12 — Cloud CLI/console · M13 — Discovery

- **M11 Generic TCP** — byte-pipe apps (Kafka, SMTP, vendor appliances); connection-level audit only, contents not recorded. Cheap; ship alongside M10. Decisions: D-72, D-90.
- **M12 Cloud CLI/console** — `och aws|gcloud|az` via a local signing proxy; per-API-call audit; STS/OIDC federation. Architecture: [`23`](architecture/23-target-types.md).
- **M13 Discovery** — auto-find cloud resources, map tags → labels so existing label-roles just work. Multiplies coverage; build after a second target type exists.

Then MySQL / MongoDB / Redis on demand, one wire protocol at a time.

---

## Sequencing notes

- **Do not reorder M1 before proving the tunnel inversion** — it is the highest
  unknown. Get M1 working with throwaway certs before building the CA in M2.
- **Telemetry, tests, and audit are not milestones** — they ship inside each.
- **Target types (M9+) are additive** because every one is a `ProtocolHandler`
  over machinery M1–M7 already built ([`architecture/13-extensibility.md`](architecture/13-extensibility.md)).
- Open decisions gate specific milestones: **D-63/D-64 → M2**, **D-81 → first
  production install**, **D-92 → M10**. Resolve each before its milestone's design
  doc is finalized.
