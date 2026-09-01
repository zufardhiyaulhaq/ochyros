# 30 — Web Console (Frontend)

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: The web console is **served by the control plane**, not the proxy.
> The proxy passes the browser's TLS through by SNI and terminates nothing; the
> browser session lives at the control plane. The UI is a **thin client over the
> public API** ([D-96](../DECISIONS.md), [29](29-api-reference.md)) — no endpoint
> exists only for it — and it is **RBAC-filtered, never a security boundary**:
> what you can do is decided at the API, not by hiding a button.

## Where it runs, and why not the proxy

Teleport serves its web UI from the **proxy**. We deliberately do not, because our
proxy is zero-trust ([D-04](../DECISIONS.md)): if it served the console it would
terminate the browser TLS and hold the browser session, and a compromised proxy
could then forge web API calls as any logged-in user — the same class of hole the
possession-proof design closes for sessions.

```
browser ──TLS (SNI=console.acme.example)──▶ PROXY ──relays, blind──▶ CONTROL PLANE
                                                                      terminates TLS,
                                                                      serves the SPA + API,
                                                                      holds the browser session
```

- The **control plane** serves the static SPA (bundled into the binary via
  `embed.FS` — one artifact, no separate web server) **and** the API the SPA
  calls. One origin, one place holds the session.
- The **proxy** routes the browser connection by SNI exactly like `ochyros-api`
  ([28](28-ports-and-protocols.md)) — it terminates none of it and sees no cookie.
- The control plane is still **not directly internet-facing**: the proxy fronts
  it. The console is just another SNI the proxy relays.
- The control plane presents a **publicly-trusted cert** (Let's Encrypt or
  corporate) for the console hostname, since browsers must validate it.

## Authentication

```
1. browser → console → "Log in"  → SSO (OIDC/SAML) redirect
2. IdP authenticates (+ MFA) → callback to the control plane
3. control plane maps claims → roles ([14]), sets a browser session
   (short-lived, HttpOnly, SameSite cookie), bound to the issued identity
4. every API call the SPA makes is authorized at the control plane, per request,
   from that session — the UI never self-authorizes
```

The session is a browser credential, so it gets the browser-appropriate controls
(short TTL, refresh via the live IdP session, `HttpOnly`/`SameSite`, CSRF tokens).
Sensitive actions (CA rotation, connector secrets, lock creation) may require a
fresh **WebAuthn touch** in-browser ([D-83](../DECISIONS.md)), the same per-action
step-up as the CLI.

## The live web terminal

Opening a shell **in the browser** (a real feature, like Teleport's web terminal)
must not turn the console server into a session data path. So:

```
1. control plane (browser already authenticated) issues the web session a
   short-lived, TARGET-SCOPED credential — same shape as the per-session MFA cert
   ([D-83]) or the kube exec-plugin cert
2. the browser terminal (xterm.js over a WebSocket) connects THROUGH THE PROXY to
   the agent, which terminates it and enforces possession + RBAC — exactly like a
   CLI session ([02], [07])
3. the agent records it and emits audit, same as any session ([10])
```

The proxy still relays blind; the agent is still authoritative; the recording
still happens at the agent. The browser is just another client of the same session
path — it holds a scoped, expiring credential, never a standing one.

## What an ADMIN can do

The console surfaces the operator capabilities that today live in `ochctl` and the
API. Everything is gated by admin-level RBAC rules — an operator sees these because
they *hold* the roles, not because the UI is privileged.

| Area | Capability |
|---|---|
| **Dashboard** | Fleet health, connected agents, active sessions, and the alerting signals that matter — QUIC→TCP fallback rate, cert-expiry, generation violations, policy-cache age ([17](17-observability.md)) |
| **Access requests** | Review / approve / deny pending role, resource, and command requests; see reason, ticket, requester, and `preview_as_roles` of what is being granted ([14](14-identity-mapping-and-jit.md)) |
| **Command requests** | Review the **exact argv + frozen host list**, approve, and watch per-host output + exit codes stream back ([24](24-command-control.md)) |
| **Locks** | Create a lock on a user / role / node / login / MFA device — the emergency kill switch — and see all active locks. Prominent and fast ([06](06-authorization.md)) |
| **Sessions (live)** | Watch, **join**, moderate, or terminate an active session ([21](21-moderated-sessions.md)) |
| **Sessions (past)** | Browse/filter all sessions; **replay recordings in-browser** (asciinema-player over the recording store); see moderation `coverage` ([10](10-audit-and-recording.md)) |
| **Audit** | Browse/search/filter the audit stream; read `access.denied` reasons; **export compliance evidence** (`ochctl audit report` equivalent — AC-6, access reviews) ([22](22-compliance.md)) |
| **Roles** | View all roles; create/edit/delete **API-owned** ones. GitOps/CRD-managed roles are **read-only** with a `managed-by: operator` badge — never silently editable ([20](20-kubernetes-deployment.md)) |
| **Join tokens** | View/create ProvisionToken rules (kubernetes/iam/…); same provenance rule ([04](04-agent-enrollment.md)) |
| **Auth connectors** | Configure OIDC/SAML + claims-to-roles mapping. Client secrets are write-only; admin-only ([14](14-identity-mapping-and-jit.md)) |
| **Agents / inventory** | List agents with labels, health, transport (QUIC/TCP), CA generation, and per-agent rotation state ([09](09-proxy-topology.md)) |
| **CA** | View CA status, **custody tier**, and rotation phase; drive rotation phase-by-phase (with strong confirmation + step-up) ([03](03-identity-and-pki.md), [05](05-credential-lifecycle.md)) |
| **Access reviews** | Owner view of periodic access-list recertification — attest or revoke membership ([14](14-identity-mapping-and-jit.md)) |
| **Who-can-reach-what** | Run `och debug policy` **in the browser** — a dry-run explaining why user X can or cannot reach target Y ([17](17-observability.md)) |
| **Device trust** | View enrolled devices, enrollment/posture status ([19](19-identity-integrations.md)) |
| **Settings** | Crypto profile (`pq-2026`/`fips`), telemetry, cluster config — read-mostly; edits go through the API |

## What a USER can do

Available to any authenticated user; scoped to their own access.

| Area | Capability |
|---|---|
| **Status** | Who am I, my roles, traits, session expiry, requestable roles, enrolled MFA — `och status` in the browser ([11](11-client.md)) |
| **Catalog** | Browse the VMs, clusters, databases, and apps **I can reach** (RBAC-filtered — hiding is UX, not the boundary, [06](06-authorization.md)); search by label |
| **Connect — VM** | Open a **browser terminal** to a host (the live web terminal above) |
| **Connect — Kubernetes** | Browser `kubectl exec` terminal into a pod I'm allowed to reach ([08](08-kubernetes-access.md)) |
| **Connect — App** | Click through to a **clientless HTTP app** — nothing installed (M10, [23](23-target-types.md)) |
| **Connect — DB** | Connection instructions / a web query surface (later, [23](23-target-types.md)) |
| **Access requests** | Create a role/resource/command request, pick a **template**, fill required fields (ticket, rollback plan), track status, get notified on approval ([14](14-identity-mapping-and-jit.md)) |
| **Command requests** | Submit an exec request (argv + hosts + reason), and when approved, **run it and watch the output** ([24](24-command-control.md)) |
| **My sessions** | View and replay **my own** past recordings ([10](10-audit-and-recording.md)) |
| **Join a session** | Join a live session as observer/peer/moderator when eligible or invited ([21](21-moderated-sessions.md)) |
| **MFA / device** | Enroll WebAuthn keys (`och mfa add` in-browser) and enroll a device for device trust ([06](06-authorization.md), [19](19-identity-integrations.md)) |
| **Approvals I can give** | If I'm a reviewer for some roles, review the requests I'm allowed to — the admin approval surface, scoped to my `review_requests` ([14](14-identity-mapping-and-jit.md)) |

## One app, RBAC-filtered

Admin and user are **not two apps** — it is one console that shows each person what
their roles permit. The distinction above is which RBAC rules a capability
requires, not a separate build. Crucially:

> **Hiding a control is UX, never a security boundary.** Every action is
> authorized at the control-plane API from the caller's session, exactly as the
> CLI is ([06](06-authorization.md)). A user who hand-crafts an API call they lack
> the role for is denied by the API — the UI simply doesn't offer them the button.

## Parity with the CLI

Because the API is the source of truth ([D-96](../DECISIONS.md)), everything here is
also reachable via `och` / `ochctl`. The console is *preferred* where a screen
genuinely helps:

- **Approvals** — often done from a phone; buttons beat a CLI
- **Session replay** — inherently visual
- **Live moderation** — watching a terminal in real time
- **Audit browsing & the policy dry-run** — filtering and "why denied?" at a glance

It is not required for anything: an air-gapped or CLI-only operator loses no
capability.

## What the console does NOT do

- It is **not** a data path for sessions — those go browser → proxy → agent, and
  the agent enforces and records ([02](02-transport-and-multiplexing.md)).
- It does **not** hold CA keys, bucket credentials, or any long-lived secret — the
  control plane behind it does, and only for the duration of an authorized call.
- It does **not** override provenance — GitOps-managed resources stay read-only
  ([20](20-kubernetes-deployment.md)).

## Build & scope

- **Milestone M8** ([12](12-tech-stack-and-roadmap.md)). The minimal
  review+execute surface for command requests ships with [24](24-command-control.md);
  the full console follows.
- Static SPA (framework TBD) embedded in `ochyros-auth`; asciinema-player for
  replay; xterm.js for terminals; all data via the [29](29-api-reference.md) API.
- Served over `h2`/`http/1.1`; **HTTP/3 (`h3`)** is a later option over the UDP/443
  we already run ([28](28-ports-and-protocols.md)).

## Open questions

- Browser session vs the possession model: the console is resolved (control-plane
  terminated, [D-04](../DECISIONS.md) intact), but **clientless third-party HTTP apps**
  ([D-92](../DECISIONS.md)) are the harder cousin — resolve before M10.
- ~~Web-terminal credential~~ ✅ **Resolved: reuse the per-session-MFA single-use,
  target-scoped cert shape** ([D-83](../DECISIONS.md)) — no new credential type.
- ~~Dashboards in-console vs Grafana~~ ✅ **Resolved: access + audit in the
  console; metrics stay in Grafana** ([17](17-observability.md)).
- Framework and bundle-size budget for an embedded SPA. (Still open.)
