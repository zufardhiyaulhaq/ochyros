# Decision Register

One row per decision. The rationale lives in the linked design doc — this file
exists so you can see the whole shape in one screen, and so a contributor knows
what they may change.

## How to read the status column

| Status | Meaning |
|---|---|
| 🔒 **Locked** | A security or architectural invariant. Changing it changes what the product *is*. A PR that erodes one is rejected, not debated. |
| ⚙️ **Default** | We picked one and shipped it. **Swappable via an interface** ([13](architecture/13-extensibility.md)). Reasonable people may choose otherwise. |
| 🌀 **Open** | Not settled. Listed so it is not silently decided by whoever writes the code first. |

**Every ⚙️ row must have a working interface before v1.** A "default" with no seam
behind it is a 🔒 that nobody agreed to.

---

## 🔒 Locked — the invariants

| ID | Decision | Why it is locked | Doc |
|----|----------|------------------|-----|
| D-01 | **Relay architecture, not a mesh.** All traffic through the proxy. No STUN/ICE/WireGuard. | Protocol-aware authorization and session recording are impossible without something in the path. | [01](architecture/01-connectivity-model.md) |
| D-02 | **Agents never accept inbound connections.** Outbound-dialed tunnels only. | The core operational promise: deploy on a host with an empty inbound security group. | [01](architecture/01-connectivity-model.md) |
| D-02a | **No WireGuard/TUN in the primary data path.** | Layer 3 is protocol-blind: it cannot distinguish `kubectl exec` from `kubectl get`. Kills L7 RBAC and session recording. Also needs client root. | [01](architecture/01-connectivity-model.md) |
| D-03 | **The agent is the authoritative enforcement point.** | The proxy is internet-facing. If compromising it grants node access, it is a total-compromise SPOF. | [06](architecture/06-authorization.md) |
| D-04 | **The proxy never terminates a user session's TLS and never asserts a user's identity.** It routes on the `ClientHello` (SNI+ALPN) and relays the encrypted stream; the **agent** terminates the client's mTLS and authenticates it directly. | Corollary of D-03. A certificate is public — the proxy has seen every client's chain, so asserting identity from a forwarded chain let a compromised proxy impersonate any user. Terminating client mTLS at the agent proves possession *and* keeps the session unreadable/untamperable by the proxy. | [02](architecture/02-transport-and-multiplexing.md) |
| D-05 | **No long-lived credentials.** Short-lived certs everywhere. | The entire revocation model depends on it. | [03](architecture/03-identity-and-pki.md) |
| D-06 | **No CRL, no OCSP.** Revocation is short TTLs plus out-of-band locks. | CRLs have the same distribution problem as locks with worse semantics — no live-session termination, no reason string. | [03](architecture/03-identity-and-pki.md) [06](architecture/06-authorization.md) |
| D-07 | **Humans re-authenticate; machines renew.** No renewable certs for people. | "Renew forever without re-auth" turns a 12h credential back into a permanent one. | [05](architecture/05-credential-lifecycle.md) |
| D-08 | **Deny always wins** in policy evaluation. | Any pluggable `Authorizer` must honor this. Non-negotiable for auditability. | [06](architecture/06-authorization.md) |
| D-17 | **Hybrid PQC, never pure.** Classical + ML-KEM, both. | If ML-KEM has a classical break (cf. SIKE, 2022), X25519 still protects the session. | [16](architecture/16-cryptography.md) |
| D-20 | **A user session's TLS terminates at the AGENT — never at the proxy, a load balancer, or a service mesh.** The proxy routes on the `ClientHello` and relays without decrypting; it terminates **only its own tunnel** with agents. Sessions pass through to the agent, the API and the **web console** to the control plane ([30](architecture/30-web-console.md)). | The agent must terminate the client's mTLS to prove possession of the user key and to keep the session unreadable/untamperable by a compromised proxy. Anything that terminates session TLS earlier reintroduces the impersonation hole ([D-04](DECISIONS.md)). **Agentless mode is the one documented exception** ([07](architecture/07-ssh-access.md)). | [02](architecture/02-transport-and-multiplexing.md) [20](architecture/20-kubernetes-deployment.md) [30](architecture/30-web-console.md) |
| D-21c | **Self-reported device posture is never a security control.** | A compromised client lies. Only hardware attestation and MDM-sourced posture are trustworthy. | [19](architecture/19-identity-integrations.md) |
| D-22a | **Bearer tokens reaching the data plane require DPoP or mTLS binding.** | A plain bearer token is usable by whoever steals it — against D-05. | [19](architecture/19-identity-integrations.md) |
| D-19 | **Audit is not telemetry.** Separate pipelines, sharing only `trace_id`. | Opposite requirements: audit cannot be sampled or lost; telemetry is best-effort. | [17](architecture/17-observability.md) |
| D-1a | **Identity never appears in metric labels.** Traces and logs only. | `{user="alice"}` melts Prometheus at 5k employees and makes the system unmonitorable. | [17](architecture/17-observability.md) |
| D-18 | **Effective access = Ochyros RBAC ∩ host PAM/HBAC.** A PAM `account` failure is a denial. | The host's directory is a system the operator chose to trust. Ignoring its veto is a bypass. | [15](architecture/15-host-identity-and-pam.md) |
| D-1f | **An approved command must be byte-identical to the executed one.** Argv canonicalised and hashed at submission; the agent refuses on mismatch. **No late binding.** | Any parameter that can change after review makes the review meaningless. | [24](architecture/24-command-control.md) |
| D-1g | **Target selectors are resolved and frozen at approval time.** | `role=web,env=prod` may match 7 hosts at review and 200 after autoscaling. The approver approved seven. | [24](architecture/24-command-control.md) |
| D-1d | **Terminal-stream command matching is detection, never prevention.** `action: block` must not exist. | Commands cannot be reliably extracted from an interactive PTY stream — line editing, aliases, base64, `vim :!sh`, any interpreter. A control that looks protective and is not is worse than none. | [24](architecture/24-command-control.md) |
| D-1e | **`exec_commands` is only a control alongside `allow_interactive: false`.** Reject roles that set one without the other. | With a shell available the allowlist is decoration. | [24](architecture/24-command-control.md) |
| D-1b | **No feature is ever gated behind a paid tier.** | The licence does not prevent feature gating — only a governance commitment does. This is the reason the project exists. | [README](architecture/README.md) |
| D-1c | **An external system used for auto-approval is an authorization input.** We fetch the signal from its API; never accept it asserted by the requester. | Whoever can edit the PagerDuty schedule could otherwise grant themselves production access. | [14](architecture/14-identity-mapping-and-jit.md) |
| D-09 | **Every access decision emits an audit event carrying a reason.** | An unauditable decision path is not a security control. Also the top source of support load if omitted. | [10](architecture/10-audit-and-recording.md) |
| D-10 | **Session recording happens at the agent, never the proxy.** | Recording at the proxy requires it to hold a user-impersonating key, violating D-03/D-04. | [10](architecture/10-audit-and-recording.md) [07](architecture/07-ssh-access.md) |
| D-11 | **Add trust before switching issuance; remove trust last.** (CA rotation) | The invariant that prevents bricking a fleet. Now applies only to **root** rotation — intermediate rotation needs no edge trust-bundle change ([D-23a](DECISIONS.md)). | [05](architecture/05-credential-lifecycle.md) |
| D-12 | **Attestation join methods over shared secrets.** | Turns "cluster was down for a day" from a page into a non-event. | [04](architecture/04-agent-enrollment.md) |
| D-14 | **Ochyros does not store users.** The IdP owns identity and group membership. | Two directories always drift, and orphaned local accounts are what makes access reviews fail. | [14](architecture/14-identity-mapping-and-jit.md) |
| D-15 | **Templating is permitted in `allow` blocks only, never in `deny`.** | A deny that depends on an attacker-influenceable claim is not a deny. | [14](architecture/14-identity-mapping-and-jit.md) |
| D-16a | **A moderator can never satisfy their own session's requirement.** | Same rule as self-approval on access requests. Enforce in the evaluator, not the UI. | [21](architecture/21-moderated-sessions.md) |
| D-16 | **Sessions terminate when their access request expires.** | Otherwise JIT is theater — open a shell at minute 59 of a 1h grant and keep it for a week. | [14](architecture/14-identity-mapping-and-jit.md) |
| D-13 | **Policy is evaluated from a local cache at the agent**, never a synchronous call to a remote policy service per connection. | Otherwise policy-engine availability becomes a hard dependency of every session. | [06](architecture/06-authorization.md) [13](architecture/13-extensibility.md) |

---

## ⚙️ Defaults — chosen, swappable

| ID | Decision | Default | Alternatives | Revisit when | Doc |
|----|----------|---------|--------------|--------------|-----|
| D-97 | Implementation language | Go | — | Never (this one is effectively locked) | [12](architecture/12-tech-stack-and-roadmap.md) |
| D-98 | **Repository** | **Single Go monorepo, one module** | Multi-repo (rejected: components share wire protocols; cross-cutting changes must be atomic) | Never — the wire contract is the product | [31](architecture/31-repository-build-release.md) |
| D-99 | **Binaries** | **One `ochyros` server binary** (subcommands `auth`/`proxy`/`agent`/`operator`/`start`) + `och` and `ochctl` CLIs | Separate binary per role | — | [31](architecture/31-repository-build-release.md) |
| D-100 | **Testing** | **Unit tests required and CI-gated** (`go test -race`); integration via testcontainers + kind; security-critical packages add fuzzing + adversarial tests | — | Never — a PR that fails tests does not merge | [31](architecture/31-repository-build-release.md) |
| D-101 | **Versioning** | **One SemVer version for the whole project**; wire contract versioned independently as `ochyros.v1`; pre-1.0 minor may break | Per-component versions | — | [31](architecture/31-repository-build-release.md) [11](architecture/11-client.md) |
| D-102 | **Build & release** | **GoReleaser** → multi-arch (`amd64`+`arm64`) images to the **GitHub Container Registry (GHCR)** + signed release binaries (cosign, checksums, SBOM) | — | — | [31](architecture/31-repository-build-release.md) |
| D-103 | **Resource model & writes** | **Kubernetes-shaped envelope** (`apiVersion`/`kind`/`metadata`/`spec`/`status`); `Apply` is the primary verb; **optimistic concurrency by `revision` (CAS)**; **strict validation — unknown fields rejected**; semantic invariants enforced at write | Free-form config blobs | — | [32](architecture/32-api-and-resource-model.md) |
| D-104 | **Declarative surfaces** | **CRDs (operator) + a first-class Terraform provider + `ochctl`/UI**, all over the one API ([D-67](DECISIONS.md)) | CRD-only or UI-only | — | [32](architecture/32-api-and-resource-model.md) [20](architecture/20-kubernetes-deployment.md) |
| D-21 | Transport | **QUIC over UDP/443** primary; **yamux-over-TCP/443 fallback is mandatory** | HTTP/2, SSH channels | — | [02](architecture/02-transport-and-multiplexing.md) |
| D-21a | **Post-quantum key exchange** | **X25519MLKEM768 hybrid, by default, required internally** | Classical-only for browser traffic | — | [16](architecture/16-cryptography.md) |
| D-21b | Certificate signatures | Ed25519 now; ML-DSA when Go + a KMS support it | — | ML-DSA lands in `crypto/x509` with KMS backing | [16](architecture/16-cryptography.md) |
| D-22 | Port & demux | Single `:443`, ALPN + SNI. **No separate-listener / per-service-port mode.** | — | Never | [02](architecture/02-transport-and-multiplexing.md) [28](architecture/28-ports-and-protocols.md) |
| D-23 | **Certificate authority** | ✅ **SETTLED: we build it, embedded in `ochyros-auth`.** `crypto/x509` + `go.step.sm/crypto/kms` as a **library**, not step-ca as a service. | step-ca, Vault PKI, SPIRE — kept as pluggable backends for corporate-CA mandates | — | [03](architecture/03-identity-and-pki.md) |
| D-23a | **CA hierarchy** | **Two-tier: offline root (HSM) + online intermediates (KMS)** | Single-tier | — | [03](architecture/03-identity-and-pki.md) |
| D-23b | **Key custody** | **Tiered, HSM optional.** K8s Secret + etcd encryption is the default for intermediates; KMS/HSM available via the same `crypto.Signer`. **Do not gate startup on tier — surface it** in `ochctl auth status` and as a metric. | Mandatory HSM (rejected: disqualifying adoption barrier) | — | [03](architecture/03-identity-and-pki.md) |
| D-23d | **Root key stays out of the cluster** | Offline: YubiKey, air-gapped HSM, or encrypted media. Used ~yearly to sign intermediates. | Root online alongside intermediates | Never — a leaked root means re-establishing trust fleet-wide, unlike a leaked intermediate | [03](architecture/03-identity-and-pki.md) |
| D-23c | CSR handling | **Take the public key and nothing else.** Every SAN, extension, and validity bound is set by us. | — | Never | [03](architecture/03-identity-and-pki.md) |
| D-24 | Key algorithm | **Leaf: Ed25519. CA: ECDSA P-384** — major HSM/KMS do not sign Ed25519 | RSA (rejected for new issuance) | HSMs gain broad `CKM_EDDSA` support | [03](architecture/03-identity-and-pki.md) |
| D-25 | Identity encoding | SPIFFE URI SAN + custom extensions | — | — | [03](architecture/03-identity-and-pki.md) |
| D-25a | **Trust domain naming** | **DNS-format name the operator controls (e.g. `ochyros.acme.example`), unique per installation, chosen at install, immutable.** Installer rejects bare labels and non-DNS strings. Need not be publicly resolvable. | Bare label (rejected: collides across installs, breaks future federation) | Never — it is baked into every cert from the first issuance; a change is a fleet-wide re-enrollment. Federation naming: [D-64](DECISIONS.md) | [03](architecture/03-identity-and-pki.md) |
| D-26 | Cert TTLs | User 12h · **elevated 1h default (admin-configurable via role `max_duration`; effective = min(requested, max_duration))** · bot 1h · host 24h | Per-role override via `max_session_ttl` / `max_duration` | — | [03](architecture/03-identity-and-pki.md) [14](architecture/14-identity-mapping-and-jit.md) |
| D-26a | CA TTLs | **Root 10y (offline) · intermediates 1y** | 3y root for earlier PQC rotation — rejected: rotation supports an algorithm change, so the root can be rotated early if ML-DSA matures | — | [03](architecture/03-identity-and-pki.md) [16](architecture/16-cryptography.md) |
| D-27 | **k8s join validation** | **`jwks_uri` (OIDC discovery + refresh)** | `static_jwks` (airgap only), `in_cluster` TokenReview | — | [04](architecture/04-agent-enrollment.md) |
| D-28 | Join claim matching | **issuer + key + audience + subject, together** | — | Never — matching one claim is unsafe | [04](architecture/04-agent-enrollment.md) |
| D-29 | Replay detection | Generation counter in the cert | — | If snapshot-restore false positives prove unmanageable | [05](architecture/05-credential-lifecycle.md) |
| D-30 | Policy engine | **Declarative label selectors + structured condition matchers** (role lists, trait matches, regex on reason). **No expression language in v1**; `where` is a reserved field. | CEL (deferred — first candidate when structure runs out), Cedar, OPA/Rego | A needed condition cannot be expressed structurally | [06](architecture/06-authorization.md) [18](architecture/18-prior-art.md) |
| D-30a | If an expression language is ever added, it is permitted in `allow` conditions **only**, never in `deny` | — | — | Never — D-15 | [18](architecture/18-prior-art.md) |
| D-58 | **Observability** | OTEL traces + OTEL metrics API with **Prometheus exporter (scrape) and/or OTLP exporter (push), runnable together** + `log/slog`. In-cluster components default to scrape; agents push only. | OTEL logs SDK | — | [17](architecture/17-observability.md) [28](architecture/28-ports-and-protocols.md) |
| D-59 | Telemetry egress | **Through the existing tunnel** by default; direct OTLP opt-in | Direct-only | — | [17](architecture/17-observability.md) |
| D-31 | Resource targeting | Label selectors, never identifiers | — | Never | [06](architecture/06-authorization.md) |
| D-32 | Cert carries role **names**; definitions come from the watch stream | — | — | — | [06](architecture/06-authorization.md) |
| D-33 | Availability under control-plane outage | Serve from cache up to `max_staleness` (12h); cold start fails closed | `lock_mode: strict` per role | — | [06](architecture/06-authorization.md) |
| D-34 | VM access | Agent embeds an SSH server | Agentless (`sshd` + `TrustedUserCAKeys`) | — | [07](architecture/07-ssh-access.md) |
| D-35 | Session protocol | **Both**: native over QUIC streams (default) + SSH wire protocol (OpenSSH compat) | Either alone | — | [07](architecture/07-ssh-access.md) |
| D-35a | **The agent never requires `sshd`** | SSH is a wire protocol we implement, not a package we depend on | — | Never | [07](architecture/07-ssh-access.md) [15](architecture/15-host-identity-and-pam.md) |
| D-54 | Host user resolution | **NSS** (`user.Lookup`) — so SSSD/FreeIPA/AD work with no specific integration | Ochyros-native directory client | Never — do not write a FreeIPA client | [15](architecture/15-host-identity-and-pam.md) |
| D-55 | Host user provisioning | `require` by default; `directory`, `create`, `create-ephemeral`, `shared` available | — | — | [15](architecture/15-host-identity-and-pam.md) |
| D-56 | **PAM** | `account` + `session` stages **on**; `auth` stage **off** (cert already authenticated) | Disabled | — | [15](architecture/15-host-identity-and-pam.md) |
| D-57 | Kerberos / GSSAPI ticket forwarding | **Not supported** | — | A concrete requirement plus a constrained-delegation design | [15](architecture/15-host-identity-and-pam.md) |
| D-36 | K8s authorization | Impersonation via a dedicated ServiceAccount | Per-user certs, OIDC on the API server | — | [08](architecture/08-kubernetes-access.md) |
| D-37 | K8s request parsing | `k8s.io/apiserver/.../request.RequestInfoFactory` | — | Never — hand-rolling this is an authz bypass | [08](architecture/08-kubernetes-access.md) |
| D-38 | Proxy fanout | Agents dial **every** proxy | Proxy peering, consistent hashing | >20k connections per proxy, or reconnect storms on proxy restart | [09](architecture/09-proxy-topology.md) |
| D-39 | Proxy discovery | Redial through the LB, dedupe by proxy ID | Per-proxy DNS | — | [09](architecture/09-proxy-topology.md) |
| D-39a | Transport selection | **Race QUIC and TCP concurrently**; upgrade in background | Sequential with timeout | — | [02](architecture/02-transport-and-multiplexing.md) |
| D-72 | WireGuard "network mode" for arbitrary TCP/UDP | **Deferred.** If built: additional method only, coarse IP/port policy, **no session recording**, and RBAC must be able to forbid it per target. | Never building it | Demand for thick-client/legacy protocol access | [01](architecture/01-connectivity-model.md) |
| D-40 | Heartbeats | Once, on the inventory stream — not per tunnel | — | Never | [09](architecture/09-proxy-topology.md) |
| D-41 | Recording format | **asciicast v2** | Custom protobuf | If we need frame-level metadata the format cannot carry | [10](architecture/10-audit-and-recording.md) |
| D-42 | Audit backpressure | Buffer on disk (100 MB), drop oldest, alarm. **Never block a session.** | `strict` mode per role | — | [10](architecture/10-audit-and-recording.md) |
| D-43 | Backend | Postgres | etcd, DynamoDB, SQLite (dev) | Scale, or a deployment already standardized elsewhere | [13](architecture/13-extensibility.md) [25](architecture/25-control-plane-and-storage.md) |
| D-43a | **Watch mechanism** | **Revision log + resume cursor.** Control plane tails Postgres (`LISTEN/NOTIFY` hint + polling fallback) and streams ordered deltas to agents over gRPC; snapshot-then-stream with no gap; compaction → `revision too old` → re-snapshot. Agents never touch the DB. | Pure `LISTEN/NOTIFY` (drops across disconnect — misses locks); pure polling (latency); etcd native watch (kept as a backend, not default — audit needs SQL) | — | [25](architecture/25-control-plane-and-storage.md) |
| D-44 | kubectl integration | kubeconfig with an **exec credential plugin** | Embedded certs | Never — embedded certs cannot refresh or prompt for MFA | [11](architecture/11-client.md) |
| D-45 | ssh integration | Generated `ProxyCommand` config | Custom client only | Never — this is the adoption unlock | [11](architecture/11-client.md) |
| D-46 | Plugin mechanism | Compile-time registration | `hashicorp/go-plugin` (out of process) | Third parties want closed-source extensions | [13](architecture/13-extensibility.md) |
| D-47 | Product name | **Ochyros** (Greek *οχυρός*, "fortified") | — | Settled | — |
| D-60a | **License** | **Apache 2.0, single licence, whole project** | AGPL (rejected: banned by policy at many orgs — a hard barrier for a tool security teams must approve) | — | [README](architecture/README.md) |
| D-86 | Approval integrations | **Plugins** — separate processes, narrow bot identity, watching the request event stream. Core ships the API + signed webhooks. | In-core approval logic | — | [14](architecture/14-identity-mapping-and-jit.md) |
| D-87 | Port forwarding | Supported, **off by default**, per-role **target allowlist**, audited per connection | Boolean on/off; or unsupported | — | [07](architecture/07-ssh-access.md) |
| D-88 | Request templates | `kind: request_template` with `reason_pattern` enforcing a ticket reference | Raw role names only | — | [14](architecture/14-identity-mapping-and-jit.md) |
| D-89 | Platform scope | **Linux + macOS.** Windows client parked. | — | Demand | [11](architecture/11-client.md) |
| D-90 | **Target types: exactly four** — VM, Kubernetes, Database, Application. Cloud CLI and TCP are *modes of Application*; Discovery is a service. | RDP as a fifth | Concrete RDP demand | [23](architecture/23-target-types.md) |
| D-90a | Target priority | DB → HTTP app → cloud CLI → TCP → discovery | — | Demand | [23](architecture/23-target-types.md) |
| D-95 | **Command requests** | Submit argv → approve → signed single-use grant → agent executes with no PTY → output stored as a recording | Shell + filtering | — | [24](architecture/24-command-control.md) |
| D-96 | Web UI | **Full web console is a committed deliverable — milestone M8**: requests & approvals, command review/execute, session replay, audit browsing, admin. A minimal review+execute surface ships with command requests; everything is a thin client over the same public API. | CLI-only (rejected) | — | [12](architecture/12-tech-stack-and-roadmap.md) [24](architecture/24-command-control.md) [30](architecture/30-web-console.md) |
| D-96a | **Frontend location** | **Served by the control plane** (SPA embedded in `ochyros-auth`); the proxy passes the browser TLS through by SNI and terminates nothing. Browser session lives at the control plane. RBAC-filtered, never a boundary. | Served by the proxy (Teleport's model — rejected: proxy would hold browser sessions, against [D-04](DECISIONS.md)) | — | [30](architecture/30-web-console.md) |
| D-93 | **Command control** | Layered: operations-without-shell → exec allowlist → sudo policy → eBPF → alerts | Shell filtering alone | — | [24](architecture/24-command-control.md) |
| D-94 | Directory-joined hosts | **SSSD already distributes sudo rules — build nothing.** Ochyros governs reaching the host; the directory governs escalation. | Reimplement sudo policy | — | [24](architecture/24-command-control.md) |
| D-91 | App identity assertion | **Signed JWT header** (`Ochyros-Jwt-Assertion`) validated against our JWKS; static header/basic-auth injection for legacy apps | App implements OIDC itself | — | [23](architecture/23-target-types.md) |
| D-47a | CLI binary names | **`och`** (user), **`ochctl`** (operator) | `ochyros`/`ochyrosctl` | Avoid `oc` — OpenShift CLI collision | [11](architecture/11-client.md) |
| D-73 | **Deployment target** | **Kubernetes-first**: Helm + Operator are the shipped artifacts for control plane and proxy | Standalone binary (kept for dev/small, must stay CI-tested) | — | [20](architecture/20-kubernetes-deployment.md) |
| D-74 | Control-plane HA | Stateless replicas + Lease leader election for singletons | — | — | [20](architecture/20-kubernetes-deployment.md) |
| D-75 | Config surface | CRDs → operator → API → Postgres. API is the source of truth. | Direct etcd backend | etcd gains a query surface suitable for audit — unlikely | [20](architecture/20-kubernetes-deployment.md) |
| D-76 | Rolling updates | `preStop` drain, 600s grace, PDB `minAvailable: 2` | Naive rolling update | Never — it severs every tunnel at once | [20](architecture/20-kubernetes-deployment.md) |
| D-77 | **SCIM** | Mirror for lifecycle + group roster. **Auto-lock on `active:false`** is the priority. | Login-time-only | — | [19](architecture/19-identity-integrations.md) |
| D-78 | Device trust | Hardware-bound identity (TPM/Secure Enclave) = strong. Posture = weak signal. Roll out via `audit` mode. | None | — | [19](architecture/19-identity-integrations.md) |
| D-79 | Workload identity | **Certs via attestation join wherever possible.** OAuth2 only where certs are impossible. | OAuth2-first | — | [19](architecture/19-identity-integrations.md) |
| D-48 | Role binding | Computed at login from IdP claims via an `auth_connector` | Local `user` records (break-glass, no-IdP deployments) | — | [14](architecture/14-identity-mapping-and-jit.md) |
| D-49 | Role combination | Additive allows, union of denies; **most restrictive option wins** | — | — | [14](architecture/14-identity-mapping-and-jit.md) |
| D-50 | JIT elevation | Access requests: approval thresholds, bounded TTL, `access_request_id` in the cert | Standing access | — | [14](architecture/14-identity-mapping-and-jit.md) |
| D-51 | Request granularity | Ship both role and **resource** requests; default the UI to resource | Role-only | — | [14](architecture/14-identity-mapping-and-jit.md) |
| D-52 | Break-glass | No approval, but MFA + recording + moderator + immediate page | Deny entirely | — | [14](architecture/14-identity-mapping-and-jit.md) |
| D-82 | **Moderated sessions** | `require_session_join` gates session start at the agent; `on_leave: terminate\|pause`; terminate rides the **control stream**, not stdin | None | — | [21](architecture/21-moderated-sessions.md) |
| D-83 | Per-session MFA | **WebAuthn touch → single-use, target-scoped, 60s cert.** Never TOTP. | TOTP (rejected: phishable, unusable per-connection) | — | [06](architecture/06-authorization.md) |
| D-84 | Login MFA | **Read from the IdP assertion.** If SSO enforced MFA, do not ask again. | Always re-challenge | — | [06](architecture/06-authorization.md) |
| D-85 | Compliance posture | We produce **evidence**, not compliance. Never claim "FedRAMP certified" or "SOC 2 compliant" for self-hosted software. | Marketing claims | Never — it is a legal exposure | [22](architecture/22-compliance.md) |
| D-53 | Auto-approval | Allowed for read-only, or with a strong external signal (active on-call/incident). Never for access-granting operations. | Human-only | — | [14](architecture/14-identity-mapping-and-jit.md) |

---

## 🌀 Open — not yet decided

| ID | Question | Why it matters | Blocking |
|----|----------|----------------|----------|
| ~~D-60~~ | ~~License~~ | ✅ **Resolved: Apache 2.0, single licence, whole project.** See D-60a. |
| ~~D-61~~ | ~~Database access in v1?~~ | ✅ **Resolved: post-v1, M9, PostgreSQL first.** Sequencing in [23](architecture/23-target-types.md). One wire-protocol implementation per database — no shortcuts. |
| ~~D-62~~ | ~~Windows client~~ | ✅ **Resolved: parked.** Linux and macOS only. ConPTY is a separate code path; revisit on demand. |
| ~~D-80~~ | ~~FIPS vs PQC mutually exclusive~~ | ✅ **Resolved — and the earlier framing was wrong.** FIPS 140-3 governs cryptographic *modules*, not disk encryption. ML-KEM **is** approved (FIPS 203, Aug 2024); what lags is CMVP-**validated implementations**. A temporary module-supply gap, not a standards conflict. Ship both profiles, log the active one, re-check each Go release. [16](architecture/16-cryptography.md) |
| D-92 | **Clientless HTTP needs the proxy to hold a browser session cookie — does that break [D-04](DECISIONS.md)?** | The proxy is meant never to hold user identity. A browser session may force an exception, or a redesign routing the cookie check to the agent. | **Before M10** |
| D-81 | HSM key backup: vendor cloning with an M-of-N ceremony, or accept that root loss = re-establish trust? | **Must be decided at key-generation time — it cannot be retrofitted.** | Before first production install |
| ~~D-63~~ | ~~Generation-counter violation: auto-lock or alarm?~~ | ✅ **Resolved: auto-lock bots, alarm-only for node agents.** Node snapshot restores are the expected false positive and are named in the event; bots have no such excuse. [05](architecture/05-credential-lifecycle.md) |
| ~~D-64~~ | ~~Multi-cluster / trusted clusters~~ | ✅ **Resolved (scope): v1 is a single trust domain per installation; federation is deferred to post-1.0.** The trust-domain naming rule ([D-25a](DECISIONS.md), DNS-format + unique) already keeps federation possible without a retrofit. Federation *design* remains gap #7. [03](architecture/03-identity-and-pki.md) |
| ~~D-65~~ | ~~Approval workflow~~ | ✅ **Resolved: both.** Core ships the API, event stream, and signed webhooks. Approvals happen in **plugins** — separate processes with a narrow bot identity. Reference: Slack + PagerDuty (page **and** on-call auto-approve). [14](architecture/14-identity-mapping-and-jit.md) |
| ~~D-66~~ | ~~Control plane HA model~~ | ✅ **Resolved** — stateless replicas + `coordination.k8s.io/Lease` leader election for singleton tasks. [20](architecture/20-kubernetes-deployment.md) | — |
| ~~D-71~~ | ~~Contribute to Octelium instead?~~ | ✅ **Resolved: no.** Every comparable platform gates features behind an enterprise tier; a fully-open alternative is the reason this exists. |
| ~~D-67~~ | ~~Resource/config API shape~~ | ✅ **Resolved** — the API is the source of truth; **CRDs are an input method** reconciled by an operator. Postgres stays the backend. [20](architecture/20-kubernetes-deployment.md) | — |
| ~~D-68~~ | ~~Port forwarding?~~ | ✅ **Resolved: yes, supported.** Off by default, gated per role by a **target allowlist** (host+port globs), with a `port_forward` audit event per connection. The tunnel's contents are not recorded — never claim otherwise. |
| ~~D-69~~ | ~~Access lists / recertification — build or leave to the IdP?~~ | ✅ **Resolved: build it, post-M7.** The IdP cannot express "re-attest this Ochyros role quarterly"; it is what SOC 2 access reviews want. [14](architecture/14-identity-mapping-and-jit.md) |
| ~~D-70~~ | ~~Request templates?~~ | ✅ **Resolved: yes.** `kind: request_template` with `reason_pattern` enforcing a ticket reference. [14](architecture/14-identity-mapping-and-jit.md) |

---

## Not yet documented

Gaps I would fill next, in priority order. Each is a missing design doc, not a
missing decision.

| Priority | Topic | Why it matters |
|---|---|---|
| ~~1~~ | ~~Threat model~~ | ✅ **Written — [26](architecture/26-threat-model.md).** Attacker-position matrix (11 positions), a claims audit across all docs, attack walkthroughs, accepted residual risks, and assumptions. Validates [D-03](DECISIONS.md)/[D-04](DECISIONS.md). |
| ~~2~~ | ~~Control plane & storage~~ | ✅ **Written — [25](architecture/25-control-plane-and-storage.md).** Watch stream (revision log + resume cursor), leader election, cache/staleness, partition behavior, backend abstraction, backup/restore. |
| ~~3~~ | ~~Observability~~ | ✅ Written — [17](architecture/17-observability.md). **Operations** (upgrade/version-skew, backup/restore, DR) still outstanding. |
| ~~4~~ | ~~API & resource model~~ | ✅ **Written — [32](architecture/32-api-and-resource-model.md).** Resource envelope, kind catalogue, versioning + strict validation, `Apply` + optimistic concurrency, provenance/GitOps, Terraform. Complements the RPC surface in [29](architecture/29-api-reference.md). |
| **4b** | **Crypto review** | An external cryptographic review before production use. Listed as a gap because it is a deliverable, not a document we write. |
| **5** | **Testing strategy** | How you test a distributed security system: integration with real Postgres and a kind cluster, fuzzing the k8s path parser, chaos on tunnel failure, CA rotation with deliberately-offline agents. |
| 5b | **Operations** | Upgrade/version-skew policy and DR runbooks. Backup/restore now covered by [25](architecture/25-control-plane-and-storage.md); upgrade/version-skew still outstanding. |
| 6 | **Adoption & migration** | How a company with existing `sshd` and kubeconfigs adopts this incrementally. Determines whether anyone actually switches. |
| 7 | **Multi-cluster federation** | D-64. Deferred, but the trust-domain design constrains [03](architecture/03-identity-and-pki.md) today. |
| 8 | **Performance & scale targets** | Explicit numbers to design and benchmark against. |
| ~~9~~ | ~~Licensing & OSS strategy~~ | ✅ Resolved — Apache 2.0, single licence (D-60a) + the no-feature-gating commitment (D-1b). |

---

## Changing a decision

- **⚙️ Default** — open a PR against the design doc, update the row here. Note
  what changed your mind in the doc's rationale.
- **🔒 Locked** — needs an explicit "this is a different product" conversation.
  If a locked row genuinely no longer holds, supersede it with a new ID rather
  than editing it in place, so the history stays legible.
- **🌀 Open** — resolve it by moving the row into ⚙️ or 🔒 with a rationale in
  the relevant doc. Do not let it be settled implicitly by the first PR that
  touches the area.
