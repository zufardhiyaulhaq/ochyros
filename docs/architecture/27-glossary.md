# 27 — Glossary

Every term used across these documents, grouped by area, alphabetical within each
group. The short version lives in [00](00-overview.md); this is the complete one.
The **See** column points at the document where the term is designed.

## Components & CLIs

| Term | Meaning | See |
|---|---|---|
| **Ochyros** | The project. Greek *οχυρός*, "fortified". | [README](README.md) |
| **`ochyros-auth`** | The control plane. Issues certs, stores policy, receives audit, runs the watch stream. Highest trust. | [00](00-overview.md) |
| **`ochyros-proxy`** | Internet-facing data-plane relay. Routes client sessions to agents; terminates no user TLS. Lowest trust. | [00](00-overview.md) |
| **`ochyros-agent`** | Long-running process on a VM (**node agent**) or in a cluster (**kube agent**). Holds tunnels, terminates sessions, enforces policy, records. | [00](00-overview.md) |
| **`ochyros-operator`** | Kubernetes operator that reconciles CRDs into the API. | [20](20-kubernetes-deployment.md) |
| **`och`** | The user CLI — login, ssh, kube, requests, replay. | [11](11-client.md) |
| **`ochctl`** | The operator CLI — roles, tokens, locks, CA rotation, status. | [11](11-client.md) |

## Connectivity & Transport

| Term | Meaning | See |
|---|---|---|
| **ALPN** | Application-Layer Protocol Negotiation — the TLS field that names the subsystem (`ochyros-tunnel`, `ochyros-ssh`, `ochyros-api`, …). Read from the `ClientHello` to demux. | [02](02-transport-and-multiplexing.md) |
| **ClientHello** | The first, unencrypted TLS handshake message; carries SNI + ALPN. The proxy reads it to route without terminating TLS. | [02](02-transport-and-multiplexing.md) |
| **Connection migration** | QUIC's ability to survive a client IP change without dropping the connection. | [02](02-transport-and-multiplexing.md) |
| **Coupon-collector discovery** | Redial-through-the-LB-and-dedupe method by which an agent reaches every proxy behind one DNS name. | [09](09-proxy-topology.md) |
| **`DialRequest`** | Routing + audit preamble the proxy writes on a tunnel stream before relaying. **Never carries identity.** | [02](02-transport-and-multiplexing.md) |
| **Head-of-line (HOL) blocking** | One lost TCP packet stalling every multiplexed stream. QUIC avoids it; yamux-over-TCP does not. | [02](02-transport-and-multiplexing.md) |
| **The inversion** | The agent dials the socket; the proxy opens the streams. The reverse-tunnel trick that removes NAT traversal. | [02](02-transport-and-multiplexing.md) |
| **Mesh** | Peer-to-peer connectivity (WireGuard/Tailscale) — rejected: no central path for L7 RBAC or recording. | [01](01-connectivity-model.md) |
| **Passthrough** | The proxy routes on SNI and relays encrypted bytes without terminating the TLS. How the agent gets the client's mTLS. | [02](02-transport-and-multiplexing.md) |
| **QUIC** | UDP-based transport, TLS 1.3 built in. The **primary** tunnel transport. | [02](02-transport-and-multiplexing.md) |
| **Relay** | Hub-and-spoke through a central proxy. The chosen architecture. | [01](01-connectivity-model.md) |
| **Reverse tunnel** | A persistent connection dialed **outbound** by the agent, on which the proxy opens streams backward. | [01](01-connectivity-model.md) |
| **SNI** | Server Name Indication — the TLS field carrying the target hostname; the proxy's routing key. | [02](02-transport-and-multiplexing.md) |
| **Stream** | A virtual bidirectional byte channel over one tunnel. Implements `net.Conn`. | [02](02-transport-and-multiplexing.md) |
| **TUN device** | A virtual L3 interface handing raw IP packets to a VPN. Why WireGuard is protocol-blind. | [01](01-connectivity-model.md) |
| **Tunnel** | The persistent agent↔proxy connection carrying many streams. | [02](02-transport-and-multiplexing.md) |
| **yamux** | Stream multiplexer over TCP; the **mandatory fallback** transport when UDP/443 is blocked. | [02](02-transport-and-multiplexing.md) |

## Identity & PKI

| Term | Meaning | See |
|---|---|---|
| **CA pin** | SHA-256 of the control-plane CA's public key, shipped in agent config to verify the server on first join. Public and safe to commit. | [04](04-agent-enrollment.md) |
| **Certificate Authority (CA)** | Issues certs. Ochyros builds its own, embedded in `ochyros-auth`. | [03](03-identity-and-pki.md) |
| **`crypto.Signer`** | The Go interface every CA backend (file/KMS/HSM) implements. The whole custody abstraction. | [03](03-identity-and-pki.md) |
| **CSR** | Certificate Signing Request. We take only the public key from it; every other field is ours. | [03](03-identity-and-pki.md) |
| **Custody tier** | 0–4 scale of CA-key protection (file → K8s Secret → +etcd enc → KMS → HSM). Surfaced, never gates startup. | [03](03-identity-and-pki.md) |
| **Elevated cert** | A short-TTL user cert carrying access-request roles. Default 1h, up to role `max_duration`. | [03](03-identity-and-pki.md) [14](14-identity-mapping-and-jit.md) |
| **Generation counter** | Monotonic cert extension; an older generation appearing = replay/exfiltration → lock. | [05](05-credential-lifecycle.md) |
| **Host cert** | Cert identifying an agent or proxy. Issued via a join method. 24h. | [03](03-identity-and-pki.md) |
| **HSM** | Hardware Security Module; holds a key it cannot export. Optional (custody tier 4). | [03](03-identity-and-pki.md) |
| **Intermediate CA** | Online CA (Host / User / JWT) signing leaves. A leak is recoverable without a fleet trust change. | [03](03-identity-and-pki.md) |
| **KMS** | Cloud Key Management Service (AWS/GCP/Azure). Custody tier 3. | [03](03-identity-and-pki.md) |
| **Leaf** | An end-entity cert (user/host/proxy). Ed25519. | [03](03-identity-and-pki.md) |
| **Registration authority** | What we are: we decide *what* goes in a cert; the backend decides *how* to sign. | [03](03-identity-and-pki.md) |
| **Renewal** | Reissuing a leaf, authenticated by the cert it replaces. Hours. (≠ rotation.) | [05](05-credential-lifecycle.md) |
| **Root CA** | Offline trust anchor. Signs only intermediates. 10y, out of cluster. | [03](03-identity-and-pki.md) |
| **Rotation** | Replacing a CA keypair. Five-phase for the root; trivial for intermediates. | [05](05-credential-lifecycle.md) |
| **SPIFFE ID** | The identity string `spiffe://<trust-domain>/<kind>/<id>`, carried in the cert's URI SAN. | [03](03-identity-and-pki.md) |
| **SVID / X509-SVID** | SPIFFE Verifiable Identity Document — the cert form of a SPIFFE ID. | [03](03-identity-and-pki.md) |
| **Trust bundle** | The set of CA certs a peer trusts. The root is what agents pin. | [03](03-identity-and-pki.md) [05](05-credential-lifecycle.md) |
| **Trust domain** | The installation's identity — a DNS-format name, unique, immutable. Prefixes every SPIFFE ID. | [03](03-identity-and-pki.md) |
| **URI SAN** | The X.509 Subject Alternative Name field (URI form) where the SPIFFE ID lives. | [03](03-identity-and-pki.md) |
| **User cert** | Short-lived (12h) cert identifying a human. Issued via SSO. | [03](03-identity-and-pki.md) |

## Enrollment & Join

| Term | Meaning | See |
|---|---|---|
| **Attestation** | Proving *what you are* (platform identity) instead of *what you know* (a secret). The default join model. | [04](04-agent-enrollment.md) |
| **Audience (`aud`)** | The JWT claim scoping a token to Ochyros; must be a distinct value, matched on join. | [04](04-agent-enrollment.md) |
| **`in_cluster` (TokenReview)** | k8s join mode that calls the cluster's `TokenReview` API. Needs the API reachable. | [04](04-agent-enrollment.md) |
| **Join method** | How a credential-less agent gets its first cert: `token`, `kubernetes`, `iam`, `gcp`, `azure`, `github`, `tpm`. | [04](04-agent-enrollment.md) |
| **`jwks_uri`** | k8s join mode (**default**): fetch the issuer's signing keys via OIDC discovery, refresh periodically. Survives provider key rotation. | [04](04-agent-enrollment.md) |
| **JWKS** | JSON Web Key Set — the issuer's public signing keys. | [04](04-agent-enrollment.md) |
| **OIDC discovery** | Fetching `/.well-known/openid-configuration` to learn issuer + `jwks_uri`. | [04](04-agent-enrollment.md) |
| **Projected ServiceAccount token** | A short-lived, audience-scoped JWT kubelet mounts into a pod; the k8s join proof. | [04](04-agent-enrollment.md) |
| **`ProvisionToken`** | The join resource. Either a **secret** (`token`) or a **matching rule** (attestation). | [04](04-agent-enrollment.md) |
| **`static_jwks`** | k8s join mode with keys pinned in the rule. Airgap-only — breaks on provider key rotation. | [04](04-agent-enrollment.md) |
| **TPM / Endorsement Key** | Hardware attestation for bare metal; the EK chains to a manufacturer CA. | [04](04-agent-enrollment.md) [19](19-identity-integrations.md) |

## Authorization & Policy

| Term | Meaning | See |
|---|---|---|
| **Auth connector** | The resource mapping IdP claims → Ochyros roles and traits at login. | [14](14-identity-mapping-and-jit.md) |
| **Authorizer** | The pluggable policy interface. Default is the bespoke label/role evaluator; must return a reason. | [13](13-extensibility.md) |
| **CEL** | Common Expression Language — a non-Turing-complete condition language. **Deferred**; `where` reserved for it. | [18](18-prior-art.md) |
| **Claims-to-roles / -traits** | Auth-connector rules turning IdP group/attribute claims into roles and templatable traits. | [14](14-identity-mapping-and-jit.md) |
| **Deny-wins** | Any matching deny rule short-circuits all allows. Non-negotiable. | [06](06-authorization.md) |
| **Impersonation** | k8s technique: the agent calls the API server as itself but sets `Impersonate-User/Group` headers. | [08](08-kubernetes-access.md) |
| **Label selector** | Role targeting by labels (`env: [prod]`), never by identifier — survives autoscaling. | [06](06-authorization.md) |
| **Lock** | Out-of-band deny resource distributed on the watch stream; terminates live sessions. | [06](06-authorization.md) |
| **`lock_mode`** | `strict` (fail closed when the control plane is unreachable) or `best_effort` (serve from cache). | [06](06-authorization.md) |
| **`max_staleness`** | How long an agent serves cached policy during a control-plane outage (default 12h). | [06](06-authorization.md) |
| **Obligation** | A policy output beyond allow/deny — "require MFA", "record", "max TTL". | [13](13-extensibility.md) |
| **PEP / PDP** | Policy Enforcement / Decision Point. Ours co-locate at the agent (cached), not a per-request call. | [18](18-prior-art.md) |
| **Policy cache** | The agent's in-memory, watch-fed copy of roles/locks it decides from. | [06](06-authorization.md) |
| **`RequestInfoFactory`** | The upstream k8s parser we reuse to derive verb/resource/namespace. Hand-rolling it is an authz bypass. | [08](08-kubernetes-access.md) |
| **Role** | The unit of permission — allow/deny label selectors, logins, k8s resources, options. | [06](06-authorization.md) |
| **Subresource** | A k8s sub-verb like `pods/exec`, `pods/log`; granted separately from `pods`. | [08](08-kubernetes-access.md) |
| **Trait** | An IdP attribute (groups, email, team) templated into role fields via `{{external.X}}`. | [06](06-authorization.md) [14](14-identity-mapping-and-jit.md) |
| **Watch stream** | The push feed from the control plane delivering roles, locks, CA bundle, membership, inventory. | [25](25-control-plane-and-storage.md) |

## Just-in-Time & Approvals

| Term | Meaning | See |
|---|---|---|
| **Access list** | Periodic recertification of standing membership; an owner re-attests or it expires. | [14](14-identity-mapping-and-jit.md) |
| **Access request** | A time-bounded, approved elevation to extra roles/resources/commands. | [14](14-identity-mapping-and-jit.md) |
| **Auto-approval** | Rule-based approval for read-only or strong-external-signal cases; never for access-granting ops. | [14](14-identity-mapping-and-jit.md) |
| **Break-glass** | Emergency access: no approval, but MFA + recording + moderator + immediate page. | [14](14-identity-mapping-and-jit.md) |
| **Command request** | The finest granularity: submit an exact argv, get it approved, run once under a signed grant. | [24](24-command-control.md) |
| **Execution grant** | The signed, single-use token binding `{argv_hash, host_list, user, expiry}` an agent verifies. | [24](24-command-control.md) |
| **JIT** | Just-in-time access — hold nothing at rest, request it briefly with a reason. | [14](14-identity-mapping-and-jit.md) |
| **`reason_pattern`** | Regex forcing every request's reason to carry a ticket reference. | [14](14-identity-mapping-and-jit.md) |
| **Request template** | A named, structured escalation ("deploy to prod") bundling roles, TTL, required fields. | [14](14-identity-mapping-and-jit.md) |
| **`search_as_roles`** | Grants *visibility* (not access) so a user can see a resource to request it. | [14](14-identity-mapping-and-jit.md) |
| **Threshold** | Approve/deny counts required to resolve a request. | [14](14-identity-mapping-and-jit.md) |

## Sessions, Recording & Moderation

| Term | Meaning | See |
|---|---|---|
| **Agentless mode** | Proxying to an existing `sshd` where an agent can't be installed. The one documented trust exception. | [07](07-ssh-access.md) |
| **asciicast v2** | The open asciinema recording format; plays in standard players. | [10](10-audit-and-recording.md) |
| **Control stream** | Native-protocol stream 0 (Start/Resize/Signal/Exit); carries the moderator terminate so a TUI can't swallow it. | [07](07-ssh-access.md) [21](21-moderated-sessions.md) |
| **Coverage** | Audit field: `full` = a moderator was present the whole active session; `partial` = it lapsed. | [21](21-moderated-sessions.md) |
| **Fan-out** | The agent duplicating PTY output to operator + moderators + recorder. | [21](21-moderated-sessions.md) |
| **Moderated session** | A session that won't start until a qualifying moderator is present; ends if they leave. | [21](21-moderated-sessions.md) |
| **Moderator / operator / peer / observer** | Session roles: subject / can-terminate-and-satisfy / can-type / read-only. | [21](21-moderated-sessions.md) |
| **Native protocol** | Ochyros's own session protocol inside an end-to-end mTLS channel; the default for `och ssh`. | [07](07-ssh-access.md) |
| **`on_leave`** | What happens when a moderator departs: `terminate` or `pause`. | [21](21-moderated-sessions.md) |
| **PTY** | Pseudoterminal — the kernel master/slave device pair that makes a shell think it has a terminal. | [07](07-ssh-access.md) |
| **`forkpty`** | The syscall wrapper allocating a PTY and starting a process on its slave end. | [07](07-ssh-access.md) |
| **Recording proxy** | A mode where the proxy terminates the session to record it — a knowing downgrade, off by default. | [06](06-authorization.md) [07](07-ssh-access.md) |
| **`require_session_join`** | The role option that turns on moderation for a target. | [21](21-moderated-sessions.md) |
| **Session recording** | The tee of session output to storage, done at the agent. | [10](10-audit-and-recording.md) |
| **SSH wire protocol** | The compatibility session protocol (`x/crypto/ssh`) for OpenSSH tooling. ≠ OpenSSH software. | [07](07-ssh-access.md) |

## Host Identity

| Term | Meaning | See |
|---|---|---|
| **cgo** | Go's C interop; required for NSS and PAM (both load `.so` modules). | [15](15-host-identity-and-pam.md) |
| **HBAC** | FreeIPA Host-Based Access Control; evaluated in the PAM account stage. | [15](15-host-identity-and-pam.md) |
| **Kerberos / GSSAPI** | Directory auth + ticket forwarding. Deliberately **not** supported (long-lived delegatable creds). | [15](15-host-identity-and-pam.md) |
| **NSS** | Name Service Switch — `getpwnam` resolution via `nsswitch.conf`; how SSSD/LDAP users appear. | [15](15-host-identity-and-pam.md) |
| **PAM** | Pluggable Authentication Modules. We run **account** + **session** stages; **auth** is off (cert already authenticated). | [15](15-host-identity-and-pam.md) |
| **`pam_loginuid`** | Sets the kernel's immutable `loginuid` so `auditd` attributes host actions to the human. | [15](15-host-identity-and-pam.md) |
| **Provisioning mode** | How the OS user is obtained: `require` / `directory` / `create` / `create-ephemeral` / `shared`. | [15](15-host-identity-and-pam.md) |
| **SSSD** | System Security Services Daemon — the client that makes FreeIPA/AD/LDAP users resolvable via NSS. | [15](15-host-identity-and-pam.md) |

## Command Control

| Term | Meaning | See |
|---|---|---|
| **argv hash** | SHA-256 of the canonicalised command, bound to an execution grant so approved = executed. | [24](24-command-control.md) |
| **eBPF `execve` enforcement** | Kernel-level command constraint (Tetragon/Falco-style) — the only real control for interactive shells. | [24](24-command-control.md) |
| **`exec_commands`** | Allowlist for non-interactive `exec`; a control **only** with `allow_interactive: false`. | [24](24-command-control.md) |
| **Operations** | Named, argv-validated actions granted instead of a shell — the strongest control. | [24](24-command-control.md) |
| **Sudo policy** | Escalation rules; if the host is IPA/AD-joined, SSSD already distributes them — build nothing. | [24](24-command-control.md) |
| **Terminal-stream matching** | Regex on PTY bytes — **detection only**, never prevention (`action: block` forbidden). | [24](24-command-control.md) |

## Cryptography

| Term | Meaning | See |
|---|---|---|
| **AEAD** | Authenticated Encryption with Associated Data (AES-256-GCM, ChaCha20-Poly1305). | [16](16-cryptography.md) |
| **CMVP** | The program that validates crypto *modules* for FIPS. The lag is here, not in the algorithms. | [16](16-cryptography.md) |
| **CRQC** | Cryptographically Relevant Quantum Computer — the future threat PQC guards against. | [16](16-cryptography.md) |
| **Crypto agility** | Treating algorithms as swappable config, so the next migration is not a rewrite. | [16](16-cryptography.md) |
| **Harvest-now-decrypt-later** | Capturing encrypted traffic today to decrypt once a CRQC exists. Why KEM PQC is urgent. | [16](16-cryptography.md) |
| **Hybrid PQC** | Deriving the shared secret from **both** classical and post-quantum — safe if either breaks. | [16](16-cryptography.md) |
| **KEM** | Key Encapsulation Mechanism — how the session key is exchanged. ML-KEM is the PQC one. | [16](16-cryptography.md) |
| **ML-DSA / SLH-DSA** | Post-quantum **signature** algorithms (FIPS 204/205). Not yet practical; migration designed for. | [16](16-cryptography.md) |
| **ML-KEM** | The standardized post-quantum KEM (FIPS 203). Used in the hybrid. | [16](16-cryptography.md) |
| **X25519MLKEM768** | The specific hybrid group — X25519 + ML-KEM-768. Required internally. | [16](16-cryptography.md) |

## Observability

| Term | Meaning | See |
|---|---|---|
| **Cardinality** | Distinct label-value count. Identity-shaped labels are unbounded → never in metrics. | [17](17-observability.md) |
| **OTEL** | OpenTelemetry — traces (SDK) + metrics (API + Prometheus exporter). Not for audit. | [17](17-observability.md) |
| **`reason_class`** | The bounded projection of a denial reason (~10 values) safe as a metric label. | [17](17-observability.md) |
| **`slog`** | Go stdlib structured logging, with a handler that injects `trace_id`. | [17](17-observability.md) |
| **Span** | One operation in a trace. Per session/RPC/decision — never per packet or per tunnel. | [17](17-observability.md) |
| **Tail sampling** | Deciding what to keep *after* a trace completes, so failures and denials are never dropped. | [17](17-observability.md) |
| **`trace_id` / `traceparent`** | The W3C ID threading a request across all four processes; shared with audit. | [17](17-observability.md) |

## Identity Integrations

| Term | Meaning | See |
|---|---|---|
| **`act` claim** | RFC 8693 delegation claim — "actor X acting for subject Y". | [19](19-identity-integrations.md) |
| **Device posture** | Mutable device state (disk encryption, patch level). A **weak** signal; never a control if self-reported. | [19](19-identity-integrations.md) |
| **Device trust** | Hardware-bound device identity (TPM/Secure Enclave) — **strong**, defeats key exfiltration. | [19](19-identity-integrations.md) |
| **DPoP** | RFC 9449 proof-of-possession binding a bearer token to a held key. | [19](19-identity-integrations.md) |
| **EDR / MDM** | Endpoint Detection / Mobile Device Management — trustworthy posture sources (independent agents). | [19](19-identity-integrations.md) |
| **FIDO2 / WebAuthn** | Origin-bound hardware authentication; phishing-resistant. Serves MFA *and* device attestation. | [06](06-authorization.md) [19](19-identity-integrations.md) |
| **SCIM** | RFC 7644 protocol by which the IdP pushes user/group lifecycle. Its killer feature: auto-lock on deactivation. | [19](19-identity-integrations.md) |
| **Shadow record** | A SCIM-provisioned mirror record; carries lifecycle/membership, never credentials. | [19](19-identity-integrations.md) |
| **Token exchange** | RFC 8693 — swap a platform OIDC token for an Ochyros token; no secret at rest. | [19](19-identity-integrations.md) |

## MFA

| Term | Meaning | See |
|---|---|---|
| **`amr` / `acr`** | SSO assertion claims stating that (and how) MFA happened at login. | [06](06-authorization.md) |
| **Login MFA** | "Is this the right person?" — satisfied by the IdP; read from the assertion, not re-asked. | [06](06-authorization.md) |
| **Per-session MFA** | "Is that person physically present now?" — a WebAuthn touch minting a single-use, target-scoped, ~60s cert. | [06](06-authorization.md) |

## Deployment & Storage

| Term | Meaning | See |
|---|---|---|
| **Backend** | The pluggable storage interface. Default Postgres; the `Watch` method is the hard requirement. | [13](13-extensibility.md) [25](25-control-plane-and-storage.md) |
| **Bootstrap circularity** | Running the control plane in a cluster it also gates → can't fix it when broken. Mitigated three ways. | [20](20-kubernetes-deployment.md) |
| **Compaction** | Trimming the change log; a consumer too far behind gets `revision too old` → re-snapshot. | [25](25-control-plane-and-storage.md) |
| **CRD** | Custom Resource Definition — the Kubernetes **input method**, reconciled into the API. Not the backend. | [20](20-kubernetes-deployment.md) |
| **Drain** | `preStop` process that moves agents off a proxy before it stops, so a rolling update is invisible. | [20](20-kubernetes-deployment.md) |
| **`externalTrafficPolicy: Local`** | Preserves the client source IP for audit; costs LB evenness. | [20](20-kubernetes-deployment.md) |
| **L4 passthrough** | The LB forwards TCP/UDP without terminating TLS — required, since session TLS must reach the agent. | [20](20-kubernetes-deployment.md) |
| **Lease / leader election** | `coordination.k8s.io/Lease` serializing singleton tasks (CA rotation, GC, compaction). | [20](20-kubernetes-deployment.md) [25](25-control-plane-and-storage.md) |
| **`LISTEN/NOTIFY`** | Postgres pub/sub used only as a wake-up *hint* on the watch path — never the delivery mechanism. | [25](25-control-plane-and-storage.md) |
| **Revision** | The monotonic sequence number on every change; the basis of ordering and resume. | [25](25-control-plane-and-storage.md) |
| **Resume cursor** | "I'm at revision N" — how a reconnecting consumer gets a gap-free stream (so no lock is missed). | [25](25-control-plane-and-storage.md) |
| **Store epoch** | A marker bumped on DB restore; a changed epoch forces consumers to re-snapshot. | [25](25-control-plane-and-storage.md) |
| **Transactional outbox** | Writing state + its change-log row in one transaction, so the two never diverge. | [25](25-control-plane-and-storage.md) |

## Target Types

| Term | Meaning | See |
|---|---|---|
| **Application** | One of the four target types — HTTP apps, TCP apps, and cloud CLI/console. | [23](23-target-types.md) |
| **Clientless** | Browser access to an HTTP app with nothing installed; SSO in the browser. | [23](23-target-types.md) |
| **Database** | A target type; `db` resources with per-query audit. Postgres first. | [23](23-target-types.md) |
| **Discovery** | A control-plane **service** (not a target) that finds cloud resources and maps tags → labels. | [23](23-target-types.md) |
| **`Ochyros-Jwt-Assertion`** | The signed identity header injected into HTTP apps, validated against our JWKS. | [23](23-target-types.md) |
| **`ProtocolHandler`** | The interface every target type implements; what makes adding one additive. | [13](13-extensibility.md) |
| **Secretless credential injection** | The agent authenticating to a target so the user never holds the secret. | [23](23-target-types.md) |

## Compliance

| Term | Meaning | See |
|---|---|---|
| **ATO** | Authority to Operate — the outcome of FedRAMP authorization. Applies to services, not binaries. | [22](22-compliance.md) |
| **Control mapping** | The table linking each SOC 2 / NIST control to the Ochyros evidence for it. | [22](22-compliance.md) |
| **FedRAMP** | US federal cloud authorization program built on NIST 800-53. Carries the FIPS requirement. | [22](22-compliance.md) |
| **FIPS 140-3** | The standard for validated cryptographic **modules** (not disk, not algorithms). | [16](16-cryptography.md) [22](22-compliance.md) |
| **SOC 2** | An AICPA audit **report** (Type I design / Type II operation) against the Trust Services Criteria. | [22](22-compliance.md) |
| **Validated module** | A specific CMVP-certified crypto implementation. What "FIPS" practically means for us. | [16](16-cryptography.md) [22](22-compliance.md) |
