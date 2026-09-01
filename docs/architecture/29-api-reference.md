# 29 — API Reference (Draft)

> **Status: DRAFT.** Illustrative gRPC/protobuf shapes for the control plane and
> proxy, to pin down service boundaries and who may call what — not a frozen
> contract. Wire details (field numbers, pagination tokens, error models) are
> settled during M2. The API is the **source of truth**; CRDs
> ([20](20-kubernetes-deployment.md)) and `ochctl` are clients of it, and no
> endpoint may exist only for the web UI ([D-96](../DECISIONS.md)).

## Conventions

- **Transport:** gRPC over mTLS, ALPN `ochyros-api`, reached through the proxy by
  passthrough ([28](28-ports-and-protocols.md)). The **control plane terminates
  the caller's mTLS** and authorizes from the verified identity — never from
  anything the proxy asserts ([D-04](../DECISIONS.md)).
- **Identity:** every RPC's caller is the terminated client cert's SPIFFE ID.
  There is no `caller_id` field — it cannot be trusted from the body.
- **Authorization:** each RPC states the role/verb required. Human-facing calls
  map to `rules: [{resources, verbs}]` ([06](06-authorization.md)); agent calls
  require a host identity; plugin calls use a narrow bot role.
- **Versioning:** package `ochyros.v1`. One minor-version skew supported in both
  directions ([11](11-client.md)).
- **Reasons:** any denial carries a machine-readable `reason` + human `detail`
  ([D-09](../DECISIONS.md)).
- **SCIM is REST/JSON**, not gRPC (the IdP dictates the protocol) — sketched at
  the end.

---

## Control plane (`ochyros-auth`)

### JoinService — agent enrollment

Caller: an agent with **no cert yet**, over one-way TLS validated by CA pin
([04](04-agent-enrollment.md)).

```proto
service JoinService {
  // Validate the join proof, sign a host cert, return the trust bundle.
  rpc Join(JoinRequest) returns (JoinResponse);
}

message JoinRequest {
  string token_name   = 1;   // the ProvisionToken rule to match against
  string method       = 2;   // token | kubernetes | iam | gcp | azure | github | tpm
  bytes  proof        = 3;   // SA JWT | pre-signed STS request | instance doc | secret
  bytes  public_key   = 4;   // agent-generated; the ONLY thing taken from the CSR
  string host_uuid    = 5;
  map<string,string> labels = 6;   // requested; the control plane may override
}

message JoinResponse {
  bytes  host_cert    = 1;   // signed leaf, Ed25519 subject key
  repeated bytes trust_bundle = 2;   // root + intermediates (PEM)
  string spiffe_id    = 3;
  int64  generation   = 4;
}
```

### CertService — issuance & renewal

```proto
service CertService {
  // Exchange a completed SSO session (localhost-callback flow) for a user cert.
  rpc IssueUserCerts(IssueUserCertsRequest) returns (CertBundle);   // authz: valid SSO session
  // Re-issue an elevated cert for an APPROVED access request.
  rpc IssueElevatedCerts(ElevatedRequest) returns (CertBundle);     // authz: current valid cert + approval
  // Machine/host renewal, authenticated by the cert being replaced.
  rpc RenewHostCert(RenewRequest) returns (CertBundle);             // authz: current host cert (mTLS)
}

message IssueUserCertsRequest {
  string sso_session_id = 1;   // from the completed OIDC/SAML exchange
  bytes  public_key     = 2;   // to be certified
  bytes  seal_key       = 3;   // X25519 pub; response sealed to it ([11])
}

message CertBundle {
  bytes  x509_cert      = 1;
  bytes  ssh_cert       = 2;   // agentless targets only
  repeated bytes trust_bundle = 3;
  int64  generation     = 4;
  google.protobuf.Timestamp not_after = 5;
  repeated string roles = 6;
}
```

### WatchService — the push feed + inventory

The backbone ([25](25-control-plane-and-storage.md)). Consumed by agents and
proxies; served from each replica's cache with a resume cursor.

```proto
service WatchService {
  // Snapshot-then-stream. since_revision=0 → full snapshot first.
  rpc Watch(WatchRequest) returns (stream WatchEvent);   // authz: any valid host/user cert
  // Agent → control plane: heartbeat + labels, ONCE (not per tunnel — [09]).
  rpc ReportInventory(stream Heartbeat) returns (stream InventoryAck);   // authz: host cert
}

message WatchRequest {
  repeated string kinds = 1;   // role | lock | ca_bundle | member | inventory
  int64  since_revision = 2;   // resume cursor; 0 = from a fresh snapshot
  string store_epoch    = 3;   // mismatch → server signals re-snapshot ([25])
}

message WatchEvent {
  int64  revision   = 1;
  string kind       = 2;
  string key        = 3;
  Op     op         = 4;       // PUT | DELETE
  bytes  value      = 5;       // resource JSON; empty on DELETE
  string store_epoch = 6;
  bool   too_old    = 7;       // cursor below compaction → client re-snapshots
}

message Heartbeat {
  string host_uuid = 1;
  map<string,string> labels = 2;   // static + dynamic ([06])
  HealthState health = 3;
  google.protobuf.Timestamp seen_at = 4;
}
```

### AccessRequestService — JIT

```proto
service AccessRequestService {
  rpc Create(CreateAccessRequest) returns (AccessRequest);   // authz: requester
  rpc Review(ReviewRequest)        returns (AccessRequest);   // authz: review_requests; NEVER self ([D-16a])
  rpc List(ListAccessRequests)     returns (AccessRequestList);
  rpc Get(GetByID)                 returns (AccessRequest);
}

message CreateAccessRequest {
  repeated string roles     = 1;   // OR
  repeated string resources = 2;   //   resource-level ([14])
  string  reason            = 3;   // may be regex-enforced by request_template ([D-88])
  google.protobuf.Duration ttl = 4;   // capped at role max_duration; default 1h ([D-26])
  string  template          = 5;   // optional request_template name
  map<string,string> fields = 6;   // template-required fields (change_ticket, …)
}

message AccessRequest {
  string id = 1;
  State  state = 2;                 // PENDING | APPROVED | DENIED | EXPIRED
  string requester = 3;
  Thresholds thresholds = 4;
  repeated Review reviews = 5;      // each: reviewer, decision, reason
  google.protobuf.Timestamp expires = 6;
}
```

### ExecService — command requests

The [24](24-command-control.md) flow. Note the argv is **frozen at submission**
and the grant is what an agent verifies.

```proto
service ExecService {
  rpc CreateExecRequest(ExecRequest) returns (ExecRequestState);   // authz: requester
  rpc ApproveExecRequest(ApproveExec) returns (ExecGrant);         // authz: reviewer; NEVER self
  rpc GetExecGrant(GetByID)           returns (ExecGrant);         // authz: requester (to run)
}

message ExecRequest {
  repeated string argv = 1;         // canonicalised; NOT a shell string unless shell=true
  bool   shell         = 2;         // /bin/sh -c — flagged loudly to the approver ([24])
  string host_selector = 3;         // resolved+frozen at APPROVAL, not now ([D-1g])
  string reason        = 4;
  google.protobuf.Duration max_runtime = 5;
}

message ExecGrant {
  string id          = 1;
  bytes  argv_hash   = 2;           // SHA-256; agent refuses on mismatch ([D-1f])
  repeated string host_list = 3;    // frozen set; agent runs ONLY these
  string user        = 4;
  bytes  signature   = 5;           // control-plane signed, single-use ([D-03])
  google.protobuf.Timestamp expires = 6;   // ~15m
}
```

### MFAService — per-session

```proto
service MFAService {
  rpc CreateChallenge(ChallengeRequest) returns (WebAuthnChallenge);   // authz: current cert
  // Verify the assertion; mint a single-use, target-scoped, ~60s cert ([D-83]).
  rpc Verify(MFAAssertion) returns (CertBundle);
}

message ChallengeRequest { string target = 1; }   // exactly one target — scopes the cert
```

### ResourceService — CRUD for config

One generic surface over every config kind; Kubernetes RBAC on CRDs and `ochctl`
both funnel here.

```proto
service ResourceService {
  rpc Apply(Resource)       returns (Resource);        // authz: rules verb create|update on the kind
  rpc Get(ResourceRef)      returns (Resource);
  rpc Delete(ResourceRef)   returns (google.protobuf.Empty);
  rpc List(ListResources)   returns (ResourceList);
}

message Resource {
  string kind = 1;   // role | token | lock | oidc_connector | request_template
                     // | access_list | app | db | node | discovery_config
  string name = 2;
  bytes  spec = 3;   // kind-specific JSON, schema-validated
  Provenance provenance = 4;   // operator | ochctl | api — reject cross-writes ([20])
  int64  revision = 5;
}
```

> **Locks are a `ResourceService` kind** (`kind: lock`) but latency-critical:
> a create emits a `WatchEvent` that agents act on within seconds
> ([06](06-authorization.md), [25](25-control-plane-and-storage.md)).

### AuditService — ingest & query

```proto
service AuditService {
  rpc SubmitEvents(stream AuditEvent) returns (SubmitAck);   // authz: agent host cert
  rpc ListSessions(ListSessionsQuery) returns (SessionList); // authz: rules read on session
  rpc GetRecording(RecordingRef)      returns (stream RecordingChunk);   // emits session.replay
  // Compliance evidence export ([22]).
  rpc AuditReport(ReportQuery)        returns (stream ReportRow);
}
```

Event ingest is best-effort-buffered at the agent and **never blocks a session**
([D-42](../DECISIONS.md)); audit is a separate pipeline from telemetry
([D-19](../DECISIONS.md)).

---

## Proxy (`ochyros-proxy`)

The proxy is mostly a **relay**, not an API surface. It exposes little of its own
and consumes the control plane's `WatchService`.

### What the proxy does *not* do

- It does **not** terminate user-session TLS — it routes on the `ClientHello` and
  relays ([D-04](../DECISIONS.md)). "Route a session" is not an RPC; it is a splice.
- It does **not** authorize sessions — the agent does. Proxy-side filtering
  (`och ls`) is UX, not a boundary ([06](06-authorization.md)).

### AgentControl — RPCs the proxy calls *on the agent*

Served by the agent over a tunnel stream (gRPC over the mux,
[02](02-transport-and-multiplexing.md)); the proxy is the client.

```proto
service AgentControl {
  rpc GetInventory(google.protobuf.Empty) returns (Inventory);
  rpc TerminateSession(TerminateRequest)  returns (google.protobuf.Empty);   // lock / request-expiry / drain
  rpc NotifyLock(Lock)                    returns (google.protobuf.Empty);   // fast-path lock hint
  rpc Health(google.protobuf.Empty)       returns (HealthState);
}

message TerminateRequest {
  string session_id = 1;
  string reason     = 2;   // written to the user's terminal
}
```

### Tunnel handshake — proxy → agent announcement

Not gRPC; part of tunnel establishment. On connect the proxy announces itself so
the agent can complete the coupon-collector discovery ([09](09-proxy-topology.md)):

```
proxy → agent, on handshake:
  proxy_id        : "proxy-2"
  proxy_list      : ["proxy-1","proxy-2","proxy-3"]   // full current membership
  transport       : "quic" | "tcp"
```

### Proxy → control plane

The proxy is a `WatchService` **client**: it consumes `member`, `lock`, and
`role` (for UX filtering) events, and relays `ochyros-api` calls from agents and
clients by passthrough — it originates none of them on their behalf.

### Health endpoints (both proxy and control plane)

Plain HTTP on `:8080`, never internet-exposed ([28](28-ports-and-protocols.md)):

```
GET /healthz   liveness — MUST NOT touch the database
GET /readyz    proxy: control-plane conn up AND :443 listeners bound   (NOT agent count — [25])
               auth:  database reachable AND CA loaded
GET /metrics   Prometheus ([17])
GET /debug/pprof/*   authenticated, off by default
```

---

## SCIM (REST, on the control plane)

The IdP dictates REST/JSON ([19](19-identity-integrations.md)); authenticated by a
long-lived scoped bearer token (a deliberate [D-05](../DECISIONS.md) exception).

```
GET    /scim/v2/ServiceProviderConfig      capability discovery
GET    /scim/v2/Users?filter=...           list (userName eq, externalId eq, active eq)
POST   /scim/v2/Users                       create shadow record
PATCH  /scim/v2/Users/{id}                  ★ {active:false} → auto-create a Lock ([D-77])
GET|POST|PATCH /scim/v2/Groups              roster + membership
GET    /scim/v2/Schemas, /ResourceTypes     required by Okta/Entra
```

Every operation is **idempotent** (IdPs retry hard), keyed on the IdP's stable
`externalId`, never `userName`.

---

## Caller-authorization summary

| Caller | Identity | May call |
|---|---|---|
| **Agent** (host cert) | `spiffe://…/agent/…` | `Join`→`RenewHostCert`, `Watch`, `ReportInventory`, `SubmitEvents`; serves `AgentControl` |
| **User** (`och`) | `spiffe://…/user/…` | `IssueUserCerts`, `Issue*`/`AccessRequest*`/`Exec*` (as own), `MFA*`, read `ResourceService`/`AuditService` per role |
| **Operator** (`ochctl`) | user cert w/ admin rules | full `ResourceService`, `Lock` create, CA rotation |
| **Approval plugin** (bot cert) | `spiffe://…/bot/…` | `AccessRequestService` list/read/**review** only — cannot open sessions ([14](14-identity-mapping-and-jit.md)) |
| **Proxy** (host cert) | `spiffe://…/proxy/…` | `Watch` (consume); relays `ochyros-api`; calls `AgentControl` |
| **IdP** | SCIM bearer token | `/scim/v2/*` only, `scim:write` scope |

## Open questions

- ~~Generic `ResourceService` vs typed per kind?~~ ✅ **Resolved: generic for v1**
  (less code; per-kind schema validation lives in the spec validators). Revisit
  if discoverability demands typed services.
- Does `Watch` need server-side filtering by label, or do consumers filter? (Label
  filtering server-side cuts fan-out but complicates the cursor.)
- Pagination model for `List*` — opaque cursor vs revision-based.
- Is audit ingest better as gRPC streaming or a batched write API at very high
  event rates?
- ~~OIDC discovery + JWKS endpoint now or later?~~ ✅ **Resolved: with M10**, when
  HTTP-app JWT validation needs it ([23](23-target-types.md)).
