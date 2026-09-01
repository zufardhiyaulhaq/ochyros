# 17 — Observability

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: OpenTelemetry from day zero, in every binary. **Traces** via the
> OTEL SDK. **Metrics** via the OTEL API with a Prometheus exporter. **Logs** via
> `log/slog` with automatic trace correlation — not the OTEL logs SDK.
> **Audit is not telemetry** and does not share this pipeline.

## Why this system is unusually hard to debug

A single "I can't connect to node-7" crosses four processes, and the connection
is established *backwards* through a tunnel:

```
client ──▶ proxy ──▶ (stream opened backwards) ──▶ agent ──▶ PTY
              │                                      │
              └────── control plane ─────────────────┘
                    (certs, policy, locks)
```

That one error message could be any of:

```
cert expired · cert generation stale · lock in force · proxy filtered it
· tunnel dead · QUIC blocked and fallback failed · agent policy cache stale
· no matching allow rule · deny rule matched · per-session MFA required
· access request expired · PAM account stage denied · host user missing
· NSS lookup hung on LDAP · PTY allocation failed
```

Fourteen different components saying no, and the user sees one line. **The single
highest-value investment is one trace ID threading all of it.** Everything below
serves that.

## Is OTEL good enough?

| Signal | Verdict | Reasoning |
|---|---|---|
| **Traces** | ✅ **Yes, unambiguously** | Mature Go SDK, `context.Context` propagation is natural in Go, `otelgrpc`/`otelhttp` are solid. This is OTEL's strongest signal and exactly our problem shape. |
| **Metrics** | ✅ **Yes — OTEL metrics API; the exporter is a deployment choice** | Instrument once against the OTEL metrics *API* (vendor-neutral call sites), then attach exporters: a **Prometheus exporter** (pull, `/metrics`) and/or an **OTLP exporter** (push). Both run **at once** on the same instrumentation. In-cluster components (proxy, control plane) default to scrape and may *additionally* push OTLP; agents push OTLP only — no inbound ([28](28-ports-and-protocols.md)). |
| **Logs** | ⚠️ **Use `log/slog` instead** | The OTEL logs SDK is the newest and thinnest of the three signals. `slog` is stdlib, excellent, and a custom handler gives us trace correlation. Offer an `otelslog` bridge for users who want OTLP logs — do not require it. |
| **Profiling** | ❌ Not OTEL | The profiling signal is still immature. Ship `net/http/pprof` on the debug listener instead. |
| **Audit** | ❌ **Deliberately not OTEL** | See below. This is the most important line in this document. |

### Audit is not telemetry

They look similar and have opposite requirements. Routing audit through the
telemetry pipeline is a compliance failure waiting to happen.

| | **Telemetry** | **Audit** ([10](10-audit-and-recording.md)) |
|---|---|---|
| Sampling | Expected | ❌ **Never** |
| Loss tolerance | Acceptable, best-effort | ❌ **None** — buffer to disk, alarm |
| Retention | Days to weeks | Years |
| Integrity | Irrelevant | Hash-chained, tamper-evident |
| Consumer | An engineer debugging | An auditor, an investigator, a court |
| Backpressure | Drop | Buffer, then drop **oldest** with a counter |

**Separate pipelines, one shared identifier.** Every audit event carries the
`trace_id`, so you can pivot from an audit finding to the full distributed trace —
without the audit record depending on the telemetry backend being up.

## Trace model

### One trace per session — not per tunnel

A tunnel lives for days. **A tunnel must not be a span.** Multi-day spans break
every tracing backend and tell you nothing.

```
tunnel  →  metrics + logs (it is a resource, not an operation)
session →  a trace (it is an operation with a beginning and an end)
```

### The session trace

```
session                                    [root, started at the proxy]
├─ authn.verify_client_cert                proxy
├─ authz.proxy_filter                      proxy  (coarse, not a boundary)
├─ tunnel.open_stream                      proxy  { transport, proxy_id }
│   └───────── context injected into DialRequest ──────────┐
├─ agent.handle_stream                                     │  agent
│  ├─ authn.verify_client_cert             ← the D-03 invariant, VISIBLE
│  ├─ locks.check                          { locked, lock_name }
│  ├─ authz.evaluate                       { roles, decision, reason }
│  ├─ host.resolve_user                    ← NSS/SSSD: a known latency sink
│  ├─ pam.account                          { result }        [15]
│  ├─ pam.open_session
│  └─ pty.start                            { login, uid }
└─ session.active                          duration, bytes, exit code
```

Seeing `authn.verify_client_cert` appear **twice** — once at the proxy, once at
the agent — is the architecture's core security property made visible in a trace.
If it ever appears once, something is very wrong.

### Propagating across the tunnel

OTEL propagators assume HTTP headers or gRPC metadata. Our `DialRequest`
([02](02-transport-and-multiplexing.md)) is custom JSON on a raw stream, so
inject and extract manually:

```go
// PROXY — inject
carrier := propagation.MapCarrier{}
otel.GetTextMapPropagator().Inject(ctx, carrier)
req.TraceContext = carrier            // add to DialRequest

// AGENT — extract
ctx = otel.GetTextMapPropagator().Extract(ctx,
        propagation.MapCarrier(req.TraceContext))
```

Use **W3C `traceparent`** format. `request_id` in `DialRequest` becomes the
trace ID rather than a separate identifier — one ID, everywhere.

### Sampling must be outcome-aware

Head sampling at 10% drops 90% of failures, which are the only traces anyone ever
looks for. Use the **OTEL Collector with tail sampling**, deciding after the trace
completes:

```yaml
tail_sampling:
  policies:
    - name: errors            # ALWAYS keep
      type: status_code
      status_code: { status_codes: [ERROR] }
    - name: denials           # ALWAYS keep
      type: string_attribute
      string_attribute: { key: authz.decision, values: [deny] }
    - name: security-events   # ALWAYS keep
      type: string_attribute
      string_attribute:
        key: event.kind
        values: [join, cert.issue, ca.rotation, lock.enforce, break_glass]
    - name: slow
      type: latency
      latency: { threshold_ms: 1000 }
    - name: baseline
      type: probabilistic
      probabilistic: { sampling_percentage: 5 }
```

Never sample away a denial. "Why was I denied?" is the question this system exists
to answer.

## Metrics

### The cardinality rule

Every natural dimension in this system is identity-shaped and unbounded:

| Label | Cardinality | In metrics? |
|---|---|---|
| `user` | thousands | ❌ **Never** |
| `host_id` / `node` | tens of thousands | ❌ **Never** |
| `session_id` | unbounded | ❌ **Never** |
| `namespace`, `pod` | thousands | ❌ **Never** |
| `cluster`, `protocol`, `transport`, `decision`, `reason_class`, `method` | < 20 each | ✅ Yes |

> **Identity belongs in traces and logs. Metrics get bounded dimensions only.**
> A `ochyros_sessions_total{user="alice"}` counter looks harmless in dev and melts
> Prometheus at 5,000 employees. Enforce this in code review — it is the single
> easiest way to make the system unmonitorable.

`reason_class` is the bounded projection of a denial reason: `expired_cert`,
`no_allow_rule`, `deny_rule`, `locked`, `mfa_required`, `request_expired`,
`pam_denied`, `host_user_missing`, `stale_policy`. Roughly ten values. The full
reason string goes in the trace and the audit event.

### Metrics that matter

**Transport** — the tunnel is the thing that breaks:

```
ochyros_tunnel_up{proxy_id, transport}                       gauge
ochyros_tunnel_reconnects_total{transport, reason}           counter
ochyros_tunnel_streams_open{proxy_id}                        gauge
ochyros_transport_fallback_total{from="quic", to="tcp"}      counter   ★
ochyros_tunnel_rtt_seconds{proxy_id}                         histogram
```

★ **The QUIC→TCP fallback rate is the most important single metric in the
system.** It is the only way to learn that UDP/443 is being blocked in the field
([02](02-transport-and-multiplexing.md)). Alert on any sustained non-zero rate.

**Sessions** — RED:

```
ochyros_sessions_active{protocol}                            gauge
ochyros_session_setup_duration_seconds{protocol, result}     histogram
ochyros_session_duration_seconds{protocol}                   histogram
ochyros_session_terminated_total{reason}                     counter
```

`reason` includes `access_request_expired` and `locked` — that is how you verify
JIT and locks actually kill live sessions ([14](14-identity-mapping-and-jit.md)),
rather than merely claiming to.

**Authorization:**

```
ochyros_authz_decisions_total{decision, reason_class}        counter
ochyros_policy_cache_age_seconds                             gauge     ★
ochyros_locks_active                                         gauge
```

★ **`policy_cache_age_seconds` catches the worst class of bug in this design:**
an agent serving stale policy because its watch stream silently died
([06](06-authorization.md)). Alert well before `max_staleness`.

**Identity:**

```
ochyros_cert_issued_total{kind}                              counter
ochyros_cert_expiry_seconds{kind}                            gauge     ★
ochyros_join_attempts_total{method, result}                  counter
ochyros_generation_violations_total                          counter   ★
ochyros_ca_rotation_phase{ca}                                gauge
```

★ `cert_expiry_seconds` on the agent's own cert catches renewal failure *before*
the outage ([05](05-credential-lifecycle.md)). ★ `generation_violations_total`
should be permanently zero — page on any increment; it means credential replay or
a snapshot restore.

**Crypto** — [16](16-cryptography.md) explicitly requires this:

```
ochyros_tls_handshakes_total{kex_group, tls_version, result}  counter
```

When the next crypto migration comes, the first question is "what is still on the
old profile?" This makes that a query rather than a fleet survey.

**Control plane:**

```
ochyros_watch_stream_lag_seconds{consumer_kind}              gauge
ochyros_backend_operation_duration_seconds{op}               histogram
ochyros_agents_connected                                     gauge
```

## Logs

`log/slog`, structured, with a handler that injects trace correlation
automatically:

```go
type traceHandler struct{ slog.Handler }

func (h traceHandler) Handle(ctx context.Context, r slog.Record) error {
    if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
        r.AddAttrs(
            slog.String("trace_id", sc.TraceID().String()),
            slog.String("span_id", sc.SpanID().String()),
        )
    }
    return h.Handler.Handle(ctx, r)
}
```

**Always pass `context.Context` to the logger.** A log line without a trace ID is
a log line you cannot correlate, which in a four-process request path makes it
nearly useless.

Conventions:

| Rule | Why |
|---|---|
| `slog.LevelInfo` default; `Debug` opt-in per component | An agent at debug level on 10k hosts is its own outage |
| **Never log certificate private keys, tokens, or session bytes** | Enforce with a linter and a review checklist |
| Log the **decision reason** on every denial | Same string as the audit event and the span attribute |
| Redact IdP claims to a stable hash unless `Debug` | Claims contain PII |

## Deployment: telemetry must not require its own egress

The agent runs on customer infrastructure, often with **only outbound 443 to the
proxy** ([01](01-connectivity-model.md)). Requiring it to also reach an external
OTLP endpoint breaks the core operational promise.

```
DEFAULT   agent ── telemetry over the existing tunnel ──▶ proxy
                                                            │
                                             control plane ─┴─▶ OTLP collector
                                                                (operator's choice)

OPT-IN    agent ──▶ a local/nearby OTLP endpoint, configured explicitly
```

**Route telemetry through the tunnel by default.** It already exists, it is
already authenticated, and it needs no new firewall rule. The control plane
re-exports to whatever the operator runs.

**In-cluster components support both pull and push.** The proxy and control plane
have direct network egress, so they are Prometheus-scraped by default *and* can
push OTLP to the same collector the agents' tunnelled metrics land in. An operator
can therefore run **one uniform OTLP pipeline end to end** (everything pushing to
one collector) or the conventional **scrape-in-cluster + push-from-agents** split.
Same instrumentation either way; only the exporter config differs. Agents are
push-only because they accept no inbound ([D-02](../DECISIONS.md)).

Telemetry export must be **best-effort and non-blocking**: a stalled collector
must never stall a session. Bounded queue, drop with a counter, carry on.

## Health and readiness

Separate from metrics, on the debug listener:

```
/healthz    process is alive
/readyz     agent: valid cert AND ≥1 tunnel up AND policy cache fresh
            proxy: control-plane connection up AND listeners bound to :443
/metrics    Prometheus
/debug/pprof  ★ authenticated, off by default
```

★ Ship pprof, gated. At 50k connections on a proxy, a live heap and goroutine
profile is the difference between diagnosing a leak in minutes and guessing for
days.

> **Proxy readiness must NOT depend on agent count.** Agents reach the proxy
> *through* the load balancer, and the LB only routes to ready pods — so gating
> readiness on "≥1 agent connected" deadlocks every fresh install and every new
> proxy replica (no agents → never ready → no agents). Agent count is a metric
> to alert on, never a readiness gate. Ready = control-plane connection up and
> the `:443` listeners are bound.

## `och debug` — worth more than any dashboard

Dashboards tell you something is wrong. These tell you *why*, for one specific
user, right now:

```sh
och debug cert                     # decode my cert: roles, traits, expiry, generation
och debug tunnels                  # which proxies, which transport, RTT, stream count
och debug policy \                 # DRY-RUN an authz decision end to end
    --user=alice --node=node-7 --login=root
```

```
$ och debug policy --user=alice --node=node-7 --login=root
DENIED

  ✓ certificate valid            expires in 9h14m, generation 3
  ✓ not locked
  ✓ roles resolved               developer, oncall  (cache age 12s)
  ✓ node matched                 labels: env=prod team=payments
  ✗ login 'root' not permitted   developer.allow.logins = [alice, ubuntu]
                                 oncall.allow.logins    = [alice]

  Suggestion: och request create --roles=prod-admin --reason="..."
```

**Build this during M4, not M7.** Most support load in systems of this shape is
"why was I denied," and a dry-run tool answers it without anyone reading a log.

## Cost

| Concern | Mitigation |
|---|---|
| Span allocation on a hot path | Span per *session*, per *RPC*, per *policy decision*. **Never** per read/write or per packet. |
| High-volume `kube.request` | These are audit events, not spans. Trace only denials and errors. |
| Metric cardinality | The rule above. Add a CI check that greps for identity-shaped label names. |
| Agent footprint | Batch exporter, bounded queue, 10s flush. Target < 20 MB RSS for telemetry. |

## Implementation order

Telemetry is not a phase — it ships with each milestone.

| Milestone | Add |
|---|---|
| M1 tunnel | `tunnel_up`, `reconnects_total`, `transport_fallback_total`, slog + `/healthz` |
| M2 PKI | Trace propagation through `DialRequest`; cert and join metrics |
| M3 SSH | Full session trace; session metrics |
| M4 RBAC | `authz_decisions_total`, `policy_cache_age_seconds`, **`och debug policy`** |
| M5 k8s | Kube request spans (denials + errors only) |
| M6 audit | `trace_id` in audit events; verify the two pipelines are independent |
| M7 hardening | Dashboards, alert rules, runbooks |

## Open questions

- Do we ship default Grafana dashboards and Prometheus alert rules as part of the
  repo? (Leaning yes — an OSS infra product without them gets deployed blind.)
- Should the control plane expose a fleet-wide health API so `ochctl status` can
  answer "which agents are unhealthy" without a metrics backend?
- Is per-session tracing too expensive at 10k concurrent sessions, or does tail
  sampling handle it?
- Do we need OTEL semantic conventions alignment for the `rpc.*` and `network.*`
  namespaces, or are our own attributes clearer?
