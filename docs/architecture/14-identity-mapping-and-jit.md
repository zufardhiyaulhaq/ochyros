# 14 — Identity Mapping & Just-In-Time Access

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: Ochyros does **not** store users. The IdP owns identity and group
> membership; Ochyros owns roles and the mapping from claims to roles. Standing
> privileged access is replaced by time-bounded, approved elevation.

## A user does not "belong to" a role

This is the most common misconception, so state it plainly: **there is no
user→role table.** For SSO users there is no user record in Ochyros at all.

```
┌─────────────────────────────────────────────────────────────┐
│  IdP  (Okta / Entra / Google / GitHub)                      │
│  owns: users, groups, group membership, MFA, deprovisioning │
│  alice ∈ {eng-platform, oncall-payments}                    │
└────────────────────────┬────────────────────────────────────┘
                         │ SSO assertion
                         │ claims: sub, email, groups[]
                         ▼
┌─────────────────────────────────────────────────────────────┐
│  AUTH CONNECTOR  (Ochyros resource)                          │
│  "groups contains eng-platform  →  roles [developer]"       │
│  "groups contains oncall-*      →  roles [oncall]"          │
└────────────────────────┬────────────────────────────────────┘
                         │ computed at LOGIN TIME
                         ▼
┌─────────────────────────────────────────────────────────────┐
│  CERTIFICATE (12h)                                          │
│  roles:  ["developer", "oncall"]     ← names, not defs      │
│  traits: {username: alice, team: payments, ...}             │
└────────────────────────┬────────────────────────────────────┘
                         │ evaluated at CONNECTION TIME
                         ▼
┌─────────────────────────────────────────────────────────────┐
│  ROLE  (Ochyros resource)                                    │
│  the actual permissions, fetched live from the watch stream │
└─────────────────────────────────────────────────────────────┘
```

Three separate things people conflate:

| Layer | Lives in | Answers | Changes |
|---|---|---|---|
| **Group** | The IdP | Who is alice? | When HR/IT changes it |
| **Mapping** | Ochyros (`auth_connector`) | Which roles does that group get? | Rarely, by an admin |
| **Role** | Ochyros (`role`) | What can that role do? | As policy evolves |

### Why this way

- **No user provisioning.** Add someone to `eng-platform` in Okta and they have
  access at their next login. Nothing to sync.
- **Deprovisioning actually works.** Remove them from the IdP and access dies
  within one cert TTL ([05](05-credential-lifecycle.md)). No orphaned accounts —
  the failure mode that makes access reviews miserable.
- **One source of truth for identity.** Two directories always drift.

## The auth connector

```yaml
kind: oidc_connector
version: v1
metadata:
  name: okta
spec:
  issuer_url: https://acme.okta.com
  client_id: ...
  client_secret: ...
  scope: [openid, email, groups]
  claims_to_roles:
    - claim: groups
      value: "eng-platform"
      roles: ["developer"]
    - claim: groups
      value: "sre"
      roles: ["sre", "developer"]
    - claim: groups
      value: "contractor-*"          # glob
      roles: ["restricted"]
  claims_to_traits:
    - claim: preferred_username
      trait: username
    - claim: groups
      trait: groups
    - claim: "custom:team"
      trait: team
```

**A user with no matching claim gets no roles and is denied at login** — with a
message naming which groups would grant access. Fail closed, but explain.

## Traits and templating — one role, many users

Traits are the other half of the mapping: claims that are not roles but get
substituted into role fields. This is what stops you writing one role per person.

```yaml
kind: role
metadata: { name: developer }
spec:
  allow:
    logins: ['{{external.username}}']            # each user gets their OWN login
    node_labels:
      team: ['{{external.team}}']                # each user gets their OWN team's nodes
    kubernetes_groups: ['{{external.groups}}']
```

One role definition. Alice logs in as `alice` on `team=payments` nodes; Bob as
`bob` on `team=search`. No per-user configuration.

| Prefix | Source |
|---|---|
| `{{external.X}}` | A claim from the SSO assertion |
| `{{internal.X}}` | A trait stored on a local user or bot record |

**Templating is only permitted in `allow` blocks.** Deny rules must be statically
analyzable — a deny that depends on an attacker-influenceable claim is not a deny.

> **Trait injection is a real risk.** If the IdP lets users edit their own profile
> attributes, and a role templates on one of them, users can escalate. Only
> template on claims the IdP administers (group membership, immutable IDs), never
> on self-service profile fields.

## Where a user *does* belong to a role

Two exceptions, both deliberate:

**Local users** — for deployments with no IdP, and for break-glass:

```yaml
kind: user
metadata: { name: admin }
spec:
  roles: ["auditor"]          # ← here, membership IS stored state
  traits:
    logins: ["root"]
```

Keep this to the minimum. Every local user is an identity your IdP cannot
deprovision.

**Bots / machine users** — no IdP exists for them ([05](05-credential-lifecycle.md)):

```yaml
kind: bot
metadata: { name: ci-deployer }
spec:
  roles: ["deploy-staging"]
  join_method: github
  max_ttl: 1h
```

## Effective permissions

Roles are **additive**: the union of all `allow`, minus the union of all `deny`.

```
alice: roles [developer, oncall]

  allow = developer.allow ∪ oncall.allow
  deny  = developer.deny  ∪ oncall.deny
  effective = allow − deny            ← deny always wins  [D-08]

options (max_session_ttl, require_session_mfa, lock_mode):
  the MOST RESTRICTIVE value across all roles wins
```

Adding a role can never *reduce* what you may reach, but it **can** tighten your
options — pick up a role with `require_session_mfa: true` and you now touch your
key everywhere. That surprises people; surface it in `och status`.

```sh
$ och status
Logged in as: alice        expires in 9h14m
Roles:        developer, oncall
Traits:       username=alice team=payments groups=[eng-platform,oncall-payments]
Options:      max_session_ttl=8h  require_session_mfa=true (from: oncall)
Requestable:  dba, prod-admin      (och request create --roles=…)
```

---

# Just-In-Time access

## The problem with standing access

If alice holds `prod-admin` permanently, then her laptop, her session cookie, and
her cert are permanently worth stealing. Most of the time she does not need it.
The blast radius of a compromise is set by what she holds *at rest*, not by what
she uses.

JIT inverts that: **hold nothing; request it, briefly, with a reason and an
approval.**

```
standing access:  ████████████████████████████████  always privileged
JIT access:       ─────────█████──────────█████────  privileged when needed
                           ▲              ▲
                        INC-4471      deploy window
```

## Access requests

### Declaring what is requestable

```yaml
kind: role
metadata: { name: developer }
spec:
  allow:
    request:
      roles: ['dba', 'prod-admin']
      # lets the user SEE prod resources so they know what to ask for.
      # grants visibility ONLY — never access.
      search_as_roles: ['prod-viewer']
      max_duration: 4h
      thresholds:
        - approve: 2                 # two approvals required
          deny: 1                    # one denial kills it
      claims_to_roles:
        - claim: groups
          value: 'oncall-*'
          roles: ['prod-admin']      # only on-call may even ask
```

### Declaring who reviews

```yaml
kind: role
metadata: { name: sre-lead }
spec:
  allow:
    review_requests:
      roles: ['dba', 'prod-admin']
      reason_pattern: '^(INC|CHG)-[0-9]+'         # require a ticket reference — [D-30]
      preview_as_roles: ['prod-admin']            # see what you are granting
```

**A reviewer may never approve their own request.** Enforce it in the evaluator,
not in the UI.

### Lifecycle

```
        och request create --roles=dba --reason="INC-4471" --ttl=2h
                    │
                    ▼
              ┌──────────┐
              │ PENDING  │──── timeout (1h) ────▶ EXPIRED
              └────┬─────┘
         approve   │   deny
        ┌──────────┴──────────┐
        ▼                     ▼
  ┌──────────┐          ┌──────────┐
  │ APPROVED │          │  DENIED  │
  └────┬─────┘          └──────────┘
       │ user re-issues cert (authenticated by their CURRENT cert)
       ▼
  ┌─────────────────────────────────────────┐
  │ ELEVATED CERT                            │
  │   roles: [developer, oncall, dba]        │
  │   TTL:   min(request.ttl, max_duration)  │
  │   ext:   access_request_id = 01HQ8F...   │
  └────────────────┬─────────────────────────┘
                   │ TTL expires
                   ▼
        ALL SESSIONS OPENED UNDER IT ARE TERMINATED
```

The elevated TTL **defaults to 1 hour** and is raised per role or template via
`max_duration`, set from the admin console ([12](12-tech-stack-and-roadmap.md)).
The effective TTL is `min(what the user requested, the role's max_duration)`, so
a role that omits `max_duration` caps at the 1h default. ([D-26](../DECISIONS.md).)

That last step is not optional. **If sessions outlive the request, JIT is
theater** — request 1h of `dba`, open a shell at minute 59, keep it for a week.
The agent watches request expiry the same way it watches locks
([06](06-authorization.md)) and kills the session with an explanatory message.

Warn the user in-terminal at T−5m so they can wrap up or re-request.

### Three request granularities

| | Role | **Resource** | **Command** |
|---|---|---|---|
| Ask | "give me `dba`" | "give me `dba` on `db-prod-3`" | "let me run `systemctl restart postgres` on `db-prod-3`" |
| Grant | Everything `dba` reaches | Scoped to one resource | **One action, once** |
| Approver evaluates | A capability envelope | A narrower envelope | ✅ **The action itself** |
| Least privilege | Weak | Strong | **Strongest** |

```sh
och request create --roles=dba --reason="INC-4471"
och request create --resource=/nodes/db-prod-3 --reason="..."
och exec request --hosts=db-prod-3 -- systemctl restart postgres   # [24]
```

**Default to the narrowest that fits the task.** `search_as_roles` exists to make
resource requests usable — without it a user cannot see `db-prod-3` to ask for it.

Command requests are designed in [24](24-command-control.md#layer-1b--command-requests-submit-approve-execute);
they reuse this document's approval machinery — thresholds, reviewers,
auto-approval, templates — and add argv hashing and target-set freezing.

## Request templates

Raw role names are a poor interface for anyone who is not a platform engineer —
and **bad JIT UX routes around JIT**, because people ask for standing access
instead. Templates make the common escalations one command, and let you demand
structured metadata that makes audit reports usable.

```yaml
kind: request_template
metadata: { name: prod-deploy }
spec:
  display_name: "Deploy to production"
  description: "Grants deploy access to prod for up to 2 hours"
  roles: ['prod-deployer']
  max_duration: 2h
  require:
    reason: true
    reason_pattern: '^(INC|CHG)-[0-9]+'      # must reference a real ticket
    fields:
      - { name: change_ticket, label: "Change ticket", required: true }
      - { name: rollback_plan, label: "Rollback plan", required: true }
  approval:
    thresholds: [{ approve: 1 }]
    auto_approve:
      requester_traits: { oncall: ['true'] }      # structured match — [D-30]
```

```sh
$ och request ls-templates
NAME          DESCRIPTION                              DURATION  APPROVAL
prod-deploy   Deploy to production                     2h        1 approver (auto if on-call)
db-readonly   Read-only access to production databases 4h        auto
break-glass   Emergency access — pages security        1h        none (alarmed)

$ och request create --template=prod-deploy --change-ticket=CHG-1234 \
    --rollback-plan="revert to v2.14.1" --reason="CHG-1234 payment service rollout"
```

`reason_pattern` is the quiet win: it forces every elevation to carry a ticket
reference, which is what turns `ochctl audit report` from a list of events into
something an auditor can reconcile against a change-management system
([22](22-compliance.md)).

## Approval integrations — plugins, not core

Approvals should happen **where people already are**. But approval logic does not
belong in the control plane.

**Architecture: plugins are ordinary API clients with a bot identity
([19](19-identity-integrations.md)), not in-process code.** This is how Teleport's
PagerDuty/Slack/Jira plugins work, and it is the right shape.

```
control plane                                    plugin (separate process)
     │                                                  │
     │◀──── bot cert via attestation join [04] ─────────│
     │                                                  │
     │───── watch access_request events ───────────────▶│
     │      {state: PENDING, roles, reason, ...}        │
     │                                                  ▼
     │                                    create PagerDuty incident
     │                                    / post Slack message with buttons
     │                                                  │
     │◀──── POST /access_requests/{id}/review ──────────│
     │      {decision: approve, reason: "..."}          │
     ▼
  cert re-issued with elevated roles
```

The plugin's role is deliberately tiny:

```yaml
kind: role
metadata: { name: access-plugin }
spec:
  allow:
    rules:
      - resources: [access_request]
        verbs: [list, read, update]     # ← nothing else. Cannot open sessions.
```

Plugins run anywhere with outbound access to the proxy, have their own identity,
and are fully decoupled — anyone can write one without touching core.

### What the PagerDuty integration actually does

Two distinct jobs, and the second is the valuable one:

**1. Notify.** Create a PagerDuty incident when a request arrives, so on-call is
paged rather than watching a queue.

**2. Auto-approve based on live on-call status.** Role annotations name the
service; the plugin queries PagerDuty's on-call API and approves if the requester
is currently on-call for it:

```yaml
kind: role
metadata: { name: developer }
spec:
  allow:
    request:
      roles: ['prod-admin']
      annotations:
        pagerduty_services: ['prod-database', 'payments-api']
```

"If you are on-call for prod-database right now, you may self-escalate to
prod-admin without waiting for a human." That is the mechanism that makes JIT
survive 03:00 without a break-glass event.

> **An external system used for auto-approval becomes an authorization input.**
> Whoever can edit the PagerDuty schedule can grant themselves production access.
> Three constraints follow: **we** fetch the signal from the provider's API (never
> accept it asserted by the requester), auto-approval via external signal is
> capped in duration and scope, and the signal and its source are recorded in the
> audit event so a reviewer can see *why* it was approved.

### Ship

| | |
|---|---|
| **Core** | Access request API, event stream, `review` endpoint, **signed webhooks** |
| **Reference plugins** | Slack (interactive approve/deny), PagerDuty (page + on-call auto-approve) |
| **Escape hatch** | Generic signed webhook + callback, so any system integrates without Go |

The webhook path matters more than the plugins: it means Jira, ServiceNow,
Opsgenie, and whatever comes next are integrations someone else can write.

## Auto-approval

JIT that always requires a human becomes a 3am bottleneck, and a bottleneck gets
routed around — usually by granting standing access "temporarily."

```yaml
kind: access_request_rule
metadata: { name: auto-approve-oncall }
spec:
  match:
    roles: ['prod-viewer']              # low-risk, read-only
    requester_traits:
      oncall: ['true']                  # from a PagerDuty-fed trait
  action: approve
  max_duration: 8h
  annotate: "auto-approved: active on-call rotation"
```

Rules of thumb:

- Auto-approve **read-only** elevation freely
- Auto-approve **write** elevation only with a strong external signal (an active
  PagerDuty incident, a change ticket in an approved state)
- **Never** auto-approve anything that can grant more access — role editing,
  token creation, CA operations
- Auto-approval is still fully audited, and still expires

## Break-glass

Approval systems fail, and they fail during incidents, which is exactly when
access is needed. Design the escape hatch deliberately or one will be improvised.

```yaml
kind: role
metadata: { name: break-glass }
spec:
  allow: { ... broad ... }
  options:
    max_session_ttl: 1h
    require_session_mfa: true
    record_session: true
    require_session_join:              # someone must watch
      - roles: ['sre']
        count: 1
        modes: ['moderator']
```

- Requires **no approval** — that is the point
- Requires **MFA** and is always recorded
- Every use **pages the security channel immediately**
- Auto-generates a review task
- Usage is a metric someone looks at weekly

The control is not prevention; it is **guaranteed, immediate visibility**.

## Periodic recertification (access lists)

JIT covers escalation. It does not cover the standing membership that remains —
someone has to keep asking "should alice still be in `eng-platform`?"

```yaml
kind: access_list
metadata: { name: eng-platform }
spec:
  grants:
    roles: ['developer']
  owners: ['platform-lead']
  audit:
    recurrence: quarterly
    next_audit: "2026-12-01"
```

Membership expires unless an owner re-attests. This is the mechanism SOC 2 and
ISO 27001 access reviews actually want, and it is the difference between an
access review being a report and being a control.

Lower priority than access requests — build it after M7.

## Audit

Everything is tagged with the request ID, so "what did alice do with `dba` on
Tuesday?" is one query.

```
access_request.create    requester, roles, resources, reason, TTL
access_request.review    reviewer, decision, reason  (never self-review)
access_request.approve   final state, thresholds met
access_request.expire
cert.issue               with access_request_id
session.start            with access_request_id       ← threads through everything
session.terminate        reason="access_request_expired"
break_glass.used         ALARM
```

## Interaction with the rest of the design

| Doc | Interaction |
|---|---|
| [03](03-identity-and-pki.md) | Elevated certs carry `access_request_id` and a shorter TTL |
| [05](05-credential-lifecycle.md) | Request-driven reissuance is authenticated by the current cert, **not** a full re-login |
| [06](06-authorization.md) | Requests add role names; evaluation is otherwise unchanged. Deny still wins. |
| [10](10-audit-and-recording.md) | `access_request_id` threads the audit trail end to end |
| [11](11-client.md) | `och request create/ls/review`; `och status` shows what is requestable |

## Open questions

- ~~Approval UX~~ ✅ Resolved: plugins over the API + signed webhooks
  ([D-86](../DECISIONS.md)); full web console at M8 ([D-96](../DECISIONS.md)).
- Should `search_as_roles` results be audited? They reveal infrastructure topology
  to users who cannot access it.
- Dual authorization for the most sensitive roles — is `thresholds.approve: 2`
  sufficient, or do we need "two people must be *present* in the session"?
- Nested access lists — does `eng-platform` containing `eng-platform-oncall`
  create review loops?
