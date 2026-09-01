# 23 — Target Types Beyond VM & Kubernetes

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: Every target type is one `ProtocolHandler` ([13](13-extensibility.md)).
> Priority order: **databases → HTTP apps → cloud CLI/console → generic TCP →
> discovery**. Desktops and Git are deferred.

## They are all the same shape

Once the tunnel, identity, RBAC, and audit core exists
([02](02-transport-and-multiplexing.md), [03](03-identity-and-pki.md),
[06](06-authorization.md), [10](10-audit-and-recording.md)), adding a target type
is four things and nothing else:

```
1. REGISTRATION   how does the resource enter inventory, with labels?
2. HANDLER        how much of the protocol must the agent parse to authorize + audit?
3. CLIENT         how does the user's EXISTING tool reach it, unmodified?
4. CREDENTIAL     how do we authenticate to the target without the user holding a secret?
```

**Step 4 is where the product value is.** Access control is table stakes;
*eliminating the credential the user would otherwise hold* is the thing worth
paying for. Every row below is judged on it.

## Four target types. Not eight.

An earlier draft of this document listed eight, which was padding. Cloud CLI and
generic TCP are **modes of Application**, not peers of it — Teleport implements
`tsh aws` as an app, and it is right to. Discovery is a **service**, not a target.
Serial/IPMI was invented demand.

The honest taxonomy — and it matters, because it fixes the resource model, the
CRD kinds, the RBAC field names, and the CLI surface:

| Type | Resource kind | RBAC labels | Covers |
|---|---|---|---|
| **VM** | `node` | `node_labels` | SSH — [07](07-ssh-access.md) |
| **Kubernetes** | `kube_cluster` | `kubernetes_labels` | [08](08-kubernetes-access.md) |
| **Database** | `db` | `db_labels` | Postgres, MySQL, Mongo, Redis, … |
| **Application** | `app` | `app_labels` | **HTTP apps · TCP apps · cloud CLI & console** |

Four types, four label namespaces, four `ProtocolHandler` families
([13](13-extensibility.md)). Anything that looks like a fifth is almost certainly
a mode of Application.

Deferred and genuinely separate: **Windows RDP** (`desktop`) — a full protocol
plus *video* recording, very high effort, inconsistent with the Windows client
being parked ([D-89](../DECISIONS.md)). **Git proxying** — interesting, niche, after
1.0.

| Type | Protocol depth | Credential strategy | Effort | Priority |
|---|---|---|---|---|
| **Database** | Deep — per-protocol wire parsing | mTLS / cloud IAM / injected | High, **per database** | ★★★ **1st** |
| **Application: HTTP** | Moderate — HTTP + routing | Signed JWT header / header injection | Medium | ★★★ **2nd** |
| **Application: cloud CLI** | Moderate — sign/intercept API calls | STS/OIDC federation | Medium | ★★ 3rd |
| **Application: TCP** | None — byte pipe | Target's own auth | **Low** | ★★ 4th |
| *(Discovery — a service, not a target)* | n/a | n/a | Medium | ★★ force multiplier |

---

## Database — the highest-value addition

Credentials to production databases are the single largest standing-secret
liability in most organisations. Removing them is worth more than any other
integration here.

**Coverage, in the order they are worth building:**

| Database | Notes |
|---|---|
| **PostgreSQL** | Best first target — simple, well-documented startup flow, native mTLS with cert CN as username. Covers RDS, Aurora, Cloud SQL, Azure. |
| **MySQL / MariaDB** | Similar shape, slightly messier auth plugin negotiation |
| **MongoDB** | Different protocol (OP_MSG); X.509 auth supported |
| **Redis / Valkey** | Simple protocol (RESP); ACL-based users |
| **SQL Server** | TDS. Painful. Enterprise demand. |
| ClickHouse, Cassandra, Elasticsearch, Snowflake, Oracle | Long tail — build on demand |

### Credential strategy — pick per deployment

| Strategy | How | Secretless? |
|---|---|---|
| **mTLS client cert** | Our CA issues a short-lived cert; the DB maps CN → DB user | ✅ **Best.** No secret anywhere. |
| **Cloud IAM auth** | RDS IAM / Cloud SQL IAM tokens, fetched by the agent | ✅ Yes |
| **Injected credential** | Agent holds the password, injects it during the handshake | ⚠️ Secret exists, but **only the agent ever sees it** |

Even the third is a large improvement: the credential lives in one hardened place
instead of in every engineer's `.pgpass`, laptop, and Slack history.

### Authorization and audit

```yaml
kind: role
spec:
  allow:
    db_labels: { env: ['prod'] }
    db_users: ['readonly', '{{external.username}}']
    db_names: ['analytics', 'app_*']
```

```
db.session.start   user, db_user, db_name, target
db.session.query   ★ THE ACTUAL SQL
db.session.end     duration, rows
```

**Query-level audit is the killer feature.** "Show me every statement alice ran
against prod last Tuesday" is a question nobody can currently answer, and it is
what makes a database integration worth the protocol work.

### Client

```sh
och db login --db-user=readonly --db-name=analytics prod-postgres
psql "service=ochyros-prod-postgres"          # unmodified psql
```

Write a local `~/.pg_service.conf` entry (and the `my.cnf` equivalent) pointing at
a **local listener** the CLI runs, which tunnels to the proxy. GUI clients
(DataGrip, TablePlus, pgAdmin) then work by pointing at `localhost` — which is how
most people actually use databases.

### The honest cost

**One wire-protocol implementation per database.** There is no shortcut. Postgres
first, alone, and only add more on demonstrated demand.

---

## Application: HTTP — what you asked about

Internal dashboards, Grafana, ArgoCD, Jenkins, wikis, internal APIs.

### Two access modes

```
CLIENTLESS   browser → https://grafana.apps.ochyros.example.com
             SSO in the browser, session cookie, no CLI at all
             ★ the only mode that needs no software on the user's machine

TUNNELED     och proxy app grafana --port=8080
             → http://localhost:8080, for CLI tools and scripts
```

Clientless is strategically important: it is the one mode where a contractor,
auditor, or non-engineer needs nothing installed.

### JWT injection — how the app learns who the user is

The agent signs a short-lived JWT with the **JWT CA** ([03](03-identity-and-pki.md))
asserting the user's identity, and injects it as a header:

```http
GET /dashboard HTTP/1.1
Ochyros-Jwt-Assertion: eyJhbGciOiJFUzI1NiIsImtpZCI6...
```

```json
{ "sub": "spiffe://acme.example/user/alice", "roles": ["developer"],
  "email": "alice@acme.example", "aud": "grafana", "exp": 1756567351 }
```

The app validates it against our JWKS endpoint. **This is how an internal app gets
SSO without implementing SSO** — and it is why the JWT CA is in the hierarchy.

For apps that cannot be modified, inject **static headers or basic auth** held by
the agent — the same secretless win as databases.

### Authorization

```yaml
allow:
  app_labels: { env: ['prod'] }
  app_rules:
    - { paths: ['/api/admin/*'], methods: ['*'], deny: true }
```

Path- and method-level rules are cheap here because we already parse HTTP.

### The fiddly parts

Wildcard DNS (`*.apps.ochyros.example.com`) and a matching wildcard certificate;
cookie scoping across subdomains; websockets and SSE (do not buffer); CORS; and
apps that generate absolute URLs pointing at their internal hostname.

---

## Application: cloud CLI and console

```sh
och aws s3 ls                     # temp STS creds for a mapped role
och aws console                   # federated browser sign-in
och gcloud compute instances list
och az vm list
```

Run a **local signing proxy** that the cloud SDK is pointed at, rather than
exporting credentials into the environment. That is what makes per-API-call audit
possible — otherwise you hand over credentials and lose all visibility.

```yaml
allow:
  aws_role_arns: ['arn:aws:iam::123456789012:role/ReadOnly']
  gcp_service_accounts: ['viewer@project.iam.gserviceaccount.com']
```

High value, moderate effort. Cloud credentials on laptops are the second-largest
standing-secret liability after databases.

---

## Application: generic TCP — cheap breadth

```yaml
kind: tcp_app
spec:
  uri: "tcp://kafka-broker-1.internal:9092"
  labels: { env: prod }
```

No protocol parsing. Authorization is "may this identity reach this target," audit
is connection-level only. **Be explicit that contents are not recorded** — the same
honesty required for port forwarding ([D-87](../DECISIONS.md)).

Low effort, unblocks the long tail (Kafka, SMTP, internal gRPC, vendor
appliances). Ship it early precisely because it is cheap.

---

## Discovery — a service, not a target type

**This is not a fifth target type.** It is a control-plane service that finds
instances of the four, and it is what turns "install an agent on 500 VMs" into a
policy statement.

```yaml
kind: discovery_config
spec:
  aws:
    - types: ['ec2', 'rds', 'eks']
      regions: ['eu-west-1']
      tags: { 'ochyros/enroll': 'true' }
      install: { method: ssm }        # agent installed via SSM RunCommand
```

- **EC2** → install the agent via SSM or user-data, auto-join with `iam`
  ([04](04-agent-enrollment.md))
- **RDS / EKS / Cloud SQL** → register as resources an existing agent proxies
- Cloud tags become Ochyros labels → **existing label-based roles work with no
  edit** ([D-31](../DECISIONS.md))

That last point is the payoff of having chosen label selectors over identifiers.
A role saying `env: ['prod']` automatically covers every newly discovered resource
tagged `env=prod`.

**Build this after the second target type exists** — it multiplies whatever
coverage you already have, and multiplying one thing is not worth much.

---

## Deferred

**Windows RDP** (`desktop`) — the only genuine fifth type. A full protocol
implementation plus *video* session recording, clipboard and drive-redirection
controls, and AD integration. Very high effort, inconsistent with the Windows
client being parked ([D-89](../DECISIONS.md)). Revisit only on concrete demand.

**Git proxying** — route git operations through Ochyros for per-repo policy and
commit signing. Genuinely interesting, clearly niche. After 1.0.

---

## Sequencing

```
M9   PostgreSQL              ← proves the database handler shape
M10  HTTP apps               ← clientless mode; needs the JWT CA + wildcard DNS
M11  Generic TCP             ← cheap; ship alongside M10
M12  Cloud CLI/console
M13  Discovery               ← multiplies everything above
     MySQL, MongoDB, Redis   ← on demand, one at a time
```

(M8 is the web console — [12](12-tech-stack-and-roadmap.md).) Resist building
three database protocols at once. Ship Postgres, learn what the handler
abstraction actually needs, then generalise.

## Open questions

- Does `ProtocolHandler` ([13](13-extensibility.md)) survive contact with a
  database, or does per-query authorization need a richer interface?
- Clientless HTTP requires the proxy to hold a session cookie — does that
  conflict with "the proxy never holds user identity" ([D-04](../DECISIONS.md))?
  **Probably yes. Resolve before building M10.**
- Where do injected credentials live — our backend, or an external secret store?
- Should query-level audit capture full SQL, or normalised statements? Full SQL
  may contain PII in literals.
