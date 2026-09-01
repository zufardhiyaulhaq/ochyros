# 19 — Identity Integrations: SCIM, Device Trust, Workload Identity

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: SCIM for user lifecycle (a *mirror*, not a source of truth).
> Hardware-bound device identity with posture as a separate, weaker signal.
> Workload identity via certs where possible, OAuth2 with proof-of-possession
> where not.

Three capabilities beyond basic SSO. Each answers a question the core design
([14](14-identity-mapping-and-jit.md)) leaves open.

---

# 1. SCIM — user lifecycle

**SCIM** (System for Cross-domain Identity Management, RFC 7642/7643/7644) is a
REST+JSON protocol by which an IdP **pushes** user and group changes into a
downstream application. Okta, Entra ID, and Google Workspace all speak it.

```
Okta                                          Ochyros
 │  user alice created                          │
 ├── POST   /scim/v2/Users ───────────────────▶ │  create shadow record
 │  alice added to eng-platform                 │
 ├── PATCH  /scim/v2/Groups/{id} ─────────────▶ │  update membership
 │  alice offboarded                            │
 ├── PATCH  /scim/v2/Users/{id} {active:false} ▶│  ★ CREATE A LOCK IMMEDIATELY
 │                                              │
```

## Why we need it, given [D-14](../DECISIONS.md) says we do not store users

That decision stands — we do not *authenticate* against a local user store, and
the IdP remains the source of truth. SCIM gives us a **mirror**, and it buys four
things the login-time-only model cannot:

**★ Deprovisioning latency drops from 12 hours to seconds.** Today, removing
someone in Okta leaves their certificate valid until it expires
([D-05](../DECISIONS.md)). SCIM turns that into a push: `active: false` arrives, and
we auto-create a **Lock** ([06](06-authorization.md)) that terminates their live
sessions immediately. This is the single strongest argument for SCIM, and it
directly completes the revocation story that [D-06](../DECISIONS.md) left to locks.

**Pre-login visibility.** Without SCIM a user does not exist to us until their
first login. That means you cannot answer "who has access to prod?" — only "who
has *logged into* prod." Access reviews, SOC 2 evidence, and the Access Lists in
[14](14-identity-mapping-and-jit.md) all need the full roster.

**Pre-provisioning.** Grant access before someone's first login; pre-create host
users ([15](15-host-identity-and-pam.md)).

**Group membership without a login.** Role mapping currently reads claims from
the assertion. SCIM gives the same data ahead of time, so `och debug policy
--user=bob` works for a user who has never logged in.

## Implementation

| Endpoint | Notes |
|---|---|
| `/scim/v2/ServiceProviderConfig` | Capability discovery. IdPs probe this first. |
| `/scim/v2/Users` | GET (filter), POST, PUT, PATCH, DELETE |
| `/scim/v2/Groups` | Same |
| `/scim/v2/Schemas`, `/ResourceTypes` | Required for Okta/Entra validation |

```
auth          Bearer token, long-lived        ← a rare, deliberate D-05 exception
              scope: scim:write ONLY. Rotate quarterly. IdP→us direction only.
idempotency   IdPs retry aggressively. Every operation must be idempotent.
externalId    the IdP's stable ID. Key the mapping on it, never on userName.
filtering     implement at minimum: userName eq, externalId eq, active eq
PATCH         SCIM path expressions are genuinely fiddly. Use a library.
```

Library: `elimity-com/scim` (Go) handles the protocol grammar. Do not hand-roll
the filter parser.

> **SCIM-provisioned records are shadow records.** Flag them, and make them
> incapable of local authentication. They exist to carry lifecycle state and
> group membership — never credentials. A SCIM record must never become an
> authentication path.

**Deprovisioning is the killer feature. Build the auto-lock on `active: false`
first**, before the rest of the SCIM surface.

---

# 2. Device Trust & Posture

Certificates prove *who*. They do not prove *from what machine*. A key file
exfiltrated from alice's laptop works identically on the attacker's.

Two independent mechanisms, with very different trust levels.

## a) Device identity — hardware-bound, strong

The device generates a keypair **inside hardware that cannot export it**:

| Platform | Mechanism | Attestation |
|---|---|---|
| Linux / Windows | **TPM 2.0** | Endorsement Key chains to a manufacturer CA → proves a genuine TPM |
| macOS / iOS | **Secure Enclave** | `kSecAttrTokenIDSecureEnclave` + App Attest |
| Any | **FIDO2 authenticator** | WebAuthn attestation statement proves the model |

Because the private key never leaves the hardware, **a device certificate cannot
be copied to another machine.** That is precisely what defeats the exfiltrated-
keys attack.

### Binding it to the user cert

The clean approach is to make the device key a prerequisite for issuance:

```
1. Device enrolls once: TPM generates a key, attests it, we issue a device cert
2. On `och login`, the CSR for the USER cert is co-signed by the device key
3. The issued user cert carries a device_id extension
4. The agent verifies device_id against the enrolled-device list and its lock state
```

A user cert is then useless without the device that co-signed it. Alternatively,
require a fresh device-key signature per connection (channel binding) for the
highest-value targets — the same shape as per-session MFA
([06](06-authorization.md)).

## b) Device posture — mutable, and *weak*

Not identity but state: disk encryption on, OS patch level, screen-lock timeout,
EDR agent running, firewall enabled, not jailbroken.

> **Locally self-reported posture is attacker-controlled.** If the client binary
> reports "disk encryption: on," a compromised client simply lies. Self-reported
> posture is a **speed bump against accident, not a control against attack.**
> Never write a policy that treats it as one.

Trust ordering:

| Source | Trust | Why |
|---|---|---|
| TPM-attested measurements (PCR values) | **High** | Signed by hardware; measures the boot chain |
| MDM / EDR API (Jamf, Intune, Kandji, CrowdStrike) | **High** | An independent agent with its own integrity |
| Client self-report | **Low** | Attacker-controlled on a compromised host |

Prefer querying the MDM directly over trusting the client's claim about itself.

## In policy

```yaml
kind: role
spec:
  options:
    device_trust:
      mode: required          # off | audit | required
  requires:
    device:
      enrolled: true          # hardware-bound cert — STRONG
      posture:                # MDM-sourced — moderate; self-reported — weak
        disk_encryption: true
        os_version: ">=14.0"
        edr_running: true
```

Roll out via `mode: audit` first — log what *would* have been denied for a few
weeks. Turning on device trust cold locks out everyone whose enrollment failed
silently.

## FIDO2/WebAuthn serves two distinct jobs

Do not conflate them:

1. **User MFA** — proving a human is present ([06](06-authorization.md)). Prefer
   it over TOTP because WebAuthn assertions are **bound to the origin**, making
   them phishing-resistant. TOTP codes can be relayed to an attacker's site.
2. **Device attestation** — a platform authenticator is bound to the machine, and
   its attestation statement identifies the model.

---

# 3. Workload Identity: OAuth2 / Bearer

For callers that cannot run the normal certificate flow: AI agents, SaaS
integrations, third-party services, scripts.

## Prefer certificates. Always.

| Caller | Use |
|---|---|
| CI runner, k8s pod, EC2 instance | **Bot + attestation join** ([04](04-agent-enrollment.md)). Certs, no secrets, self-healing. |
| Third-party SaaS calling our API | OAuth2 client credentials |
| AI agent acting for a user | OAuth2 token exchange with delegation |

The first row covers most cases and is strictly better. Reach for OAuth2 only
when the caller genuinely cannot hold a certificate.

## OAuth2 client credentials

```http
POST /oauth/token
grant_type=client_credentials
scope=sessions:read audit:read
→ { "access_token": "...", "expires_in": 900, "token_type": "DPoP" }
```

**Authentication method, best first:**

| Method | Secret at rest? | Notes |
|---|---|---|
| **Token exchange** (RFC 8693) | ❌ **None** | Client presents a platform OIDC token (GitHub Actions, GCP, k8s SA); we exchange it. Consistent with [D-12](../DECISIONS.md). **Prefer this.** |
| `private_key_jwt` (RFC 7523) | Private key only | Client signs a JWT; no shared secret transits |
| `client_secret` | ✅ Shared secret | Last resort. Rotate. |

## The bearer-token problem

A bearer token is, definitionally, usable by whoever holds it. That is against the
spirit of [D-05](../DECISIONS.md). Mitigate:

| Control | Mechanism |
|---|---|
| **Short TTL** | 15 minutes. Non-negotiable. |
| **DPoP** (RFC 9449) | Client signs each request with a held key → a stolen token alone is useless |
| **mTLS binding** (RFC 8705) | Bind the token to a client certificate |
| **Hard scoping** | Narrow scopes. A token for `audit:read` cannot open a session. |

> **Require DPoP or mTLS binding for any token that can reach the data plane.**
> Plain bearer tokens are acceptable only for read-only API scopes.

## Delegated access — AI agents acting for a user

The emerging case, and under-designed nearly everywhere. An agent acting on
alice's behalf needs its own identity **plus** a delegation record:

```json
{
  "sub": "spiffe://acme.example/agent/deploy-bot",   // the actor
  "act": { "sub": "spiffe://acme.example/user/alice" },  // on behalf of (RFC 8693)
  "scope": "ssh:staging",
  "exp": 1756567351
}
```

Four requirements, all mandatory:

1. The agent has its **own** identity, never impersonating alice outright
2. Delegated scope is a **strict subset** of what alice holds — never equal, never more
3. Short TTL, explicitly granted by alice, revocable by her
4. **Audit shows both principals**: "deploy-bot, acting for alice, did X"

Requirement 4 is the one people skip, and it is the one that matters when
something goes wrong.

---

## Priority

| Capability | When | Why |
|---|---|---|
| **SCIM auto-lock on deactivation** | M7 | Closes the 12h deprovisioning gap. Highest value here. |
| OAuth2 + token exchange for API | M7 | Needed for any integration |
| Full SCIM (roster, groups) | Post-M7 | Access reviews, Access Lists |
| Device trust (TPM/Secure Enclave) | Post-M7 | Significant work; needs per-platform code |
| Delegated / AI agent access | v2 | Emerging; design now, build on demand |

## Open questions

- Should SCIM deactivation create a **permanent** lock or a TTL'd one? (Permanent
  is safer; TTL'd avoids unbounded lock-list growth. Leaning permanent with GC.)
- Device enrollment bootstrap — how does a device enroll *before* the user has
  access? Chicken-and-egg, same shape as [04](04-agent-enrollment.md).
- Do we support BYOD at all, or is device trust enterprise-managed-only?
- Is `act`-style delegation expressible in our cert extensions, or does it force
  a JWT path alongside certs?
