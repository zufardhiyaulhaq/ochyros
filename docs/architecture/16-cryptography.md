# 16 — Cryptography & Post-Quantum

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: **Hybrid post-quantum key exchange (X25519MLKEM768) by default,
> everywhere, from day one.** Classical signatures (Ed25519) for now, with a
> planned migration. Crypto agility is an architectural requirement, not a
> future refactor.

## Split the problem: KEM vs signatures

These have completely different urgency, and conflating them is why PQC
discussions go in circles.

| | **Key exchange (KEM)** | **Signatures** |
|---|---|---|
| Protects | Confidentiality of the session | Authenticity of certificates |
| Quantum threat | **Harvest now, decrypt later** — traffic captured today is decrypted in 2035 | Forgery, but only *going forward* |
| Retroactive? | ✅ **Yes.** Today's traffic is at risk today. | ❌ No. An attacker in 2035 cannot retroactively have authenticated in 2026. |
| Standard | ML-KEM (FIPS 203) | ML-DSA (FIPS 204), SLH-DSA (FIPS 205) |
| Ready now? | ✅ **Yes** — hybrid, in Go, in browsers, in OpenSSH | ⚠️ Standardized, but no ecosystem |
| **Our stance** | **Adopt now, by default** | **Design for it; migrate later** |

The asymmetry is the whole point. A shell session recorded off the wire today
contains credentials, source code, and customer data that are still sensitive in
2035. A certificate signature that was valid in 2026 cannot be usefully forged
after the fact.

**KEM is urgent. Signatures are not.** Act accordingly.

## Key exchange: hybrid ML-KEM, on by default

```
TLS 1.3 / QUIC key exchange:  X25519MLKEM768     ← default, no opt-in
```

**Hybrid, never pure.** `X25519MLKEM768` derives the shared secret from *both*
X25519 and ML-KEM-768. An attacker must break **both** to recover it:

- If ML-KEM turns out to have a classical break (it is young — SIKE died in 2022
  after years of confidence), X25519 still protects you.
- If a CRQC arrives, ML-KEM still protects you.

Never ship pure ML-KEM. The classical half costs almost nothing and is the entire
insurance policy.

### Where it applies

| Layer | Mechanism | Status |
|---|---|---|
| Client → proxy (TLS 1.3) | `X25519MLKEM768` | ✅ Go 1.24+ supports it; make it the **only** offered group where both peers are ours |
| Agent → proxy tunnel (QUIC) | Same — QUIC uses the TLS 1.3 handshake | ✅ `quic-go` inherits `crypto/tls` |
| Control plane gRPC (TLS 1.3) | Same | ✅ |
| SSH inside the tunnel | `sntrup761x25519-sha512` / `mlkem768x25519-sha256` | ⚠️ Nice to have. **Not load-bearing** — see below. |

```go
tls.Config{
    MinVersion:       tls.VersionTLS13,
    CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},   // ONLY this, internally
}
```

Because every peer in the tunnel mesh is our own software, we can **require**
hybrid PQC internally rather than negotiate down to X25519. Do that: pin it for
agent↔proxy and proxy↔control-plane, and allow negotiation only for browser
traffic to the web UI, where we do not control the client.

> **The SSH layer's key exchange is not the security boundary.** SSH runs *inside*
> a tunnel that already did hybrid PQC key exchange. Even against an SSH kex that
> is purely classical, a harvesting attacker must first break the outer TLS/QUIC
> layer. Adopt PQC SSH kex when `x/crypto/ssh` supports it; do not block on it.

### Cost

ML-KEM-768 adds ~2.3 KB to the handshake (1184-byte public key + 1088-byte
ciphertext) and is *computationally faster* than X25519. For long-lived tunnels
that handshake once and persist for days, this is free. Even for per-session
setup it is a fraction of one RTT.

The one place it matters: QUIC's initial flight can exceed the amplification
limit and the typical MTU, causing an extra round trip. Real, measurable, and
still worth it.

## Signatures: Ed25519 now, migration designed

Certificates stay **Ed25519** ([03](03-identity-and-pki.md)). ML-DSA is not
practical yet:

| Blocker | Detail |
|---|---|
| Size | ML-DSA-44: 1312-byte public key, 2420-byte signature vs Ed25519's 32 / 64. A cert chain grows ~40×. |
| Go support | No `crypto/x509` support for ML-DSA certificates yet |
| KMS / HSM | No broad AWS KMS, GCP KMS, or PKCS#11 support |
| Ecosystem | No CA/Browser Forum profile; OpenSSH does not accept ML-DSA certs |

### What makes our migration easy

**Our certificates live 12 hours.** There is no 5-year leaf cert to agonize over.
When ML-DSA is practical, the entire user and host fleet re-issues within a day.

**The exception is the CA itself.** A 10-year CA certificate signed with Ed25519
is the one long-lived signature in the system. Mitigations:

- The root stays at **10 years** ([D-26a](../DECISIONS.md)) — but intermediates
  live 1 year, so all *routine* signing churns annually anyway
- Rotate the root **early** if ML-DSA matures before it expires; the five-phase
  procedure ([05](05-credential-lifecycle.md)) does not care how old the root is
- Ensure the five-phase rotation supports an **algorithm change**, not just a key
  change — the new CA may use a different signature algorithm entirely
- Plan the first PQC CA rotation for when Go's `crypto/x509` and at least one KMS
  support ML-DSA

## FIPS: a module-availability problem, not a standards conflict

**FIPS 140-3 is not about disk encryption.** It is a NIST standard for
**cryptographic modules** — the validated implementation that performs crypto. It
governs two things at once:

1. **Which algorithms are approved** (drawn from FIPS 186-5, 203, SP 800-56, …)
2. **Whether your specific implementation has been validated** by the CMVP
   (Cryptographic Module Validation Program), which issues a certificate per module

That second point is where the friction lives, and an earlier draft of this
document described it wrongly as "FIPS and PQC are mutually exclusive." They are
not. The precise position:

| | Status |
|---|---|
| **ML-KEM as an algorithm** | ✅ **Approved.** FIPS 203, published August 2024. |
| **ML-DSA / SLH-DSA** | ✅ Approved. FIPS 204 / 205. |
| **EdDSA (Ed25519)** | ✅ Approved. FIPS 186-5, published February 2023. |
| **Validated *modules* that implement ML-KEM** | ⚠️ **Rare, and lagging.** CMVP validation is per-module and slow. |
| **The hybrid X25519MLKEM768 construction specifically** | ⚠️ May not fall inside any current validated boundary |

So: **the standards already permit post-quantum crypto. The validated modules you
are required to use may not contain it yet.** That is a temporary supply problem
that resolves as modules are certified — not a permanent architectural conflict.

### What this means in practice

```yaml
crypto:
  profile: pq-2026        # DEFAULT. X25519MLKEM768 hybrid.
  # profile: fips-140-3   # Constrained to what your validated module contains.
```

The `fips-140-3` profile is not "PQC off" by design — it is **"whatever your
validated module actually implements."** Which today usually means ECDSA P-384 and
AES-256-GCM without a hybrid KEM. When Go's FIPS 140-3 module (or BoringCrypto, or
an OpenSSL FIPS provider) adds validated ML-KEM, the profile gains it with no
change on our side.

**Action:** make the profile selectable, log the active profile and negotiated
group on every session ([17](17-observability.md)), and state in the docs that the
FIPS profile's algorithm set is bounded by the module — not by us. Re-check it at
each Go release rather than treating it as settled.

Note also that although EdDSA is approved, validated implementations lag there
too, which is a second reason the regulated profile is ECDSA end to end
([03](03-identity-and-pki.md)).

## Crypto agility is the actual requirement

The durable lesson of PQC is not "use ML-KEM." It is that **whatever we pick will
be replaced**, and systems that hard-code algorithms are the ones that cannot move.

```go
type CryptoProfile struct {
    Name          string          // "pq-2026" | "classical-compat"
    TLSCurves     []tls.CurveID
    TLSCipherSuites []uint16
    CertAlgorithm x509.PublicKeyAlgorithm
    SigAlgorithm  x509.SignatureAlgorithm
    SSHKexAlgos   []string
}
```

Requirements this places on the rest of the design:

| Requirement | Where |
|---|---|
| The CA backend must support multiple signature algorithms simultaneously | [03](03-identity-and-pki.md) |
| CA rotation must support an **algorithm** change, not just a key change | [05](05-credential-lifecycle.md) |
| Agents must accept a trust bundle containing CAs of mixed algorithms | [05](05-credential-lifecycle.md) |
| The transport must negotiate, with a hard floor below which it refuses | [02](02-transport-and-multiplexing.md) |
| Profile is config, and auditable: log the negotiated suite on every `session.start` | [10](10-audit-and-recording.md) |

**Log the negotiated cipher suite and key exchange group on every session.** When
the next migration comes, the first question will be "what is still on the old
profile?" — and you want that answerable with a query, not a fleet-wide survey.

## Algorithm table

| Purpose | Algorithm | Notes |
|---|---|---|
| TLS/QUIC key exchange | **X25519MLKEM768** | Hybrid. Required internally. |
| TLS AEAD | AES-256-GCM, ChaCha20-Poly1305 | Symmetric crypto is fine against Grover — 256-bit keys give a 128-bit PQ margin |
| TLS version | **1.3 only** | No 1.2. No negotiation down. |
| Certificate signature | Ed25519 | ECDSA P-256 fallback for HSM compatibility |
| Cert hash | SHA-256 | SHA-384 for the CA |
| SSH kex (inside the tunnel) | `sntrup761x25519-sha512` where available, else `curve25519-sha256` | Not the security boundary |
| SSH host/user keys | Ed25519 | |
| Session recording at rest | Object-store SSE-KMS (AES-256); client-side PQC envelope is a v2 option | [10](10-audit-and-recording.md) |
| Password hashing (local users only) | Argon2id | Discourage local users entirely — [14](14-identity-mapping-and-jit.md) |
| Random | `crypto/rand` | Never `math/rand`. Enforce with a linter. |

## Rules

1. **No custom crypto.** Standard library and vetted libraries only.
2. **Hybrid, never pure PQC**, until ML-KEM has a decade of scrutiny.
3. **TLS 1.3 only.** No downgrade path.
4. **Require hybrid PQC internally** (agent↔proxy↔control plane). Negotiate only
   for browsers.
5. **Fail closed on negotiation.** If a peer cannot meet the floor, refuse — do
   not silently downgrade and log a warning nobody reads.
6. **Log the negotiated profile** on every session.
7. **Get an external cryptographic review** before anyone runs this in production.

## Open questions

- Do we need a `classical-compat` profile at all for agent↔proxy, or can we hard
  require PQC from v1? (Leaning: hard require. Every peer is our own binary.)
- Does the QUIC initial-flight MTU issue with ML-KEM need explicit tuning, or does
  `quic-go` handle it acceptably? **Benchmark this during M1.**
- When ML-DSA lands in Go, do we run a mixed-algorithm CA hierarchy (PQC root,
  classical intermediates) during migration?
- Should session recordings be re-encrypted under a PQC KEM at rest, given their
  10-year sensitivity? (This is the harvest-now problem applied to storage — and
  the strongest argument for taking it seriously.)
