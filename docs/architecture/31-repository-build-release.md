# 31 — Repository, Build & Release

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: A single **Go monorepo**, one module, one **SemVer** version for the
> whole project. Servers ship as **one `ochyros` binary** with role subcommands
> (plus the `och` / `ochctl` CLIs). **Unit tests are required and CI-gated.**
> Releases are cut by **GoReleaser**: multi-arch (`amd64` + `arm64`) container
> images to the **GitHub Container Registry (GHCR)** and signed release binaries.

## Monorepo — one repository

The components share wire protocols and libraries, and their compatibility *is* the
product. That makes a monorepo the correct choice, not a matter of taste:

| Reason | Multi-repo cost avoided |
|---|---|
| **Atomic cross-cutting change** | Editing the API protobuf or the `DialRequest` wire format touches control-plane + proxy + agent in **one PR**, not three coordinated releases with an incompatible window between them |
| **One API contract** | The wire compatibility between components is the crown-jewel correctness property; one repo means one source of truth and CI that tests all components against it together |
| **No internal version skew** | No "agent on shared-lib v1.2, proxy on v1.1" — everyone builds the same code at the same commit |
| **Version-skew guarantee is testable** | The "interoperate across one minor version" promise ([11](11-client.md)) can be tested in-repo |
| **Precedent** | Teleport, Kubernetes, Boundary, Vault — every system of this shape is a monorepo |

Multi-repo would only pay off for independently-versioned products with separate
teams and stable public APIs. Ochyros is one product, tightly coupled by wire
protocols. **One repo: `ochyros`.**

## Layout

Standard Go project shape; `internal/` keeps shared code unimportable from outside.

```
ochyros/
├── cmd/
│   ├── ochyros/            # the server binary — subcommands: auth|proxy|agent|operator|start
│   ├── och/               # user CLI
│   └── ochctl/            # operator CLI
├── proto/                 # .proto source — THE contract
├── internal/
│   ├── api/               # generated gRPC/protobuf (ochyros.v1)
│   ├── tunnel/            # Transport/Tunnel: quic, yamux  [02]
│   ├── identity/          # SPIFFE, cert types, crypto profiles  [03][16]
│   ├── ca/                # CA + crypto.Signer custody backends  [03]
│   ├── join/              # JoinValidator implementations  [04]
│   ├── authz/             # policy evaluator (agent-authoritative)  [06]
│   ├── watch/             # revision log + resume cursor  [25]
│   ├── backend/           # Backend interface + postgres, sqlite  [25]
│   ├── audit/             # events, recorder, asciicast  [10]
│   ├── auth/  proxy/  agent/  operator/   # per-role internals
├── api/                   # CRD Go types (ochyros.io/v1)  [20]
├── web/                   # the SPA, embedded into the server binary  [30]
├── deploy/                # Helm chart, CRDs, operator manifests  [20]
├── go.mod                 # ONE module
└── .goreleaser.yaml
```

## Binaries and images

One server binary, role selected by subcommand — same pattern as `teleport`. One
container image runs any role; a k8s Deployment just sets different args.

| Binary | Roles | Runs on | Shipped as |
|---|---|---|---|
| **`ochyros`** | `auth`, `proxy`, `agent`, `operator`, `start` (all-in-one demo — [D-73](../DECISIONS.md)) | Linux `amd64`/`arm64` | Container image **+** standalone binary (`.deb`/`.rpm` for VM agents) |
| **`och`** | user CLI | Linux + macOS, `amd64`/`arm64` | Binary: Homebrew, `.deb`/`.rpm`, tarball |
| **`ochctl`** | operator CLI | Linux + macOS, `amd64`/`arm64` | Same |

Windows is parked ([D-89](../DECISIONS.md)) — no Windows targets.

> **The one build wrinkle: the agent needs cgo.** PAM and NSS load `.so` modules,
> so the directory-integrated agent build is `CGO_ENABLED=1`
> ([15](15-host-identity-and-pam.md)), which makes cross-compiling to `arm64` need
> a cross toolchain (a cross-build image, or `zig cc`). Everything else —
> control-plane, proxy, operator, both CLIs — is `CGO_ENABLED=0` and statically
> cross-compiles trivially. Ship a `nopam` static agent variant too, for distroless
> and musl hosts that don't need directory integration.

## Testing

**Unit tests are required for all code and gate every merge.** Not a guideline.

| Rule | Detail |
|---|---|
| **Unit tests required** | Every package has them; a PR that fails tests does not merge |
| **Race detector** | CI runs `go test -race` — this is a concurrency-heavy system |
| **Coverage** | Tracked; a merge may not drop it. No vanity target, but core packages (`authz`, `ca`, `identity`, `watch`, k8s path parsing) held high |
| **Table-driven** | Idiomatic Go; the default style |
| **Security-critical packages get more** | Beyond units: **fuzzing** the k8s request parser and wire decoders; **adversarial** tests like "a leaf cannot sign" ([03](03-identity-and-pki.md)), "a compromised proxy cannot forge identity" ([26](26-threat-model.md)), "deny always wins" ([06](06-authorization.md)) |
| **Integration** | `testcontainers-go` (real Postgres) + a `kind` cluster, in a separate CI stage ([12](12-tech-stack-and-roadmap.md)). The fuller strategy — chaos on tunnel failure, CA rotation with offline agents — is its own doc (gap #5) |

`govulncheck` and `golangci-lint` run in CI alongside the tests.

## Versioning — SemVer

**One SemVer version for the whole monorepo**, one git tag (`v0.3.1`), one release.

- **Pre-1.0 (`0.y.z`)** during development: a minor bump may break. State it, and
  keep the client/server **version-skew** promise (interoperate across ≥1 minor,
  both directions — [11](11-client.md)).
- The **API/wire contract is versioned independently** as `ochyros.v1` (the
  protobuf package), so the release version can move without churning the contract.
- Image tags: the SemVer tag, plus `latest` on a stable release, plus the commit
  SHA for traceability.

## Build & release pipeline

**GoReleaser** is the single driver — one config builds every artifact at one tag.

```
on push / PR:   golangci-lint → go test -race (unit) → build all →
                integration (postgres + kind) → govulncheck
on tag vX.Y.Z:  goreleaser →
                  build all binaries (linux amd64/arm64, darwin amd64/arm64;
                    agent cgo variant via a cross image)
                  multi-arch container images (buildx manifest lists, amd64+arm64)
                  sign images + binaries (cosign / Sigstore keyless)
                  SBOM (syft) + SLSA provenance
                  push images → GitHub Container Registry (ghcr.io)
                  publish GitHub Release: binaries, .deb/.rpm, checksums, signatures
```

- **Registry: GitHub Container Registry (GHCR)**, part of GitHub Packages —
  images live at `ghcr.io/<owner>/ochyros:vX.Y.Z`. It is the natural fit for a
  GitHub monorepo: CI authenticates with the built-in `GITHUB_TOKEN`, and images
  sit beside the source and the GitHub Release. **Multi-arch manifest lists** so
  `amd64` and `arm64` pull transparently.
- **Release binaries** carry **checksums and signatures** ([11](11-client.md)) —
  never ship an unsigned binary for a security tool.
- Container images are **distroless / non-root** ([20](20-kubernetes-deployment.md)),
  except the `pkcs11` agent variant that must carry a vendor module
  ([03](03-identity-and-pki.md)).

## What is deliberately not here

- **Windows builds** — parked ([D-89](../DECISIONS.md)).
- **The full testing strategy** (chaos, fuzz breadth, offline-agent rotation) —
  its own doc, gap #5.
- **Per-component independent versioning** — rejected; one version, one release.

## Open questions

- Do we publish the `internal/` API-client bits as a small public `pkg/` for people
  writing approval plugins ([14](14-identity-mapping-and-jit.md)), or is the
  protobuf + a generated client enough?
- Homebrew tap in-repo or separate; who owns the `.deb`/`.rpm` package repos?
- Do we mirror images to a second registry (Docker Hub, or a cloud registry) for
  users who can't pull from GHCR, or is GHCR the single source?
- Reproducible-build verification in CI, or SBOM + signing sufficient for v1?
