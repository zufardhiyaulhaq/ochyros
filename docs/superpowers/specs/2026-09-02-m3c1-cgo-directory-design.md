# M3c-1 — cgo Build Model + NSS-Directory Resolution Design

**Status:** approved (brainstorm), not yet implemented.
**Milestone:** M3c-1 — the first slice of M3c (host identity depth; see `docs/MILESTONE.md`, M3 / `docs/architecture/15-host-identity-and-pam.md`). Builds on M3a/M3b (the `internal/hostid` PTY + privilege-drop core; the `sshsrv` and `session` servers).
**Architecture references:** `docs/architecture/15-host-identity-and-pam.md` (§ "User resolution: NSS does the work", the CGO/NSS note); decisions D-54, D-55.

## 1. Goal & scope

Let the agent resolve and log in **directory users** (SSSD / FreeIPA / AD / LDAP), which the current `CGO_ENABLED=0` static build cannot see. The enabling change is building `cmd/ochyros` with **cgo** — Go's `os/user.Lookup` delegates to libnss under `CGO_ENABLED=1`, so directory users resolve with **no change to the resolution logic**. This slice lands that build-model change safely (with a static fallback), detects and audits the identity **source**, and exposes the `directory` provisioning mode as configuration.

**In scope (this slice):**
- **Build model:** `make build` builds `ochyros` with `CGO_ENABLED=1` (Linux); a `CGO_ENABLED=0` `build-static` target preserves a distroless/directory-less binary (files-only resolution). `och`/`ochctl` stay pure-Go static.
- **Source detection:** `internal/hostid` sets `User.Source` (`files` vs `sss`) instead of the hardcoded `"files"`, via a testable `/etc/passwd` scan.
- **`host_identity` audit block** on `session.start` (both the `sshsrv` and `session` servers), built from the resolved `hostid.User`.
- **`--provisioning-mode require|directory`** agent flag (default `require`) + a startup capability log, with a **warning when `directory` is requested on a static (`nocgo`) build** (directory users won't resolve).
- Unit tests + a demo doc.

**Explicitly out of scope (later slices):**
- **PAM** (account `pam_acct_mgmt`/HBAC + session `pam_open/close_session`, `loginuid`, `mkhomedir`) in an isolated child process — **M3c-2**.
- **`create` / `create-ephemeral` / `shared`** provisioning modes (writing `/etc/passwd`, ephemeral cleanup) — **M3c-3**; in M3c-1 `require` and `directory` resolve **identically** via NSS (the mode is the declared expectation + the nocgo safety warning + an audit annotation, and is the config surface M3c-3 extends).
- **Per-role** provisioning config (roles are **M4**); M3c-1 wires the mode as an **agent-level** flag.
- Kerberos/GSSAPI (out per doc 15); Windows/BSD.

## 2. Architecture

```
make build → CGO_ENABLED=1 go build ./cmd/ochyros    (agent subcommand → os/user uses libnss → SSSD/AD/LDAP)
make build-static → CGO_ENABLED=0                        (files-only; distroless-friendly)

ochyros agent --provisioning-mode directory
  startup: slog "host user resolution" cgo=<hostid.CGOEnabled> mode=<mode>
           if mode==directory && !hostid.CGOEnabled → WARN "static build; directory users won't resolve"
  per session (sshsrv M3a / session M3b):
    u, _ := hostid.Resolve(login)      // os/user.Lookup (directory-capable under cgo) + detectSource → u.Source
    slog "audit session.start" ... u.HostIdentityAttr()   // host_identity{login,uid,gid,groups,home,shell,source,created_by_ochyros:false}
    hostid.Start(u, ...)               // unchanged (M3a privilege-drop core)
```

**The key insight:** NSS-directory resolution needs **no new code** — `os/user.Lookup` already routes through libnss when the binary is cgo-built. The slice is the build-model change + observability (source detection, `host_identity` audit) + the mode config/safety.

**New/changed files:**

| File | Responsibility |
|---|---|
| `Makefile` | `ochyros` built `CGO_ENABLED=1`; new `build-static` (`CGO_ENABLED=0`) target |
| `internal/hostid/hostid.go` | `Resolve` sets `User.Source` via `detectSource`; add `User.HostIdentityAttr() slog.Attr` |
| `internal/hostid/source.go` | `detectSource(login) string` + testable `detectSourceReader(r io.Reader, login) string` |
| `internal/hostid/cgo_cgo.go` / `cgo_nocgo.go` | build-tagged `const CGOEnabled = true/false` |
| `internal/sshsrv/session.go` | add `u.HostIdentityAttr()` to the `session.start` audit |
| `internal/session/server.go` | add `u.HostIdentityAttr()` to the `session.start` audit |
| `cmd/ochyros/agent.go` | `--provisioning-mode` flag + startup capability log/warning |

**Reused unchanged:** `hostid.Resolve`'s signature (`Resolve(login string)`), `hostid.Start`, the privilege-drop core, the servers' session flow. Source detection is unconditional inside `Resolve` (no signature change, no ripple to the servers beyond the one added audit attr).

**No new external deps** (cgo uses the platform libc/libnss at link time; no Go module added).

## 3. Build model (`Makefile`) — the notable constraint change

M1–M3b declared `CGO_ENABLED=0` (static, pure-Go). M3c-1 **reverses this for `ochyros`**: directory NSS requires cgo. The change is scoped:
- `make build`: `CGO_ENABLED=1 go build -o bin/ochyros ./cmd/ochyros` (Linux default; the agent subcommand gains directory resolution; auth/proxy/join/renew are functionally unchanged, just dynamically linked). `och`/`ochctl` continue to build with the default (pure-Go; they need no cgo).
- `make build-static`: `CGO_ENABLED=0 go build -o bin/ochyros-static ./cmd/ochyros` — a fully static binary for distroless/scratch hosts, **files-only** resolution (SSSD/AD users won't resolve). `CGO_ENABLED=0` selects `cgo_nocgo.go` (`CGOEnabled=false`) via the automatic `!cgo` constraint (a `-tags nocgo` flag does nothing), so the agent can warn.
- CI builds both to keep both green.

## 4. Source detection (`internal/hostid`)

`os/user` does not report whether a user came from local files or a directory. `detectSource` infers it for the audit block:

```go
// detectSource returns "files" if login is present in /etc/passwd, else "sss" (a directory
// source: SSSD/FreeIPA/AD/LDAP). "unknown" if /etc/passwd can't be read.
func detectSource(login string) string
// detectSourceReader scans passwd-format lines for a `login:` entry (testable).
func detectSourceReader(r io.Reader, login string) (source string, foundInFiles bool)
```
`Resolve` calls `detectSource(u.Username)` and sets `User.Source` accordingly (replacing the hardcoded `"files"`). A directory user (absent from `/etc/passwd`, resolved only because cgo consulted SSSD) is recorded as `"sss"`.

## 5. Audit `host_identity` (`internal/hostid` + the two servers)

```go
// HostIdentityAttr returns the host_identity audit group for u.
func (u *User) HostIdentityAttr() slog.Attr // slog.Group("host_identity",
//   "login", "uid", "gid", "groups", "home", "shell", "source", "created_by_ochyros"=false)
```
Both `session.start` emitters append `u.HostIdentityAttr()`:
- `internal/sshsrv/session.go:61` and `internal/session/server.go:55` add the one attr to their existing `slog.Info("audit session.start", …)`. (`created_by_ochyros` is always `false` in M3c-1; `create` mode sets it in M3c-3. PAM fields are added in M3c-2.)

## 6. Provisioning mode + capability (`internal/hostid` + `cmd/ochyros`)

```go
type Mode string
const (ModeRequire Mode = "require"; ModeDirectory Mode = "directory")
const CGOEnabled bool // build-tagged (cgo/!cgo): true under cgo, false under CGO_ENABLED=0
```
`cmd/ochyros/agent.go` gains `--provisioning-mode require|directory` (default `require`). At agent startup:
- `slog.Info("host user resolution", "cgo", hostid.CGOEnabled, "mode", mode)`.
- if `mode == ModeDirectory && !hostid.CGOEnabled` → `slog.Warn("provisioning-mode=directory but this is a static (nocgo) build; SSSD/AD users will not resolve — rebuild with cgo or use require mode")`.

In M3c-1 `require` and `directory` resolve **identically** (both `user.Lookup`); the mode's functional divergence (`create`/`create-ephemeral`/`shared`) is M3c-3. The flag establishes the config surface + the safety warning now.

## 7. Testing

- **`detectSourceReader`:** a `/etc/passwd`-format fixture — a present login → `"files"`, an absent login → `"sss"`. `detectSource` against the real `/etc/passwd` for the current user → `"files"`.
- **`Resolve`:** the current OS user resolves with `Source == "files"`; an absent user still errors (require semantics unchanged).
- **`HostIdentityAttr`:** returns a `slog.Group` named `host_identity` carrying `login`/`uid`/`source`/`created_by_ochyros=false` (assert the group key + a couple of fields via `slog`'s attr inspection, or by capturing a `slog` line into a buffer and checking it contains `host_identity` + `source`).
- **`CGOEnabled` build tags:** `go build ./internal/hostid/` under the default (cgo) and `CGO_ENABLED=0 go build ./internal/hostid/` both compile (the nocgo file is selected by CGO_ENABLED=0, not by a -tags flag); a test references the const (value depends on the build cgo setting — do not hard-assert `true`).
- **Servers:** capturing `slog` output around a `session.start` (in the existing `sshsrv`/`session` tests, or a focused test) shows the `host_identity` group.
- **Build:** `make build` (cgo) and `make build-static` both produce a working `ochyros` (the static one is files-only).
- **Demo** (`docs/demo/m3c1-directory.md`): on a FreeIPA/AD-joined host (`ipa-client-install` / `realm join`), build+run the agent (cgo), then `och ssh sssduser@node-7` gives a shell and `session.start` shows `host_identity.source: "sss"`; document that the static build resolves files-only. (Directory resolution is demonstrated, not CI-tested — CI has no directory.)

## 8. Within-M3c-1 build order

1. `internal/hostid`: `cgo_cgo.go`/`cgo_nocgo.go` (`CGOEnabled`) + `source.go` (`detectSource`/`detectSourceReader`) + `Resolve` sets `User.Source` + `User.HostIdentityAttr()` + tests.
2. `Makefile`: `ochyros` → `CGO_ENABLED=1`; add `build-static` (`CGO_ENABLED=0`).
3. Servers: add `u.HostIdentityAttr()` to the two `session.start` audits.
4. `cmd/ochyros/agent.go`: `--provisioning-mode` flag + startup capability log/warning.
5. `docs/demo/m3c1-directory.md` + final verification (`make build` + `make build-static` + `go test -race ./...`).

## 9. Global constraints

Module `github.com/zufardhiyaulhaq/ochyros`, **go 1.25**. **Build-model change (this slice):** `ochyros` builds with **`CGO_ENABLED=1`** (Linux, directory-capable); a **`nocgo` / `CGO_ENABLED=0` `build-static`** target remains the files-only static fallback; `och`/`ochctl` stay `CGO_ENABLED=0` pure-Go. No new Go module deps. The two-tier CA, trust domain immutability, and the locked invariants (D-02/03/04/05/08) are untouched — this slice only affects host-user resolution + audit + the build. `go test -race` green; `gofmt`/`vet` clean. **NO COMMIT** — all work stays uncommitted; the user commits the slice manually.
