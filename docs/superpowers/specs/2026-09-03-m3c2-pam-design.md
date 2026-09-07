# M3c-2 — PAM account + session management (privilege-separated helper)

**Status:** design approved (brainstorm) — 2026-09-03
**Builds on:** M3c-1 (cgo build model + `internal/hostid` resolution); M3b (`internal/session`), M3a (`internal/sshsrv`).

## 1. Goal

When enabled, run each interactive session under a real Linux PAM transaction — account
validation + session open/close — so directory (SSSD/AD) and local users are subject to the
host's account rules (expiry, lockout, access.conf, time limits) and get proper session setup
(pam_systemd cgroup/XDG, pam_limits, optional pam_mkhomedir, pam_env). PAM's C library and its
crash/leak-prone session modules run in an **isolated per-session child process**, never inside
the long-lived agent.

**Phases:** account (`pam_acct_mgmt`) + credentials (`pam_setcred`) + session
(`pam_open_session`/`pam_close_session`). **NOT** `pam_authenticate` — Ochyros is passwordless;
the mTLS user cert is the possession proof (as with Teleport / OpenSSH-with-certs).

## 2. Decisions (locked in brainstorm)

- **Process model:** re-exec helper owns PAM + forks the user shell on the PTY **slave**; the
  agent keeps the **master** (I/O + resize unchanged). Parent→child fd passing only (ExtraFiles);
  no SCM_RIGHTS.
- **Seam:** `hostid.Start` gains a `Launcher` parameter; the proven non-PAM path is untouched
  (nil launcher ⇒ current `pty.Start`). Both servers get PAM through this one seam.
- **Missing `/etc/pam.d/ochyros`:** hard-fail every session (deny-wins, D-08). Ship a documented
  sample service file.
- **Home dirs:** rely on the host PAM stack (pam_mkhomedir if configured). Ochyros creates
  nothing (provisioning is M3c-3).
- **Scope:** both servers (native `internal/session` + SSH-compat `internal/sshsrv`).
- **Enablement:** opt-in `--pam` (default off); service `--pam-service` (default `ochyros`).

## 3. Architecture

New package **`internal/pam`** (build-tagged) holds: the parent-side `Launcher`, the child-side
`HelperMain`, the status protocol, `Config`, and `DenyError`. `hostid` never imports `pam`
(interface defined in `hostid`, implemented in `pam`), so no cgo enters the client graph.

```
hostid.Start(u, spec, allowEnv, launcher, out) → (master, wait, resize, error)
   launcher == nil → current pty.Start path (M3a/M3b), byte-for-byte unchanged
   launcher != nil → launcher.Launch(...) returns the same triple (PAM path)
```

`hostid.Launcher` interface (implemented by `*pam.Launcher`):
```go
type Launcher interface {
    Launch(u *User, s SessionSpec, allowEnv []string, out io.Writer) (*os.File, func() (int, error), func(cols, rows uint16) error, error)
}
```

Both servers already thread `allowEnv` from config into `Start`; the `launcher` rides the same
path (one added arg at each of the two call sites; nil unless `--pam`).

hostid's internal `buildEnv` is exported as `BuildEnv(u *User, s SessionSpec, allowEnv []string) []string`
so the parent builds the child environment once; the helper only appends `pam_getenvlist` output.

`cmd/ochyros`: `--pam`/`--pam-service` build a `*pam.Launcher` injected into both server configs,
and register a hidden `__session-helper` verb (→ `pam.HelperMain()`); the launcher re-execs
`/proc/self/exe __session-helper`.

## 4. Helper process, fd layout, protocol, PAM lifecycle

**fd layout (ExtraFiles on the re-exec):** fd 3 = slave PTY (shell controlling tty); fd 4 =
params pipe (parent→helper: JSON spec, then closed); fd 5 = status pipe (helper→parent). Params
travel on a pipe, not env/argv, so they never appear in `/proc/PID/environ`.

**Params (JSON on fd 4):** login, uid, gid, groups, home, shell, command, term, cols, rows,
env (the fully-built child environment from `hostid.BuildEnv` = base + allowlisted extras),
pam_service, tty (=ptsname(slave)), rhost (=client SPIFFE id).

**Status protocol (fd 5, line-delimited JSON — private parent/child channel, NOT the session
frame codec):**
1. `{"phase":"opened"}` — acct_mgmt + setcred(ESTABLISH) + open_session all passed; shell
   starting. Parent's `Launch` returns the `(master, wait, resize)` triple here.
2. `{"phase":"denied","stage":"acct_mgmt|open_session","reason":"...","pam_code":N}` — a gate
   failed; helper exits nonzero → `Launch` returns `*pam.DenyError` → server denies + audits.
3. `{"phase":"exited","status":N}` — shell exited and close_session + setcred(DELETE) + pam_end
   completed. Parent's `wait()` returns N. `resize()` ioctls the master (parent owns it).

**PAM lifecycle (helper, root):**
```
pam_start(service, login, conv)            // conv = non-interactive DENY conversation (below)
pam_set_item(PAM_TTY, tty); pam_set_item(PAM_RHOST, rhost)
pam_acct_mgmt(pamh, 0)                      // deny ⇒ report denied(acct_mgmt), exit
pam_setcred(pamh, PAM_ESTABLISH_CRED)
pam_open_session(pamh, 0)                   // fail ⇒ report denied(open_session), exit
report "opened"
── fork child ──
   child: setsid; TIOCSCTTY(slave); dup slave→0/1/2; setgroups; setgid; setuid;
          env = params.env + pam_getenvlist(pamh); exec shell (login shell, or /bin/sh -c cmd)
   helper: waitpid(child) → status
pam_close_session(pamh, 0); pam_setcred(pamh, PAM_DELETE_CRED); pam_end(pamh, status)
report "exited", status ; exit
```

**Deny conversation:** passwordless ⇒ any `PAM_PROMPT_ECHO_OFF/ON` returns `PAM_CONV_ERR`
(fail-closed; no module blocks on input). `PAM_TEXT_INFO`/`PAM_ERROR_MSG` are captured to audit.

**Privilege:** the helper runs as root (inherited from the agent). PAM open/close require root;
the shell drops to uid/gid/groups in the forked child. `--pam` on a non-root (dev) agent surfaces
real PAM errors (deny-wins) rather than pretending — documented: PAM requires the agent as root.

## 5. Config, build, deny-wins/audit

**Flags (`ochyros agent`):** `--pam` (default false); `--pam-service` (default `ochyros`).
Startup log extends M3c-1: `slog.Info("pam", "enabled", <bool>, "service", <svc>, "cgo",
hostid.CGOEnabled)`. Validation: `--pam` on a **nocgo** build → hard error at startup; `--pam`
while not root → WARN.

**Build:** `internal/pam/pam_cgo.go` (`//go:build cgo`; `#cgo LDFLAGS: -lpam`; `#include
<security/pam_appl.h>`) + `pam_nocgo.go` (`//go:build !cgo`) whose `Launcher` construction and
`HelperMain` return "pam requires a cgo build". `och`/`ochctl`/`ochyros-static` compile clean.
**New system build dependency:** `libpam0g-dev` (Debian) / `pam-devel` (RHEL) for the cgo
`ochyros` — added to CI/release env, a Makefile comment, and `docs/`. Not a Go module dep;
`make build-static` does not need it.

**Deny-wins & audit (D-08):** `Launch` returns `*pam.DenyError{Stage, Reason, Code}` for
acct_mgmt/open_session denials; both servers `errors.As` it → `audit session.denied`
(stage/reason/pam_code + `host_identity` group), no shell, exit 1. Generic spawn/protocol
failures → `session.error` (still no shell). On success, `session.start` gains `pam.service` and
`pam.session="open"`; the helper's close is logged. This error-routing branch is the one
genuinely new per-server change beyond the launcher argument.

## 6. Testing

**CI (no root/PAM):**
- Status-protocol codec: encode/decode the 3 message types.
- Launcher parent-side against a **fake helper / injected spawn func** emitting opened/denied/
  exited: `Launch` returns the triple on `opened`, `*pam.DenyError` on `denied`, `wait()` returns
  the status on `exited`; `resize()` reaches the master.
- **nocgo stub:** under `CGO_ENABLED=0`, constructing a `Launcher` errors and `--pam` on the
  static agent errors at startup.
- **Deny-wins wiring (security-critical, no PAM):** inject a stub launcher returning `DenyError`
  into both servers → assert `session.denied` audit + no shell + exit 1.
- Flag validation: `--pam`+nocgo error; `--pam`+non-root warn.

**Demo (Linux + root):** `docs/demo/m3c2-pam.md` — install a documented sample `/etc/pam.d/ochyros`
(acct + session: pam_systemd, pam_limits, optional pam_mkhomedir), run `agent --pam`, show the
`loginctl` systemd session, and an account-denied user (e.g. `pam_nologin` / expired) hitting
`session.denied`.

## 7. Deferred (YAGNI)

`pam_authenticate` (never — passwordless); interactive conversation prompts; create /
create-ephemeral / shared provisioning (M3c-3); per-role PAM service (M4); recording PAM session
env (M6).

## 8. Global constraints

Module `github.com/zufardhiyaulhaq/ochyros`, **go 1.25**. `ochyros` builds `CGO_ENABLED=1` (now
also needs libpam headers); `och`/`ochctl`/`ochyros-static` stay `CGO_ENABLED=0` pure-Go (nocgo
pam stub). **No new Go module deps** (cgo links system libpam). The two-tier CA, trust-domain
immutability, and locked invariants (D-02/03/04/05/08) are untouched — this slice adds account/
session enforcement + audit, and never terminates a user session's TLS in the proxy (D-04). PAM
enforces **deny-wins** (D-08): any acct_mgmt/open_session/spawn failure denies the shell.
`go test -race` green; `gofmt`/`vet` clean; both build targets compile. **NO COMMIT** — all work
stays uncommitted; the user commits the slice manually.
