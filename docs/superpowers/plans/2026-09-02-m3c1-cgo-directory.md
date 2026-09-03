# M3c-1 — cgo Build Model + NSS-Directory Resolution Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let the agent resolve and log in directory (SSSD/FreeIPA/AD/LDAP) users by building `ochyros` with cgo, and record/audit the identity source — with a static `nocgo` fallback preserved.

**Architecture:** NSS-directory resolution needs no new resolution code — Go's `os/user.Lookup` delegates to libnss under `CGO_ENABLED=1`. This slice flips `make build` to cgo for `ochyros` (keeping a `nocgo` static target), adds source detection (`files`/`sss`) + a `host_identity` audit block on `session.start`, and a `--provisioning-mode` flag with a nocgo safety warning.

**Tech Stack:** Go 1.25; cgo (libnss at link time, no new Go module); stdlib `os/user`/`bufio`/`log/slog`; `spf13/cobra`.

**Spec:** `docs/superpowers/specs/2026-09-02-m3c1-cgo-directory-design.md` (read it alongside this plan).

## Global Constraints

- **DO NOT run `git commit`/`git add`/any git command.** Every task ends with a **Checkpoint** (stop for review), not a commit.
- **Module** `github.com/zufardhiyaulhaq/ochyros`, **go 1.25**.
- **Build-model change (this slice):** `ochyros` builds with **`CGO_ENABLED=1`** (directory-capable); a **`nocgo` / `CGO_ENABLED=0` `build-static`** target is the files-only static fallback; `och`/`ochctl` stay `CGO_ENABLED=0` pure-Go. **No new Go module deps.**
- **`require` and `directory` modes resolve IDENTICALLY in M3c-1** (both `user.Lookup`); the mode is the declared expectation + the nocgo safety warning + an audit annotation (create/ephemeral/shared are M3c-3). No per-role config (M4).
- **`hostid.Resolve(login string)` keeps its signature** — source detection is unconditional inside it (no ripple to the servers beyond one added audit attr).
- **Every package has unit tests; `go test -race ./...` stays green; `gofmt -l .` empty; `go vet ./...` clean.** Both `make build` (cgo) and `make build-static` (nocgo) must compile.

---

## File Structure

| File | Responsibility |
|---|---|
| `internal/hostid/cgo_cgo.go` / `cgo_nocgo.go` | build-tagged `const CGOEnabled = true/false` |
| `internal/hostid/source.go` | `detectSource(login)` + testable `detectSourceReader(r, login)` |
| `internal/hostid/hostid.go` | `Resolve` sets `User.Source` via `detectSource`; `Mode` type; `User.HostIdentityAttr()` |
| `internal/hostid/source_test.go` | source + audit-attr tests |
| `Makefile` | `ochyros` → `CGO_ENABLED=1`; new `build-static` target |
| `internal/sshsrv/session.go` | add `u.HostIdentityAttr()` to the `session.start` audit |
| `internal/session/server.go` | add `u.HostIdentityAttr()` to the `session.start` audit |
| `internal/session/hostidentity_test.go` | slog-capture test: `session.start` carries `host_identity` |
| `cmd/ochyros/agent.go` | `--provisioning-mode` flag + startup capability log/warning |
| `cmd/ochyros/agent_test.go` | `validateMode` + `directoryOnStatic` unit tests |
| `docs/demo/m3c1-directory.md` | manual demo |

---

## Task 1: `internal/hostid` — source detection, CGO flag, audit attr

**Files:** Create `internal/hostid/cgo_cgo.go`, `internal/hostid/cgo_nocgo.go`, `internal/hostid/source.go`, `internal/hostid/source_test.go`; Modify `internal/hostid/hostid.go`

**Interfaces:**
- Produces: `const CGOEnabled bool` (build-tagged); `func detectSource(login string) string`; `func detectSourceReader(r io.Reader, login string) (source string, foundInFiles bool)`; `type Mode string` + `ModeRequire`/`ModeDirectory`; `func (u *User) HostIdentityAttr() slog.Attr`. `Resolve` now sets `User.Source` from `detectSource`.

- [ ] **Step 1: Write the failing tests**

```go
// internal/hostid/source_test.go
package hostid

import (
	"log/slog"
	"os/user"
	"strings"
	"testing"
)

func TestDetectSourceReaderFilesVsDirectory(t *testing.T) {
	passwd := "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"
	if src, ok := detectSourceReader(strings.NewReader(passwd), "alice"); src != "files" || !ok {
		t.Fatalf("present login: got %q %v", src, ok)
	}
	if src, ok := detectSourceReader(strings.NewReader(passwd), "sssduser"); src != "sss" || ok {
		t.Fatalf("absent login: got %q %v", src, ok)
	}
	// a login that is a prefix of another must not match ("al" vs "alice")
	if src, _ := detectSourceReader(strings.NewReader(passwd), "al"); src != "sss" {
		t.Fatalf("prefix login must not match: got %q", src)
	}
}

func TestResolveSetsSource(t *testing.T) {
	cu, err := user.Current()
	if err != nil {
		t.Skip("no current user")
	}
	u, err := Resolve(cu.Username)
	if err != nil {
		t.Fatal(err)
	}
	// the current user is (almost always) in /etc/passwd on CI/dev hosts
	if u.Source != "files" && u.Source != "unknown" {
		t.Fatalf("current user source = %q, want files (or unknown if /etc/passwd unreadable)", u.Source)
	}
}

func TestHostIdentityAttr(t *testing.T) {
	u := &User{Login: "alice", Uid: 1000, Gid: 1000, Home: "/home/alice", Shell: "/bin/bash", Source: "sss"}
	a := u.HostIdentityAttr()
	if a.Key != "host_identity" || a.Value.Kind() != slog.KindGroup {
		t.Fatalf("attr = %s (%s)", a.Key, a.Value.Kind())
	}
	got := map[string]string{}
	for _, kv := range a.Value.Group() {
		got[kv.Key] = kv.Value.String()
	}
	if got["login"] != "alice" || got["source"] != "sss" || got["created_by_ochyros"] != "false" {
		t.Fatalf("group = %v", got)
	}
}

func TestCGOEnabledIsBool(t *testing.T) {
	// value depends on the build cgo setting (cgo/!cgo, driven by CGO_ENABLED); reference it so
	// cgo_nocgo.go is compiled under `CGO_ENABLED=0 go test` (a -tags nocgo flag does nothing).
	_ = CGOEnabled
}
```

- [ ] **Step 2: Run to verify they fail**

Run: `go test ./internal/hostid/ -run 'Source|HostIdentity|CGOEnabled'`
Expected: FAIL — `undefined: detectSourceReader` / `HostIdentityAttr` / `CGOEnabled`.

- [ ] **Step 3: Write the build-tag flag files**

```go
// internal/hostid/cgo_cgo.go
//go:build cgo

package hostid

// CGOEnabled reports whether this binary was built with cgo (directory/NSS resolution).
const CGOEnabled = true
```
```go
// internal/hostid/cgo_nocgo.go
//go:build !cgo

package hostid

// CGOEnabled reports whether this binary was built with cgo (directory/NSS resolution).
const CGOEnabled = false
```

- [ ] **Step 4: Write `source.go`**

```go
// internal/hostid/source.go
package hostid

import (
	"bufio"
	"io"
	"os"
	"strings"
)

// detectSource returns "files" if login has an entry in /etc/passwd, else "sss" (a directory
// source: SSSD/FreeIPA/AD/LDAP resolved via NSS), or "unknown" if /etc/passwd can't be read.
func detectSource(login string) string {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return "unknown"
	}
	defer f.Close()
	src, _ := detectSourceReader(f, login)
	return src
}

// detectSourceReader scans passwd-format lines for a `login:` entry. Returns ("files", true)
// when found, else ("sss", false).
func detectSourceReader(r io.Reader, login string) (string, bool) {
	prefix := login + ":"
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), prefix) {
			return "files", true
		}
	}
	return "sss", false
}
```

- [ ] **Step 5: Add `Mode` + `HostIdentityAttr` + wire `Source` in `hostid.go`**

In `internal/hostid/hostid.go`: add the `log/slog` import; add the `Mode` type and the audit attr; change `Resolve`'s returned `Source`.

```go
// Mode is the host-user provisioning mode (agent-level in M3c-1; per-role in M4).
type Mode string

const (
	ModeRequire   Mode = "require"   // user must already exist (default)
	ModeDirectory Mode = "directory" // resolve via NSS/SSSD (needs a cgo build)
)

// HostIdentityAttr returns the host_identity audit group for u.
func (u *User) HostIdentityAttr() slog.Attr {
	return slog.Group("host_identity",
		"login", u.Login, "uid", u.Uid, "gid", u.Gid, "groups", u.Groups,
		"home", u.Home, "shell", u.Shell, "source", u.Source, "created_by_ochyros", false)
}
```
In `Resolve`, change the returned struct's `Source` field:
```go
	return &User{
		Login: u.Username, Uid: uint32(uid), Gid: uint32(gid),
		Home: u.HomeDir, Shell: defaultShell(), Groups: groups, Source: detectSource(u.Username),
	}, nil
```
(Remove the now-stale `Source: "files"`. Update the `User.Source` doc comment from `"files" in M3a` to note `files|sss|unknown`.)

- [ ] **Step 6: Run to verify pass (both build tags)**

Run: `go test -race ./internal/hostid/` then `CGO_ENABLED=0 go test ./internal/hostid/`
Expected: PASS under both (the `nocgo` run exercises `cgo_nocgo.go`; `CGOEnabled` differs but the tests don't assert its value).

- [ ] **Step 7: Checkpoint**

`gofmt -l internal/hostid/`, `go vet ./internal/hostid/`, `go build ./...`. Clean. **Stop for review — do not commit.**

---

## Task 2: `Makefile` — cgo `ochyros` + static fallback

**Files:** Modify `Makefile`

**Interfaces:** Produces `make build` (ochyros cgo) + `make build-static` (ochyros nocgo).

- [ ] **Step 1: Rewrite the build targets**

Replace the `build` target and add `build-static`:
```make
.PHONY: build build-static test lint proto
build:
	CGO_ENABLED=1 go build -o bin/ochyros ./cmd/ochyros
	go build -o bin/ochctl ./cmd/ochctl
	go build -o bin/och ./cmd/och
build-static:
	CGO_ENABLED=0 go build -o bin/ochyros-static ./cmd/ochyros
```
(Leave `test`/`lint`/`proto` unchanged.)

- [ ] **Step 2: Verify both builds**

Run: `make build && make build-static && ls -la bin/ochyros bin/ochyros-static`
Expected: both binaries produced. `make build`'s `ochyros` is cgo (directory-capable on Linux); `bin/ochyros-static` is the files-only static fallback.

- [ ] **Step 3: Checkpoint**

**Stop for review — do not commit.** (No stray root binaries — everything under `bin/`.)

---

## Task 3: servers — `host_identity` on `session.start`

**Files:** Modify `internal/sshsrv/session.go`, `internal/session/server.go`; Create `internal/session/hostidentity_test.go`

**Interfaces:**
- Consumes: `hostid.User.HostIdentityAttr()` (Task 1).
- Produces: both `session.start` audit events carry the `host_identity` group.

- [ ] **Step 1: Write the failing slog-capture test**

```go
// internal/session/hostidentity_test.go
package session

import (
	"bytes"
	"crypto/tls"
	"log/slog"
	"os/user"
	"strings"
	"testing"
	"time"
)

func TestSessionStartEmitsHostIdentity(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(old)

	serverTLS, clientTLS, _ := mtlsPair(t, "node-7")
	a, b := socketPair(t)
	go Serve(a, serverTLS, nil, nil, "sess-hi")
	tc := tls.Client(b, clientTLS)
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	fw := newFrameWriter(tc)
	cu, _ := user.Current()
	writeControl(fw, Control{Type: "start", Start: &StartMsg{Login: cu.Username, Command: []string{"echo hi"}, PTY: true, Term: "xterm", Cols: 80, Rows: 24}})
	// drain until exit
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		f, err := ReadFrame(tc)
		if err != nil {
			break
		}
		if f.Tag == TagControl {
			if c, _ := parseControl(f.Payload); c.Type == "exit" {
				break
			}
		}
	}
	out := buf.String()
	if !strings.Contains(out, "audit session.start") || !strings.Contains(out, "host_identity.source=") {
		t.Fatalf("session.start missing host_identity: %s", out)
	}
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `go test ./internal/session/ -run HostIdentity`
Expected: FAIL — the log has no `host_identity.` attributes yet.

- [ ] **Step 3: Add the attr to both servers**

`internal/session/server.go` — the `session.start` line (currently at ~L55) gains the attr:
```go
	slog.Info("audit session.start", "protocol", "native", "session_id", sessionID, "login", u.Login, "uid", u.Uid, "user", userID, "pty", st.PTY, u.HostIdentityAttr())
```
`internal/sshsrv/session.go` — the `session.start` line (currently at ~L61) gains the attr:
```go
		slog.Info("audit session.start", "session_id", sessionID, "login", u.Login, "uid", u.Uid, "node", s.cfg.NodeID, "pty", spec.PTY, u.HostIdentityAttr())
```
(`u` is the `*hostid.User` already in scope in both. A `slog.Attr` is a valid trailing arg to `slog.Info`'s `...any`.)

- [ ] **Step 4: Run to verify pass**

Run: `go test -race ./internal/session/ ./internal/sshsrv/`
Expected: PASS (the capture test sees `host_identity.source=`; existing session/sshsrv tests still green).

- [ ] **Step 5: Checkpoint**

`gofmt -l internal/session/ internal/sshsrv/`, `go vet ./...`, `go build ./...`. Clean. **Stop for review — do not commit.**

---

## Task 4: `cmd/ochyros/agent.go` — `--provisioning-mode` + capability log

**Files:** Modify `cmd/ochyros/agent.go`; Create `cmd/ochyros/agent_test.go`

**Interfaces:**
- Consumes: `hostid.Mode`/`ModeRequire`/`ModeDirectory`/`CGOEnabled` (Task 1).
- Produces: `func validateMode(s string) (hostid.Mode, error)`; `func directoryNeedsCGO(mode hostid.Mode, cgo bool) bool`; the `--provisioning-mode` flag + startup log/warning.

- [ ] **Step 1: Write the failing tests**

```go
// cmd/ochyros/agent_test.go
package main

import (
	"testing"

	"github.com/zufardhiyaulhaq/ochyros/internal/hostid"
)

func TestValidateMode(t *testing.T) {
	if m, err := validateMode("require"); err != nil || m != hostid.ModeRequire {
		t.Fatalf("require: %v %v", m, err)
	}
	if m, err := validateMode("directory"); err != nil || m != hostid.ModeDirectory {
		t.Fatalf("directory: %v %v", m, err)
	}
	if _, err := validateMode("bogus"); err == nil {
		t.Fatal("bogus mode must error")
	}
}

func TestDirectoryNeedsCGO(t *testing.T) {
	if !directoryNeedsCGO(hostid.ModeDirectory, false) {
		t.Fatal("directory + no-cgo must warn")
	}
	if directoryNeedsCGO(hostid.ModeDirectory, true) {
		t.Fatal("directory + cgo must NOT warn")
	}
	if directoryNeedsCGO(hostid.ModeRequire, false) {
		t.Fatal("require must never warn")
	}
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `go test ./cmd/ochyros/ -run 'ValidateMode|DirectoryNeedsCGO'`
Expected: FAIL — `undefined: validateMode` / `directoryNeedsCGO`.

- [ ] **Step 3: Add the helpers + flag + startup log**

In `cmd/ochyros/agent.go`, add the helpers (package `main`):
```go
func validateMode(s string) (hostid.Mode, error) {
	m := hostid.Mode(s)
	if m != hostid.ModeRequire && m != hostid.ModeDirectory {
		return "", fmt.Errorf("invalid --provisioning-mode %q (require|directory)", s)
	}
	return m, nil
}

// directoryNeedsCGO reports whether the given mode requires cgo that this build lacks.
func directoryNeedsCGO(mode hostid.Mode, cgo bool) bool {
	return mode == hostid.ModeDirectory && !cgo
}
```
Add the flag in `newAgentCmd` (a `var provMode string` alongside the others):
```go
	cmd.Flags().StringVar(&provMode, "provisioning-mode", "require", "host user provisioning: require|directory")
```
Near the top of the agent's `RunE`, validate + log the capability:
```go
	mode, err := validateMode(provMode)
	if err != nil {
		return err
	}
	slog.Info("host user resolution", "cgo", hostid.CGOEnabled, "mode", mode)
	if directoryNeedsCGO(mode, hostid.CGOEnabled) {
		slog.Warn("provisioning-mode=directory but this is a static (nocgo) build; SSSD/AD users will not resolve — rebuild with cgo or use require mode")
	}
```
(Add imports `fmt`, `log/slog`, and `internal/hostid` if not already present.)

- [ ] **Step 4: Run to verify pass + build**

Run: `go test -race ./cmd/ochyros/ && go build ./...`
Expected: PASS + build clean. Manual sanity: `go run ./cmd/ochyros agent --help` lists `--provisioning-mode`.

- [ ] **Step 5: Checkpoint**

`gofmt -l cmd/ochyros/`, `go vet ./...`. Clean. **Stop for review — do not commit.**

---

## Task 5: demo doc + final verification

**Files:** Create `docs/demo/m3c1-directory.md`

- [ ] **Step 1: Write the demo doc**

Create `docs/demo/m3c1-directory.md`:

```
# Demo — M3c-1: directory (SSSD/AD/LDAP) user login

The agent, built with cgo, resolves directory users via NSS and records the identity
source in the audit trail. A static (nocgo) build resolves only local /etc/passwd users.

## 1. Build

    make build          # bin/ochyros with cgo (directory-capable on Linux)
    make build-static   # bin/ochyros-static: files-only static fallback

## 2. On a directory-joined host (FreeIPA / AD)

    ipa-client-install ...        # or: realm join <domain>   (SSSD provides NSS)
    getent passwd alice.directory # confirm the directory user resolves

## 3. Run the agent in directory mode + log in

    bin/ochyros proxy --client-listen 127.0.0.1:8022
    bin/ochyros agent --identity-dir ./node-7-identity --provisioning-mode directory
    # startup log: host user resolution cgo=true mode=directory

    bin/och login --identity-dir ~/.ochyros
    bin/och ssh alice.directory@node-7 --identity-dir ~/.ochyros   # a shell as the directory user

The agent's `session.start` audit event now carries:

    host_identity.login=alice.directory host_identity.uid=... host_identity.source=sss
    host_identity.created_by_ochyros=false

## What to notice

- No FreeIPA/AD-specific code — os/user under cgo routes through libnss (SSSD).
- The static build (`make build-static`) run with `--provisioning-mode directory` logs a
  WARNING and resolves only /etc/passwd users (source=files); directory users are "not found".

## In-repo tests (no directory needed)

    go test -race ./internal/hostid/ ./internal/session/   # source detection + host_identity audit
```

- [ ] **Step 2: Final verification**

Run: `go test -race -timeout 300s ./... && CGO_ENABLED=0 go test ./internal/hostid/ && gofmt -l . && go vet ./... && make build && make build-static`
Expected: all tests pass (cgo and nocgo hostid); gofmt empty; vet clean; both `bin/ochyros` and `bin/ochyros-static` build. No stray root binaries.

- [ ] **Step 3: Checkpoint**

**Stop for review — do not commit.** M3c-1 is complete: directory-user login via the cgo build, source detection + `host_identity` audit, and the `--provisioning-mode` flag with a static-build safety warning.

---

## Notes for the executor

- **NO COMMIT.** Every checkpoint is stop-for-review, not a `git commit`.
- **No new Go module deps** — cgo links the platform libc/libnss; nothing added to go.mod.
- **`go test` uses the host's default cgo** (usually on): the `CGOEnabled` value under test is whatever the build sets — tests must not hard-assert `true`/`false`, only that both build-tag files compile (`go test` + `CGO_ENABLED=0 go test`).
- **`ochyros` is now cgo by default**; `och`/`ochctl` stay pure-Go (they need no cgo). Building the whole `ochyros` binary with cgo is intended — auth/proxy code is unaffected functionally, just dynamically linked.
- **Directory resolution can't be CI-tested** (no directory service); the in-repo tests cover the files path + source detection + audit; directory login is the demo.
