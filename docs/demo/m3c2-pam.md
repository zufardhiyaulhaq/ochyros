# Demo — M3c-2: PAM account + session (privilege-separated helper)

When --pam is on, each session runs under a real PAM transaction in an isolated child
process: pam_acct_mgmt (account rules) + pam_open_session (pam_systemd cgroup, limits,
optional mkhomedir) + pam_close_session. A denied account gets NO shell (deny-wins).

## Requirements

- A Linux host, agent running as root (PAM open/close need root).
- Build deps for the cgo binary: libpam0g-dev (Debian) / pam-devel (RHEL).

## 1. Install the PAM service file

Create /etc/pam.d/ochyros (a minimal account + session stack; NO auth — Ochyros is passwordless):

    account    required   pam_unix.so
    account    required   pam_nologin.so
    session    required   pam_limits.so
    session    optional   pam_systemd.so
    session    optional   pam_mkhomedir.so skel=/etc/skel umask=0077

## 2. Build + run the agent with PAM

    make build     # needs libpam0g-dev / pam-devel
    sudo bin/ochyros agent --identity-dir ./node-7-identity --pam
    # startup log: pam enabled=true service=ochyros cgo=true

## 3. Log in — success path

    bin/och login --identity-dir ~/.ochyros
    bin/och ssh alice@node-7 --identity-dir ~/.ochyros
    # a shell; `loginctl` on the host shows a systemd session (pam_systemd opened it)

Audit: session.start carries pam=true + the host_identity group.

## 4. Denied account — deny-wins

Lock or expire the account, or drop a /etc/nologin file (pam_nologin denies acct_mgmt):

    sudo touch /etc/nologin
    bin/och ssh alice@node-7 --identity-dir ~/.ochyros
    # no shell; client sees "access denied"; agent audit:
    #   audit session.denied ... stage=acct_mgmt reason="..." pam_code=...
    sudo rm /etc/nologin

## What to notice

- No shell process is ever started for a denied account (the helper reports "denied"
  before forking the shell).
- The static build refuses PAM: `bin/ochyros-static agent --pam` errors at startup
  ("--pam requires a cgo build").
- A non-root agent with --pam warns at startup and every session is denied at open_session.

## In-repo tests (no root/PAM needed)

    go test -race ./internal/pam/ ./internal/session/ ./internal/sshsrv/   # protocol, launcher, deny-wins
    CGO_ENABLED=0 go test ./internal/pam/ -run RequiresCGO                 # nocgo stub errors
