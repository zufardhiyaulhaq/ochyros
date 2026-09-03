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
