# Demo — M3b: native `och ssh`

`och ssh <user>@node` opens a shell over an end-to-end mTLS 1.3 channel terminated at the
agent — the proxy relays ciphertext and never sees inside the session.

## 1. Build

    make build      # bin/ochyros, bin/ochctl, bin/och

## 2. Control plane, a joined agent, the proxy (as in the M3a demo)

    bin/ochyros auth --trust-domain example.test --web-listen 127.0.0.1:8080
    bin/ochctl tokens add --host
    bin/ochyros join --token <...> --host-id node-7 --ca-pin <...> --identity-dir ./node-7-identity
    bin/ochyros proxy --client-listen 127.0.0.1:8022
    bin/ochyros agent --identity-dir ./node-7-identity   # serves both ssh-compat AND native "session"

## 3. Log in, then use the native client

    bin/och login --identity-dir ~/.ochyros
    bin/och ssh <youruser>@node-7 --identity-dir ~/.ochyros            # interactive shell (colors, resize)
    bin/och ssh <youruser>@node-7 --identity-dir ~/.ochyros 'echo hi'  # → hi

## What to notice

- No SSH wire protocol here — a compact framed protocol inside ONE client↔agent mTLS 1.3
  channel; the agent terminates the client mTLS (possession proof), the proxy only relays.
- The client verifies the agent's host cert AND that its SPIFFE id == the node you named,
  so a compromised proxy cannot impersonate the node.

## In-repo end-to-end (no real terminal)

    go test -race ./internal/session/ -run TestNativeEndToEnd
