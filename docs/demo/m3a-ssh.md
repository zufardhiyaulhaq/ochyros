# Demo — M3a: SSH-compat shell

A human runs plain `ssh alice@node-7.acme` (via ProxyCommand) and gets a real shell on
an agent-managed VM — terminated end-to-end at the agent; the proxy only relays ciphertext.

## 1. Build

    make build      # bin/ochyros, bin/ochctl, bin/och

## 2. Control plane + a joined agent (see the M2 demos)

    bin/ochyros auth --trust-domain example.test --web-listen 127.0.0.1:8080
    bin/ochctl tokens add --host                        # prints a join config
    bin/ochyros join --token <...> --host-id node-7 --ca-pin <...> \
        --identity-dir ./node-7-identity                # agent enrolls (X.509 + SSH host cert)

## 3. Run the proxy + the agent's SSH service

    bin/ochyros proxy --client-listen 127.0.0.1:8022    # mTLS tunnel + SSH routing
    bin/ochyros agent --identity-dir ./node-7-identity  # dials the proxy, serves SSH

## 4. Log in (get an SSH user cert) and generate ssh config

    bin/och login --identity-dir ~/.ochyros             # writes id_ed25519 + id_ed25519-cert.pub + ssh_host_ca.pub
    bin/och config ssh --domain acme --proxy 127.0.0.1:8022 --keys-dir ~/.ochyros

## 5. SSH in with the stock client

    ssh <youruser>@node-7.acme          # interactive shell: colors, tab completion, resize
    ssh <youruser>@node-7.acme 'echo hi'   # → hi

## What to notice

- No `sshd` on the agent — it implements the SSH wire protocol in-process.
- The proxy never sees inside the session (SSH is end-to-end client↔agent).
- The agent validates your SSH user cert against the User CA and drops privileges to
  the resolved OS user (when it runs as root).

## In-repo end-to-end (no real ssh binary)

    go test -race ./internal/proxy/ -run SSHEndToEnd
