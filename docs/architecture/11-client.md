# 11 — Client Binary (`och`)

> **Ochyros decision** (see [DECISIONS](../DECISIONS.md)) — the analysis below is generic: One static Go binary. Browser SSO via a localhost callback with
> an encrypted payload. Emits native `kubeconfig` and `ssh_config` so `kubectl`
> and `ssh` work unmodified.

## Commands

```sh
och login --proxy=proxy.example.com          # SSO, obtain certs
och logout
och status                                    # identity, roles, expiry

och ls                                        # list nodes I can reach
och ssh alice@node-7
och ssh --cluster=eu node-7 -- uptime
och scp file.txt node-7:/tmp/

och kube ls
och kube login prod                           # write a kubeconfig entry
och kube credentials --cluster=prod           # exec plugin (internal)

och request create --roles=dba --reason="INC-4471"
och request ls

och sessions ls --user=alice --since=7d
och play <session-id>

och config ssh > ~/.ssh/ochyros.conf           # OpenSSH interop
```

Plus an operator binary, `ochctl`, for the control plane (roles, tokens, locks,
CA rotation). Keep them separate: `och` is for humans accessing things, `ochctl`
is for administering the cluster.

## Login flow

The localhost-callback pattern. The browser relays the certificates but **cannot
read them**.

```
 1. och generates an Ed25519 keypair, in memory   (the identity key to certify)
 2. och generates an ephemeral X25519 keypair, in memory   (to receive the response)
 3. och binds a listener on 127.0.0.1:<random port>
 4. och opens the browser to:
      https://proxy/web/sso
        ?redirect=http://127.0.0.1:<port>/callback
        &seal_key=<base64 X25519 PUBLIC key>    ← public; the response is sealed TO it
        &pubkey=<the Ed25519 public key to certify>
 5. browser → proxy → IdP (OIDC/SAML) → user authenticates (+ WebAuthn)
 6. control plane maps IdP claims → roles, mints a 12h cert         [03]
 7. proxy redirects the browser to the localhost callback, carrying the
    response SEALED to seal_key (NaCl crypto_box_seal / "sealed box")
       ↳ the browser is a genuine courier: sealing needs only the PUBLIC key, so
         the browser never carried anything that can open the response. Only
         och's X25519 private key — which never left the process — unseals it.
 8. och unseals, verifies the cert matches its own Ed25519 public key, writes to disk
 9. och shuts down the listener and prints the identity summary
```

**Why this shape:**

- The private key never leaves the CLI process until it is written to disk
- The browser never sees a usable credential — nor any key that could open one
  (the response is sealed to a public key; only the CLI holds the private half)
- No password ever touches the CLI
- Works with any IdP that speaks OIDC or SAML, with no CLI-side integration

**Details that matter:**

| Concern | Handling |
|---|---|
| Callback listener | Bind `127.0.0.1` only, **never** `0.0.0.0` |
| Port | Random ephemeral. Register the whole `127.0.0.1:*` range as a valid redirect at the IdP, or proxy the redirect through the proxy's own registered URL. |
| CSRF | Include a state nonce; verify it on callback |
| Timeout | 3 minutes, then abort and clean up the listener |
| Headless / SSH-ed in | Print the URL and accept a pasted authorization code (`--no-browser`) |
| Response verification | Confirm the returned cert's public key matches the keypair we generated. Otherwise a malicious proxy could hand you someone else's identity. |

## Key storage

```
~/.ochyros/
  config.yaml                              current proxy, cluster, defaults
  keys/
    acme.example/
      alice                    0600        Ed25519 private key
      alice-x509.pem           0600        the user certificate
      alice-ssh-cert.pub       0644        SSH cert (agentless targets only)
      certs.pem                0644        CA trust bundle
  known_proxies                0644        pinned proxy CA hashes (TOFU + warn on change)
```

Directory `0700`. Refuse to start if permissions are looser — and say why.

**Consider OS keychain integration** (macOS Keychain, `libsecret`, Windows DPAPI)
for the private key in v2. Files on disk are the reason per-session MFA exists.

## kubectl interop

`och kube login prod` writes an ordinary kubeconfig entry using an **exec
credential plugin**:

```yaml
users:
- name: ochyros-prod
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: och
      args: ["kube", "credentials", "--cluster=prod"]
      interactiveMode: IfAvailable
```

The plugin, not embedded credentials, because it can:

- refresh a cert that expired mid-`kubectl` invocation
- prompt for per-session MFA (`interactiveMode` allows a WebAuthn touch)
- fail with an actionable message ("run `och login`") instead of a TLS error

```json
{
  "apiVersion": "client.authentication.k8s.io/v1",
  "kind": "ExecCredential",
  "status": {
    "clientCertificateData": "-----BEGIN CERTIFICATE-----...",
    "clientKeyData": "-----BEGIN PRIVATE KEY-----...",
    "expirationTimestamp": "2026-08-31T02:22:31Z"
  }
}
```

Set `expirationTimestamp` accurately — `kubectl` caches the credential until then.

**Never clobber the user's kubeconfig.** Merge into `$KUBECONFIG` (respecting the
multi-file form), namespace all entries with a `ochyros-` prefix, and never change
`current-context` without `--set-context`.

## ssh interop

```sh
och config ssh >> ~/.ssh/config
```

```
Host *.ochyros.example.com
  ProxyCommand och proxy ssh --cluster=acme %h:%p
  IdentityFile ~/.ochyros/keys/acme/alice
  CertificateFile ~/.ochyros/keys/acme/alice-ssh-cert.pub
  PubkeyAuthentication yes
  IdentitiesOnly yes
```

`och proxy ssh` dials the proxy, does mTLS, and pipes stdin/stdout — that is all
`ProxyCommand` requires. Plain `ssh`, `scp`, `rsync`, `git`, Ansible, VS Code
Remote-SSH, and JetBrains Gateway then work unmodified.

**Prioritize this.** It is the difference between "adopt our tool" and "adopt our
tool and change how you work."

## Terminal handling

For interactive sessions:

```go
oldState, _ := term.MakeRaw(int(os.Stdin.Fd()))
defer term.Restore(int(os.Stdin.Fd()), oldState)   // ← in a defer AND a signal handler
```

| Concern | Handling |
|---|---|
| Raw mode | Required, or the local tty eats Ctrl-C and does its own echo |
| **Restore on exit** | `defer` **and** a SIGINT/SIGTERM handler. A crash that leaves the user's terminal in raw mode is the worst possible first impression. |
| `SIGWINCH` | Trap it, send `window-change` |
| Not a tty (piped) | Skip PTY allocation, request `exec` instead — so `och ssh node-7 -- cat f \| grep x` works |
| Exit code | Propagate the remote exit status as the local one |

## Error messages

The most common failures deserve specific, actionable text:

| Situation | Message |
|---|---|
| Cert expired | `credentials expired 2h ago — run: och login` |
| No matching role | `access denied: no role grants login 'root' on node-7 (labels env=prod). Your roles: developer. Try: och request create --roles=sre` |
| Per-session MFA required | `this target requires MFA — touch your security key` |
| Proxy unreachable | `cannot reach proxy.example.com:443 — check VPN/network` |
| Locked | `access denied: locked — "INC-4471" (expires in 4h)` |

Every one of these should tell the user what to *do*, not just what failed.

## Distribution

- Single static binary, `CGO_ENABLED=0`, no runtime dependencies
- `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64` — Windows parked ([D-89](../DECISIONS.md))
- Homebrew tap, `.deb`/`.rpm`, a plain `curl | tar` tarball, and checksums + signatures
- **Version-skew policy:** client and control plane must interoperate across at
  least one minor version in both directions. State it explicitly; users will not
  upgrade in lockstep.

## Open questions

- Do we ship a TUI for browsing nodes/clusters, or stay strictly CLI?
- Session resumption after a network blip — reconnect to a live PTY, or start fresh?
- Windows: PTY handling via ConPTY is a genuinely different code path. In scope for v1?
