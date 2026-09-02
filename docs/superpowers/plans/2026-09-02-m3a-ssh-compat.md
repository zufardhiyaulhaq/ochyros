# M3a — SSH-Compat Shell + Session Routing Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `ssh alice@node-7.acme` (plain OpenSSH via `ProxyCommand`) give a real shell terminated end-to-end at the agent, and build the proxy session-routing groundwork (a tunnel registry keyed by the agent's verified host identity) that every later session protocol reuses.

**Architecture:** The agent runs an in-process `x/crypto/ssh` server on a relayed tunnel stream (no `sshd`); the proxy authenticates each agent tunnel by its M2 host cert and routes client sessions to the right agent by node id. The user- and host-intermediate CA keys double as SSH CAs; `och login` dual-issues an SSH user cert and the control plane issues each agent an SSH host cert.

**Tech Stack:** Go 1.25; `golang.org/x/crypto/ssh` (already in the depended-on `x/crypto` module) + `github.com/creack/pty` (new); stdlib `os/exec`/`os/user`/`syscall`; existing grpc/protobuf, quic-go, yamux, cobra.

**Spec:** `docs/superpowers/specs/2026-09-02-m3a-ssh-compat-design.md` (read it alongside this plan).

## Global Constraints

- **DO NOT run `git commit`/`git add`/any git command.** Every task ends with a **Checkpoint** (stop for review), not a commit.
- **Module** `github.com/zufardhiyaulhaq/ochyros`, **go 1.25**; **`CGO_ENABLED=0` stays buildable** (no cgo in M3a — NSS/PAM is M3c).
- **New external dep limited to `github.com/creack/pty`.** `golang.org/x/crypto/ssh` is already available via `golang.org/x/crypto` (a direct dep). Run `go mod tidy` after adding creack/pty.
- **Every package has unit tests; `go test -race ./...` stays green; `gofmt -l .` empty; `go vet ./...` clean.** Security-critical packages (`sshsrv`, `ca` SSH issuance) get adversarial tests (wrong-CA / expired cert rejected).
- **Authorization in M3a is cert-valid-only** — the agent accepts any SSH user cert that chains to the SSH User CA and is within validity, and allows the requested login. No per-login RBAC (M4). SSH user certs carry **empty principals**.
- **D-04 holds:** the proxy routes on the client preamble (metadata) and relays ciphertext; it never terminates or reads the SSH session. The registry key is the **verified** SPIFFE host id from the tunnel's client cert, never a client-asserted value.
- **Reuse unchanged:** M1 tunnel transports + race/reconnect, `enroll` identity + `RenewLoop`, the join/renew RPCs (fields added), the two-tier CA, `identity.SpiffeID`/`identity.ParseSpiffeID`, `auth`/`backend`.
- **Telemetry + audit ship in-slice** (`session.start`/`session.end`/`exec`, allow/deny with reason).

---

## File Structure

| File | Responsibility |
|---|---|
| `internal/ca/ssh.go` | `SignSSHUser`/`SignSSHHost` + `SSHUserCAAuthorizedKey`/`SSHHostCAAuthorizedKey` |
| `internal/ca/ssh_test.go` | SSH issuance + adversarial tests |
| `internal/tunnel/tunnel.go` | +`PeerIdentity()` on the `Tunnel` interface + `spiffeFromState` helper |
| `internal/tunnel/quic.go` | `quicTunnel.PeerIdentity` |
| `internal/tunnel/yamux.go` | capture `*tls.Conn` state; `yamuxTunnel.PeerIdentity` |
| `internal/tunnel/peerid_test.go` | PeerIdentity over real host-cert mTLS (quic + yamux) |
| `internal/wire/clienthello.go` | `ClientHello` routing preamble (client→proxy) |
| `internal/wire/clienthello_test.go` | round-trip + bounds tests |
| `internal/proxy/registry.go` | `registry` map[hostID]Tunnel |
| `internal/proxy/proxy.go` | SSH client routing by node (registry lookup) |
| `internal/proxy/run.go` | populate/prune the registry on tunnel accept/close |
| `internal/proxy/registry_test.go` | registry + routing tests |
| `internal/hostid/hostid.go` | `Resolve` + `Start` (PTY + privilege drop + env allowlist) |
| `internal/hostid/hostid_test.go` | resolve + exec + setsize tests |
| `internal/sshsrv/server.go` | `Server`, `Serve`, `PublicKeyCallback` |
| `internal/sshsrv/session.go` | session-channel handling (pty-req/shell/exec/window-change/signal/exit-status/env) |
| `internal/sshsrv/server_test.go` | in-process ssh client ↔ server tests |
| `proto/ochyros/v1/{join,renew}.proto` | `ssh_host_cert` + `ssh_user_ca` fields (+ generated) |
| `internal/join/server.go` | mint the SSH host cert; fill the new fields |
| `internal/auth/renew.go` | fill the new fields on renew |
| `internal/enroll/enroll.go` | persist + load the SSH host cert / SSH User CA |
| `internal/agent/agent.go` | preamble dispatch (`"ssh"` → `sshsrv`) |
| `internal/login/server.go` | dual-issue the SSH user cert into the sealed payload |
| `internal/login/client.go` | write `id_ed25519` / `id_ed25519-cert.pub` / `ssh_host_ca.pub` |
| `cmd/och/proxyssh.go` | `och proxy ssh` |
| `cmd/och/configssh.go` | `och config ssh` |
| `cmd/ochyros/agent.go` | wire the SSH host cert + SSH User CA into the agent |
| `internal/login/integration_ssh_test.go` | in-process end-to-end |
| `docs/demo/m3a-ssh.md` | manual demo with the real `ssh` binary |

---

## Task 1: `internal/ca` — SSH certificate issuance

**Files:** Create `internal/ca/ssh.go`, `internal/ca/ssh_test.go`

**Interfaces:**
- Consumes: the existing unexported `ca.user.key` / `ca.host.key` (`*ecdsa.PrivateKey`), `golang.org/x/crypto/ssh`.
- Produces: `func (ca *CA) SignSSHUser(userKey ssh.PublicKey, keyID string, ttl time.Duration) (*ssh.Certificate, error)`; `func (ca *CA) SignSSHHost(hostKey ssh.PublicKey, hostID string, ttl time.Duration) (*ssh.Certificate, error)`; `func (ca *CA) SSHUserCAAuthorizedKey() ([]byte, error)`; `func (ca *CA) SSHHostCAAuthorizedKey() ([]byte, error)`.

- [ ] **Step 1: Write the failing tests**

```go
// internal/ca/ssh_test.go
package ca

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func openTestCA(t *testing.T) *CA {
	t.Helper()
	c, err := Open(t.TempDir(), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func sshPubOf(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

func TestSignSSHUserValidates(t *testing.T) {
	c := openTestCA(t)
	cert, err := c.SignSSHUser(sshPubOf(t), "spiffe://example.test/user/alice@x", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caAuth, err := c.SSHUserCAAuthorizedKey()
	if err != nil {
		t.Fatal(err)
	}
	caPub, _, _, _, err := ssh.ParseAuthorizedKey(caAuth)
	if err != nil {
		t.Fatal(err)
	}
	checker := &ssh.CertChecker{IsUserAuthority: func(a ssh.PublicKey) bool {
		return bytes.Equal(a.Marshal(), caPub.Marshal())
	}}
	// empty principals ⇒ valid for any login
	if err := checker.CheckCert("anylogin", cert); err != nil {
		t.Fatalf("valid user cert rejected: %v", err)
	}
}

func TestSignSSHHostValidates(t *testing.T) {
	c := openTestCA(t)
	cert, err := c.SignSSHHost(sshPubOf(t), "node-7", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caAuth, _ := c.SSHHostCAAuthorizedKey()
	caPub, _, _, _, _ := ssh.ParseAuthorizedKey(caAuth)
	checker := &ssh.CertChecker{IsHostAuthority: func(a ssh.PublicKey, _ string) bool {
		return bytes.Equal(a.Marshal(), caPub.Marshal())
	}}
	if err := checker.CheckHostKey("node-7:22", nil, cert); err != nil {
		t.Fatalf("valid host cert rejected: %v", err)
	}
}

func TestSSHUserCertWrongCARejected(t *testing.T) {
	c := openTestCA(t)
	cert, _ := c.SignSSHUser(sshPubOf(t), "kid", time.Hour)
	checker := &ssh.CertChecker{IsUserAuthority: func(ssh.PublicKey) bool { return false }}
	if err := checker.CheckCert("x", cert); err == nil {
		t.Fatal("cert from an untrusted CA must be rejected")
	}
}

func TestSSHUserCertExpiredRejected(t *testing.T) {
	c := openTestCA(t)
	signer, err := c.sshUserSigner() // in-package access
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &ssh.Certificate{
		Key: sshPubOf(t), CertType: ssh.UserCert, KeyId: "kid",
		ValidAfter: uint64(now.Add(-2 * time.Hour).Unix()), ValidBefore: uint64(now.Add(-time.Hour).Unix()),
	}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	caAuth, _ := c.SSHUserCAAuthorizedKey()
	caPub, _, _, _, _ := ssh.ParseAuthorizedKey(caAuth)
	checker := &ssh.CertChecker{IsUserAuthority: func(a ssh.PublicKey) bool {
		return bytes.Equal(a.Marshal(), caPub.Marshal())
	}}
	if err := checker.CheckCert("x", cert); err == nil {
		t.Fatal("expired cert must be rejected")
	}
}
```

- [ ] **Step 2: Run to verify they fail**

Run: `go test ./internal/ca/ -run SSH`
Expected: FAIL — `undefined: (*CA).SignSSHUser` etc.

- [ ] **Step 3: Write the implementation**

```go
// internal/ca/ssh.go
package ca

import (
	"crypto/rand"
	"time"

	"golang.org/x/crypto/ssh"
)

// sshUserSigner / sshHostSigner wrap the intermediate ECDSA keys as SSH signers.
func (ca *CA) sshUserSigner() (ssh.Signer, error) { return ssh.NewSignerFromSigner(ca.user.key) }
func (ca *CA) sshHostSigner() (ssh.Signer, error) { return ssh.NewSignerFromSigner(ca.host.key) }

// SSHUserCAAuthorizedKey returns the SSH User CA public key in authorized_keys form.
func (ca *CA) SSHUserCAAuthorizedKey() ([]byte, error) {
	pub, err := ssh.NewPublicKey(ca.user.key.Public())
	if err != nil {
		return nil, err
	}
	return ssh.MarshalAuthorizedKey(pub), nil
}

// SSHHostCAAuthorizedKey returns the SSH Host CA public key in authorized_keys form.
func (ca *CA) SSHHostCAAuthorizedKey() ([]byte, error) {
	pub, err := ssh.NewPublicKey(ca.host.key.Public())
	if err != nil {
		return nil, err
	}
	return ssh.MarshalAuthorizedKey(pub), nil
}

// SignSSHUser certifies userKey as an SSH user cert. Empty principals ⇒ valid for any
// login (M3a; RBAC/principals are M4). keyID carries the Ochyros SPIFFE user id.
func (ca *CA) SignSSHUser(userKey ssh.PublicKey, keyID string, ttl time.Duration) (*ssh.Certificate, error) {
	signer, err := ca.sshUserSigner()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	cert := &ssh.Certificate{
		Key:         userKey,
		Serial:      uint64(now.UnixNano()),
		CertType:    ssh.UserCert,
		KeyId:       keyID,
		ValidAfter:  uint64(now.Add(-5 * time.Minute).Unix()),
		ValidBefore: uint64(now.Add(ttl).Unix()),
		Permissions: ssh.Permissions{Extensions: map[string]string{"permit-pty": ""}},
	}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		return nil, err
	}
	return cert, nil
}

// SignSSHHost certifies hostKey as an SSH host cert with principal hostID.
func (ca *CA) SignSSHHost(hostKey ssh.PublicKey, hostID string, ttl time.Duration) (*ssh.Certificate, error) {
	signer, err := ca.sshHostSigner()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	cert := &ssh.Certificate{
		Key:             hostKey,
		Serial:          uint64(now.UnixNano()),
		CertType:        ssh.HostCert,
		KeyId:           hostID,
		ValidPrincipals: []string{hostID},
		ValidAfter:      uint64(now.Add(-5 * time.Minute).Unix()),
		ValidBefore:     uint64(now.Add(ttl).Unix()),
	}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		return nil, err
	}
	return cert, nil
}
```

- [ ] **Step 4: Run to verify they pass, then tidy**

Run: `go get github.com/creack/pty && go mod tidy && go test -race ./internal/ca/`
Expected: PASS. (`x/crypto/ssh` needs no `go get` — it's in the already-direct `x/crypto`. `creack/pty` is fetched now so it's ready for Task 5; record its resolved version.)

- [ ] **Step 5: Checkpoint**

`gofmt -l internal/ca/`, `go vet ./internal/ca/`, `go build ./...`. Clean. **Stop for review — do not commit.**

---

## Task 2: `internal/tunnel` — `PeerIdentity` + host-cert mTLS

**Files:** Modify `internal/tunnel/tunnel.go`, `internal/tunnel/quic.go`, `internal/tunnel/yamux.go`; Create `internal/tunnel/peerid_test.go`

**Interfaces:**
- Consumes: `identity.SpiffeID`/`identity.ParseSpiffeID`, `crypto/tls` `ConnectionState`.
- Produces: `PeerIdentity() (identity.SpiffeID, bool)` on the `Tunnel` interface (both transports); `func spiffeFromState(cs tls.ConnectionState) (identity.SpiffeID, bool)`.

- [ ] **Step 1: Write the failing test**

```go
// internal/tunnel/peerid_test.go
package tunnel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
)

// hostMTLS builds (serverTLS, clientTLS) where the client presents a host leaf for hostID
// and the server requires+verifies it against the CA root. Uses ca.Open + a minted host leaf.
func hostMTLS(t *testing.T, hostID string) (*tls.Config, *tls.Config, *ca.CA) {
	t.Helper()
	c, err := ca.Open(t.TempDir(), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := mintHostLeaf(t, c, hostID) // helper defined in this file (below)
	cert, err := tls.X509KeyPair(leaf, key)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(c.TrustBundlePEM())
	server := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, NextProtos: []string{"och"}}
	client := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		RootCAs: pool, ServerName: "localhost", NextProtos: []string{"och"}}
	return server, client, c
}

func testPeerIdentity(t *testing.T, tr Transport) {
	// NOTE: quic needs the server leaf to carry a DNS SAN "localhost"; mintHostLeaf adds it.
	srv, cli, _ := hostMTLS(t, "node-7")
	ln, err := tr.Listen("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	accepted := make(chan Tunnel, 1)
	go func() { tn, _ := ln.Accept(ctx); accepted <- tn }()
	ct, err := tr.Dial(ctx, ln.Addr().String(), cli)
	if err != nil {
		t.Fatal(err)
	}
	defer ct.Close()
	// drive a stream so the yamux/tls handshake completes on both sides
	go func() { s, _ := ct.AcceptStream(ctx); if s != nil { s.Close() } }()
	st := <-accepted
	if st == nil {
		t.Fatal("no tunnel accepted")
	}
	defer st.Close()
	if s, err := st.OpenStream(ctx); err == nil {
		s.Close()
	}
	id, ok := st.PeerIdentity()
	if !ok {
		t.Fatal("PeerIdentity not available")
	}
	want := identity.SpiffeID{TrustDomain: "example.test", Kind: "host", ID: "node-7"}
	if id != want {
		t.Fatalf("PeerIdentity = %v, want %v", id, want)
	}
}

func TestPeerIdentityQUIC(t *testing.T)  { testPeerIdentity(t, NewQUIC()) }
func TestPeerIdentityYamux(t *testing.T) { testPeerIdentity(t, NewYamux()) }
```

Add a `mintHostLeaf` helper in the same test file (mints a host leaf via `ca.SignHost` with a `localhost` DNS SAN and an Ed25519 key, returns certChainPEM + keyPEM):

```go
func mintHostLeaf(t *testing.T, c *ca.CA, hostID string) (certPEM, keyPEM []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.SignHost(ca.HostCertRequest{
		PublicKey: pub,
		ID:        identity.SpiffeID{TrustDomain: c.TrustDomain(), Kind: "host", ID: hostID},
		DNSNames:  []string{"localhost"},
	})
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	certPEM = append(append([]byte{}, b.CertPEM...), b.ChainPEM...)
	return certPEM, keyPEM
}
```
(Import `crypto/ed25519`, `crypto/rand`, `crypto/x509`, `encoding/pem` in the test file.)

- [ ] **Step 2: Run to verify it fails**

Run: `go test ./internal/tunnel/ -run PeerIdentity`
Expected: FAIL — `st.PeerIdentity undefined`.

- [ ] **Step 3: Add the interface method + shared helper (`tunnel.go`)**

Add `PeerIdentity() (identity.SpiffeID, bool)` to the `Tunnel` interface, and this helper (new import: `crypto/tls`, already present; add `github.com/zufardhiyaulhaq/ochyros/internal/identity`):

```go
// spiffeFromState extracts the verified peer's SPIFFE id from a TLS handshake state.
func spiffeFromState(cs tls.ConnectionState) (identity.SpiffeID, bool) {
	if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
		return identity.SpiffeID{}, false
	}
	leaf := cs.VerifiedChains[0][0]
	if len(leaf.URIs) != 1 {
		return identity.SpiffeID{}, false
	}
	id, err := identity.ParseSpiffeID(leaf.URIs[0])
	return id, err == nil
}
```

- [ ] **Step 4: Implement `quicTunnel.PeerIdentity` (`quic.go`)**

```go
func (t *quicTunnel) PeerIdentity() (identity.SpiffeID, bool) {
	return spiffeFromState(t.conn.ConnectionState().TLS)
}
```
(Add the `identity` import.)

- [ ] **Step 5: Capture TLS state on the yamux tunnel (`yamux.go`)**

Give `yamuxTunnel` a `state tls.ConnectionState` field. In BOTH `Dial` and `Accept`, after obtaining the `*tls.Conn`, force the handshake and record the state before starting yamux:

```go
type yamuxTunnel struct {
	sess  *yamux.Session
	state tls.ConnectionState
}

func (t *yamuxTunnel) PeerIdentity() (identity.SpiffeID, bool) { return spiffeFromState(t.state) }
```
In `Dial` (client), after `d.DialContext`:
```go
tc2, _ := conn.(*tls.Conn)
if tc2 != nil {
	if err := tc2.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
}
sess, err := yamux.Client(conn, nil)
if err != nil {
	conn.Close()
	return nil, err
}
tn := &yamuxTunnel{sess: sess}
if tc2 != nil {
	tn.state = tc2.ConnectionState()
}
return tn, nil
```
In the listener `Accept` (server), after `l.ln.Accept()`:
```go
tc2, _ := conn.(*tls.Conn)
if tc2 != nil {
	if err := tc2.Handshake(); err != nil {
		conn.Close()
		return nil, err
	}
}
sess, err := yamux.Server(conn, nil)
if err != nil {
	conn.Close()
	return nil, err
}
tn := &yamuxTunnel{sess: sess}
if tc2 != nil {
	tn.state = tc2.ConnectionState()
}
return tn, nil
```
(Add the `identity` import.)

- [ ] **Step 6: Run to verify pass**

Run: `go test -race ./internal/tunnel/`
Expected: PASS (both quic and yamux return `example.test/host/node-7`). All existing tunnel tests still pass (the interface addition is implemented by both concrete types).

- [ ] **Step 7: Checkpoint**

`gofmt -l internal/tunnel/`, `go vet ./internal/tunnel/`, `go build ./...`. Clean. **Stop for review — do not commit.**

---

## Task 3: `internal/wire` — `ClientHello` routing preamble

**Files:** Create `internal/wire/frame.go`, `internal/wire/clienthello.go`, `internal/wire/clienthello_test.go`; Modify `internal/wire/dialrequest.go`

**Interfaces:**
- Consumes: `MaxPreambleBytes` (existing).
- Produces: `type ClientHello struct { Protocol, Node, RequestID string }`; `func WriteClientHello(w io.Writer, h ClientHello) error`; `func ReadClientHello(r io.Reader) (ClientHello, error)`; internal `writeFramed`/`readFramed`.

- [ ] **Step 1: Write the failing test**

```go
// internal/wire/clienthello_test.go
package wire

import (
	"bytes"
	"testing"
)

func TestClientHelloRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	in := ClientHello{Protocol: "ssh", Node: "node-7", RequestID: "01ABC"}
	if err := WriteClientHello(&buf, in); err != nil {
		t.Fatal(err)
	}
	out, err := ReadClientHello(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Fatalf("round-trip: %+v != %+v", out, in)
	}
}

func TestClientHelloOversizeRejected(t *testing.T) {
	// a length prefix claiming more than MaxPreambleBytes must be rejected
	var buf bytes.Buffer
	// uvarint for MaxPreambleBytes+1
	buf.Write([]byte{0x81, 0x80, 0x84, 0x01}) // > 64KiB varint; readFramed must reject on the bound
	if _, err := ReadClientHello(&buf); err == nil {
		t.Fatal("oversize preamble must be rejected")
	}
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `go test ./internal/wire/ -run ClientHello`
Expected: FAIL — `undefined: ClientHello`.

- [ ] **Step 3: Extract shared framing (`frame.go`)**

```go
// internal/wire/frame.go
package wire

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
)

// writeFramed writes a uvarint length prefix followed by body, bounded by MaxPreambleBytes.
func writeFramed(w io.Writer, body []byte) error {
	if len(body) > MaxPreambleBytes {
		return fmt.Errorf("wire: preamble too large (%d bytes)", len(body))
	}
	var lenbuf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(lenbuf[:], uint64(len(body)))
	if _, err := w.Write(lenbuf[:n]); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}

// readFramed reads one uvarint-length-prefixed body, bounded by MaxPreambleBytes.
func readFramed(r io.Reader) ([]byte, error) {
	br, ok := r.(io.ByteReader)
	if !ok {
		b := bufio.NewReader(r)
		br = b
		r = b
	}
	n, err := binary.ReadUvarint(br)
	if err != nil {
		return nil, fmt.Errorf("wire: read length: %w", err)
	}
	if n > MaxPreambleBytes {
		return nil, fmt.Errorf("wire: preamble length %d exceeds max", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, fmt.Errorf("wire: read body: %w", err)
	}
	return body, nil
}
```

- [ ] **Step 4: Refactor `dialrequest.go` to use the shared framing (behavior identical)**

Replace the bodies of `WriteDialRequest` and `ReadDialRequest` so the framing is shared (keep the `MaxPreambleBytes` const and `DialRequest` struct):

```go
func WriteDialRequest(w io.Writer, r DialRequest) error {
	body, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return writeFramed(w, body)
}

func ReadDialRequest(r io.Reader) (DialRequest, error) {
	body, err := readFramed(r)
	if err != nil {
		return DialRequest{}, err
	}
	var dr DialRequest
	if err := json.Unmarshal(body, &dr); err != nil {
		return DialRequest{}, fmt.Errorf("wire: unmarshal: %w", err)
	}
	return dr, nil
}
```
Remove the now-unused imports from `dialrequest.go` (`bufio`, `binary` moved to `frame.go`; keep `encoding/json`, `fmt`, `io`). The existing `dialrequest_test.go` must still pass unchanged.

- [ ] **Step 5: Write `clienthello.go`**

```go
// internal/wire/clienthello.go
package wire

import (
	"encoding/json"
	"fmt"
	"io"
)

// ClientHello is the routing preamble a client (e.g. `och proxy ssh`) writes to the proxy.
// The proxy routes on Node (metadata only — D-04) and never inspects the payload that follows.
type ClientHello struct {
	Protocol  string `json:"protocol"`   // "ssh"
	Node      string `json:"node"`       // agent host id to route to
	RequestID string `json:"request_id"` // ULID; threads logs
}

func WriteClientHello(w io.Writer, h ClientHello) error {
	body, err := json.Marshal(h)
	if err != nil {
		return err
	}
	return writeFramed(w, body)
}

func ReadClientHello(r io.Reader) (ClientHello, error) {
	body, err := readFramed(r)
	if err != nil {
		return ClientHello{}, err
	}
	var h ClientHello
	if err := json.Unmarshal(body, &h); err != nil {
		return ClientHello{}, fmt.Errorf("wire: unmarshal: %w", err)
	}
	return h, nil
}
```

- [ ] **Step 6: Run to verify pass**

Run: `go test -race ./internal/wire/`
Expected: PASS (ClientHello round-trips; oversize rejected; the existing DialRequest tests still pass).

- [ ] **Step 7: Checkpoint**

`gofmt -l internal/wire/`, `go vet ./internal/wire/`, `go build ./...`. Clean. **Stop for review — do not commit.**

---

## Task 4: `internal/proxy` — tunnel registry + SSH routing

**Files:** Create `internal/proxy/registry.go`, `internal/proxy/registry_test.go`; Modify `internal/proxy/proxy.go`, `internal/proxy/run.go`

**Interfaces:**
- Consumes: `tunnel.Tunnel` (+`PeerIdentity`, Task 2), `wire.ClientHello`/`wire.ReadClientHello`/`wire.WriteDialRequest` (Task 3).
- Produces: `type registry` (`newRegistry`, `add`, `get`, `remove`, `count`); `func HandleSSHClient(ctx context.Context, client net.Conn, reg *registry) error`; `func route(reg *registry, hello wire.ClientHello) (tunnel.Tunnel, error)`.

**Design note (M1 back-compat):** `HandleClient` (the M1 fixed-upstream relay) stays for its existing unit test. `acceptTunnels` no longer unconditionally closes the previous tunnel — it registers by verified host id and closes only a **same-host** reconnect. Agents without a verified host cert (M1-style tunnels, `PeerIdentity` false) are not registered and fall back to `current` (so M1 tunnel/reconnect tests are unaffected). Run the full suite in Step 6 and fix any M1 test that assumed single-tunnel auto-close (record a ruling if you change one).

- [ ] **Step 1: Write the failing registry test**

```go
// internal/proxy/registry_test.go
package proxy

import (
	"context"
	"net"
	"testing"

	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"github.com/zufardhiyaulhaq/ochyros/internal/tunnel"
	"github.com/zufardhiyaulhaq/ochyros/internal/wire"
)

// fakeTunnel is a minimal Tunnel for registry/routing tests.
type fakeTunnel struct {
	id     string
	opened chan struct{}
}

func (f *fakeTunnel) OpenStream(context.Context) (net.Conn, error) {
	if f.opened != nil {
		close(f.opened)
	}
	c, _ := net.Pipe()
	return c, nil
}
func (f *fakeTunnel) AcceptStream(context.Context) (net.Conn, error) { return nil, net.ErrClosed }
func (f *fakeTunnel) Close() error                                   { return nil }
func (f *fakeTunnel) PeerIdentity() (identity.SpiffeID, bool) {
	return identity.SpiffeID{TrustDomain: "example.test", Kind: "host", ID: f.id}, true
}

func TestRegistryAddGetRemove(t *testing.T) {
	r := newRegistry()
	a, b := &fakeTunnel{id: "a"}, &fakeTunnel{id: "b"}
	r.add("a", a)
	r.add("b", b)
	if r.count() != 2 {
		t.Fatalf("count=%d", r.count())
	}
	if got, ok := r.get("a"); !ok || got != a {
		t.Fatal("get a failed")
	}
	r.remove("a", a)
	if _, ok := r.get("a"); ok {
		t.Fatal("a should be gone")
	}
	// remove is a no-op if the registered tunnel differs
	r.remove("b", a)
	if _, ok := r.get("b"); !ok {
		t.Fatal("b wrongly removed")
	}
}

func TestRouteUnknownNode(t *testing.T) {
	r := newRegistry()
	if _, err := route(r, wire.ClientHello{Protocol: "ssh", Node: "missing"}); err == nil {
		t.Fatal("unknown node must error")
	}
	r.add("node-7", &fakeTunnel{id: "node-7"})
	if _, err := route(r, wire.ClientHello{Protocol: "ssh", Node: "node-7"}); err != nil {
		t.Fatalf("known node should route: %v", err)
	}
	if _, err := route(r, wire.ClientHello{Protocol: "tcp", Node: "node-7"}); err == nil {
		t.Fatal("unsupported protocol must error")
	}
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `go test ./internal/proxy/ -run 'Registry|Route'`
Expected: FAIL — `undefined: newRegistry` / `route`.

- [ ] **Step 3: Write `registry.go`**

```go
// internal/proxy/registry.go
package proxy

import (
	"context"
	"io"
	"net"
	"sync"

	"github.com/zufardhiyaulhaq/ochyros/internal/tunnel"
	"github.com/zufardhiyaulhaq/ochyros/internal/wire"
)

// registry maps a verified agent host id → its live tunnel.
type registry struct {
	mu sync.RWMutex
	m  map[string]tunnel.Tunnel
}

func newRegistry() *registry { return &registry{m: map[string]tunnel.Tunnel{}} }

// add registers t under id, returning any tunnel it displaced (a same-host reconnect).
func (r *registry) add(id string, t tunnel.Tunnel) (old tunnel.Tunnel) {
	r.mu.Lock()
	defer r.mu.Unlock()
	old = r.m[id]
	r.m[id] = t
	return old
}

func (r *registry) get(id string) (tunnel.Tunnel, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.m[id]
	return t, ok
}

// remove deletes id only if the registered tunnel is still t (never evict a newer one).
func (r *registry) remove(id string, t tunnel.Tunnel) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.m[id] == t {
		delete(r.m, id)
	}
}

func (r *registry) count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.m)
}

// route resolves a ClientHello to a tunnel. M3a serves only "ssh".
func route(reg *registry, hello wire.ClientHello) (tunnel.Tunnel, error) {
	if hello.Protocol != "ssh" {
		return nil, &routeError{"unsupported client protocol " + hello.Protocol}
	}
	t, ok := reg.get(hello.Node)
	if !ok {
		return nil, &routeError{"no agent for node " + hello.Node}
	}
	return t, nil
}

type routeError struct{ msg string }

func (e *routeError) Error() string { return "proxy: " + e.msg }

// HandleSSHClient reads the routing preamble, selects the node's tunnel, opens a stream with
// an "ssh" DialRequest, and pipes bytes both ways. The proxy never inspects the SSH session.
func HandleSSHClient(ctx context.Context, client net.Conn, reg *registry) error {
	defer client.Close()
	hello, err := wire.ReadClientHello(client)
	if err != nil {
		return err
	}
	t, err := route(reg, hello)
	if err != nil {
		return err
	}
	stream, err := t.OpenStream(ctx)
	if err != nil {
		reg.remove(hello.Node, t) // the tunnel is dead; drop it
		return err
	}
	defer stream.Close()
	if err := wire.WriteDialRequest(stream, wire.DialRequest{Protocol: "ssh", RequestID: hello.RequestID}); err != nil {
		return err
	}
	go func() { io.Copy(stream, client); stream.Close() }()
	_, err = io.Copy(client, stream)
	return err
}
```

- [ ] **Step 4: Wire the registry into `run.go`**

Add `reg *registry` to the `Proxy` struct; initialize `reg: newRegistry()` in `Start`. Change `acceptTunnels` to register by verified identity and stop unconditionally closing the previous tunnel:

```go
func (p *Proxy) acceptTunnels(ctx context.Context) {
	for {
		t, err := p.tunnelLn.Accept(ctx)
		if err != nil {
			return
		}
		p.mu.Lock()
		p.current = t // kept for HasTunnel / M1 reconnect helpers
		p.mu.Unlock()
		if id, ok := t.PeerIdentity(); ok {
			if old := p.reg.add(id.ID, t); old != nil && old != t {
				old.Close() // same-host reconnect: retire the stale tunnel
			}
		}
	}
}
```
Change `acceptClients` to serve the SSH routing path:

```go
func (p *Proxy) acceptClients(ctx context.Context) {
	for {
		c, err := p.clientLn.Accept()
		if err != nil {
			return
		}
		go func() {
			if p.metrics != nil {
				p.metrics.StreamsOpen.Inc()
				defer p.metrics.StreamsOpen.Dec()
			}
			HandleSSHClient(ctx, c, p.reg)
		}()
	}
}
```
(Keep `HandleClient`, `HasTunnel`, `DropTunnel`, `Close` as they are; `Close` should also close registry tunnels — after closing `current`, iterate a snapshot of `p.reg.m` and `Close()` each. Add a `func (r *registry) closeAll()` that closes every tunnel under the lock and clears the map, and call it in `Proxy.Close`.)

Add to `registry.go`:
```go
func (r *registry) closeAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, t := range r.m {
		t.Close()
		delete(r.m, id)
	}
}
```

- [ ] **Step 5: Run the routing + registry tests**

Run: `go test -race ./internal/proxy/ -run 'Registry|Route'`
Expected: PASS.

- [ ] **Step 6: Run the FULL proxy + tunnel + agent suite (catch M1 churn)**

Run: `go test -race ./internal/proxy/ ./internal/tunnel/ ./internal/agent/ ./cmd/ochyros/`
Expected: PASS. If an M1 test assumed connecting a second tunnel auto-closes the first, update it to the registry model and note the change in your report (it is expected M3a routing churn, not a defect).

- [ ] **Step 7: Checkpoint**

`gofmt -l internal/proxy/`, `go vet ./internal/proxy/`, `go build ./...`. Clean. **Stop for review — do not commit.**

---

## Task 5: `internal/hostid` — host-user resolution + PTY + privilege drop

**Files:** Create `internal/hostid/hostid.go`, `internal/hostid/hostid_test.go`

**Interfaces:**
- Consumes: `github.com/creack/pty` (added in Task 1), stdlib `os/user`/`os/exec`/`syscall`.
- Produces: `type User struct { Login string; Uid, Gid uint32; Home, Shell string; Groups []uint32; Source string }`; `type SessionSpec struct { Command []string; PTY bool; Term string; Cols, Rows uint16; SessionID string; Env map[string]string }`; `func Resolve(login string) (*User, error)`; `func Start(u *User, s SessionSpec, allowEnv []string, out io.Writer) (ptmx *os.File, wait func() (int, error), setsize func(cols, rows uint16) error, err error)`.

**Note:** `out` is an optional recording seam (`io.MultiWriter` target for M6). Pass `nil` in M3a. `Start` always allocates a PTY (merges stdout/stderr); non-PTY `exec` with separate stderr is a later refinement. Shell resolution defaults to `/bin/bash` then `/bin/sh` (reading the real shell from the directory is M3c).

- [ ] **Step 1: Write the failing tests**

```go
// internal/hostid/hostid_test.go
package hostid

import (
	"os/user"
	"strings"
	"testing"
)

func TestResolveCurrentUser(t *testing.T) {
	cu, err := user.Current()
	if err != nil {
		t.Skip("no current user")
	}
	u, err := Resolve(cu.Username)
	if err != nil {
		t.Fatal(err)
	}
	if u.Login != cu.Username || u.Home == "" {
		t.Fatalf("bad resolve: %+v", u)
	}
}

func TestResolveAbsentErrors(t *testing.T) {
	if _, err := Resolve("nope_no_such_user_zzz"); err == nil {
		t.Fatal("absent user must error (require mode)")
	}
}

func TestStartExecEchoExitZero(t *testing.T) {
	cu, _ := user.Current()
	u, err := Resolve(cu.Username)
	if err != nil {
		t.Fatal(err)
	}
	ptmx, wait, _, err := Start(u, SessionSpec{Command: []string{"echo hi"}, PTY: true, Term: "xterm", Cols: 80, Rows: 24}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ptmx.Close()
	// drain the PTY master until it errors (EIO once the child exits + closes the slave)
	var out []byte
	buf := make([]byte, 4096)
	for {
		n, err := ptmx.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			break
		}
	}
	code, _ := wait()
	if code != 0 {
		t.Fatalf("exit=%d", code)
	}
	if !strings.Contains(string(out), "hi") {
		t.Fatalf("output=%q", out)
	}
}
```

- [ ] **Step 2: Run to verify they fail**

Run: `go test ./internal/hostid/`
Expected: FAIL — `undefined: Resolve`.

- [ ] **Step 3: Write the implementation**

```go
// internal/hostid/hostid.go
package hostid

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"

	"github.com/creack/pty"
)

type User struct {
	Login       string
	Uid, Gid    uint32
	Home, Shell string
	Groups      []uint32
	Source      string // "files" in M3a (NSS-directory is M3c)
}

type SessionSpec struct {
	Command   []string // empty ⇒ interactive login shell
	PTY       bool
	Term      string
	Cols, Rows uint16
	SessionID string
	Env       map[string]string // client-requested; allowlisted in Start
}

// Resolve looks up an OS user via NSS (os/user). require mode: an absent user is an error.
func Resolve(login string) (*User, error) {
	u, err := user.Lookup(login)
	if err != nil {
		return nil, fmt.Errorf("hostid: user %q not found (require mode): %w", login, err)
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return nil, err
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return nil, err
	}
	var groups []uint32
	if gidStrs, err := u.GroupIds(); err == nil {
		for _, g := range gidStrs {
			if v, err := strconv.ParseUint(g, 10, 32); err == nil {
				groups = append(groups, uint32(v))
			}
		}
	}
	return &User{
		Login: u.Username, Uid: uint32(uid), Gid: uint32(gid),
		Home: u.HomeDir, Shell: defaultShell(), Groups: groups, Source: "files",
	}, nil
}

func defaultShell() string {
	for _, s := range []string{"/bin/bash", "/bin/sh"} {
		if _, err := os.Stat(s); err == nil {
			return s
		}
	}
	return "/bin/sh"
}

// Start launches the session command as u, on a PTY, dropping privileges when the agent
// runs as root. out (optional) receives a copy of the PTY output — an io.Writer seam for
// M6 recording; pass nil in M3a. Returns the PTY master, a wait func (exit status), and a
// resize func.
func Start(u *User, s SessionSpec, allowEnv []string, out io.Writer) (*os.File, func() (int, error), func(cols, rows uint16) error, error) {
	var cmd *exec.Cmd
	if len(s.Command) == 0 {
		cmd = exec.Command(u.Shell, "-l")
	} else {
		cmd = exec.Command("/bin/sh", "-c", strings.Join(s.Command, " "))
	}
	cmd.Dir = u.Home
	cmd.Env = buildEnv(u, s, allowEnv)
	cmd.SysProcAttr = credentialAttr(u) // Credential only; pty.Start adds Setsid+Setctty

	f, err := pty.Start(cmd)
	if err != nil {
		return nil, nil, nil, err
	}
	if s.Cols > 0 || s.Rows > 0 {
		_ = pty.Setsize(f, &pty.Winsize{Rows: s.Rows, Cols: s.Cols})
	}
	wait := func() (int, error) { return exitCode(cmd.Wait()), nil }
	setsize := func(cols, rows uint16) error { return pty.Setsize(f, &pty.Winsize{Rows: rows, Cols: cols}) }
	_ = out // used by M6 (the caller tees; kept in the signature as the recording seam)
	return f, wait, setsize, nil
}

// credentialAttr drops to u when the agent runs as root and u is not root; otherwise nil
// (dev mode: run as the current user). pty.Start adds Setsid+Setctty.
func credentialAttr(u *User) *syscall.SysProcAttr {
	if os.Geteuid() == 0 && u.Uid != 0 {
		return &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: u.Uid, Gid: u.Gid, Groups: u.Groups}}
	}
	return nil
}

func buildEnv(u *User, s SessionSpec, allowEnv []string) []string {
	env := []string{
		"HOME=" + u.Home, "SHELL=" + u.Shell, "USER=" + u.Login, "LOGNAME=" + u.Login,
		"PATH=/usr/local/bin:/usr/bin:/bin",
	}
	if s.Term != "" {
		env = append(env, "TERM="+s.Term)
	}
	if s.SessionID != "" {
		env = append(env, "OCHYROS_SESSION_ID="+s.SessionID)
	}
	allow := map[string]bool{}
	for _, k := range allowEnv {
		allow[k] = true
	}
	for k, v := range s.Env {
		if allow[k] {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}
```

- [ ] **Step 4: Run to verify they pass**

Run: `go test -race ./internal/hostid/`
Expected: PASS (resolve current user; absent user errors; `echo hi` exits 0 with "hi" in the PTY output).

- [ ] **Step 5: Checkpoint**

`gofmt -l internal/hostid/`, `go vet ./internal/hostid/`, `go build ./...` (CGO_ENABLED=0 still builds — no cgo). Clean. **Stop for review — do not commit.**

---

## Task 6: `internal/sshsrv` — the agent SSH server + session core

**Files:** Create `internal/sshsrv/server.go`, `internal/sshsrv/session.go`, `internal/sshsrv/server_test.go`

**Interfaces:**
- Consumes: `golang.org/x/crypto/ssh`, `internal/hostid` (`Resolve`, `Start`, `User`, `SessionSpec`).
- Produces: `type Config struct { UserCA ssh.PublicKey; HostSigner ssh.Signer; AllowEnv []string; NodeID string }`; `func New(cfg Config) *Server`; `func (s *Server) Serve(stream net.Conn, sessionID string) error`.

- [ ] **Step 1: Write the failing tests**

```go
// internal/sshsrv/server_test.go
package sshsrv

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os/user"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
)

func testCA(t *testing.T) *ca.CA {
	t.Helper()
	c, err := ca.Open(t.TempDir(), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func userCAPub(t *testing.T, c *ca.CA) ssh.PublicKey {
	t.Helper()
	b, _ := c.SSHUserCAAuthorizedKey()
	pub, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func hostSigner(t *testing.T, c *ca.CA) ssh.Signer {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	cert, err := c.SignSSHHost(sshPub, "node-7", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := ssh.NewSignerFromKey(priv)
	cs, err := ssh.NewCertSigner(cert, raw)
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

// userCertSigner returns an ssh.Signer presenting a user cert signed by c's SSH User CA.
func userCertSigner(t *testing.T, c *ca.CA) ssh.Signer {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	cert, err := c.SignSSHUser(sshPub, "spiffe://example.test/user/tester", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := ssh.NewSignerFromKey(priv)
	cs, err := ssh.NewCertSigner(cert, raw)
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

// dialServer runs the server on one end of a pipe and returns a connected ssh client.
func dialServer(t *testing.T, srv *Server, auth ssh.AuthMethod, login string) (*ssh.Client, error) {
	t.Helper()
	c1, c2 := net.Pipe()
	go srv.Serve(c2, "sess-1")
	cfg := &ssh.ClientConfig{
		User: login, Auth: []ssh.AuthMethod{auth},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	}
	conn, chans, reqs, err := ssh.NewClientConn(c1, "node-7", cfg)
	if err != nil {
		return nil, err
	}
	return ssh.NewClient(conn, chans, reqs), nil
}

func newTestServer(t *testing.T, c *ca.CA, allowEnv []string) *Server {
	return New(Config{UserCA: userCAPub(t, c), HostSigner: hostSigner(t, c), AllowEnv: allowEnv, NodeID: "node-7"})
}

func TestExecEchoExitZero(t *testing.T) {
	c := testCA(t)
	cu, _ := user.Current() // login must resolve on this host (require mode)
	cl, err := dialServer(t, newTestServer(t, c, nil), ssh.PublicKeys(userCertSigner(t, c)), cu.Username)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer cl.Close()
	sess, _ := cl.NewSession()
	defer sess.Close()
	out, err := sess.Output("echo hi")
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if !strings.Contains(string(out), "hi") {
		t.Fatalf("output=%q", out)
	}
}

func TestNonCertKeyRejected(t *testing.T) {
	c := testCA(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	raw, _ := ssh.NewSignerFromKey(priv) // a bare key, not a cert
	cu, _ := user.Current()
	if _, err := dialServer(t, newTestServer(t, c, nil), ssh.PublicKeys(raw), cu.Username); err == nil {
		t.Fatal("a non-certificate key must be rejected")
	}
}

func TestWrongCACertRejected(t *testing.T) {
	c := testCA(t)
	other := testCA(t) // a different CA
	cu, _ := user.Current()
	if _, err := dialServer(t, newTestServer(t, c, nil), ssh.PublicKeys(userCertSigner(t, other)), cu.Username); err == nil {
		t.Fatal("a cert from an untrusted CA must be rejected")
	}
}

func TestNonSessionChannelRejected(t *testing.T) {
	c := testCA(t)
	cu, _ := user.Current()
	cl, err := dialServer(t, newTestServer(t, c, nil), ssh.PublicKeys(userCertSigner(t, c)), cu.Username)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if _, _, err := cl.OpenChannel("direct-tcpip", nil); err == nil {
		t.Fatal("non-session channel must be rejected")
	}
}

func TestEnvAllowlist(t *testing.T) {
	c := testCA(t)
	cu, _ := user.Current()
	cl, err := dialServer(t, newTestServer(t, c, []string{"LANG"}), ssh.PublicKeys(userCertSigner(t, c)), cu.Username)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	sess, _ := cl.NewSession()
	defer sess.Close()
	_ = sess.Setenv("FOO", "bar") // not in the allowlist → must be dropped
	out, _ := sess.Output("echo x${FOO}x")
	if strings.Contains(string(out), "xbarx") {
		t.Fatalf("disallowed env leaked: %q", out)
	}
}
```

- [ ] **Step 2: Run to verify they fail**

Run: `go test ./internal/sshsrv/`
Expected: FAIL — `undefined: New` / `Server`.

- [ ] **Step 3: Write `server.go`**

```go
// internal/sshsrv/server.go
package sshsrv

import (
	"bytes"
	"fmt"
	"log/slog"
	"net"

	"golang.org/x/crypto/ssh"
)

type Config struct {
	UserCA     ssh.PublicKey // SSH User CA public key (validates client certs)
	HostSigner ssh.Signer    // the agent's SSH host cert signer
	AllowEnv   []string      // env vars a client may set
	NodeID     string        // this agent's host id (audit)
}

type Server struct{ cfg Config }

func New(cfg Config) *Server { return &Server{cfg: cfg} }

func (s *Server) serverConfig() *ssh.ServerConfig {
	checker := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			return bytes.Equal(auth.Marshal(), s.cfg.UserCA.Marshal())
		},
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			cert, ok := key.(*ssh.Certificate)
			if !ok || cert.CertType != ssh.UserCert {
				slog.Warn("audit auth", "result", "denied", "reason", "not a user certificate", "login", conn.User())
				return nil, fmt.Errorf("only SSH user certificates are accepted")
			}
			// checker.Authenticate enforces IsUserAuthority (the cert is signed by the TRUSTED
			// User CA) AND CheckCert (principals/validity/signature). CheckCert alone does NOT
			// check the authority in x/crypto/ssh v0.55.0 — using it alone is an auth bypass.
			if _, err := checker.Authenticate(conn, key); err != nil {
				slog.Warn("audit auth", "result", "denied", "reason", err.Error(), "login", conn.User())
				return nil, err
			}
			slog.Info("audit auth", "result", "ok", "login", conn.User(), "ochyros_user", cert.KeyId)
			return &ssh.Permissions{Extensions: map[string]string{"ochyros-user": cert.KeyId}}, nil
		},
	}
	cfg.AddHostKey(s.cfg.HostSigner)
	return cfg
}

// Serve runs the SSH server on one relayed tunnel stream. sessionID threads audit events.
func (s *Server) Serve(stream net.Conn, sessionID string) error {
	conn, chans, reqs, err := ssh.NewServerConn(stream, s.serverConfig())
	if err != nil {
		return err
	}
	defer conn.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "only session channels are supported")
			continue
		}
		go s.serveSession(conn, nc, sessionID)
	}
	return nil
}
```

- [ ] **Step 4: Write `session.go`**

```go
// internal/sshsrv/session.go
package sshsrv

import (
	"io"
	"log/slog"
	"os"

	"golang.org/x/crypto/ssh"

	"github.com/zufardhiyaulhaq/ochyros/internal/hostid"
)

type ptyReqMsg struct {
	Term                   string
	Cols, Rows, Wpx, Hpx   uint32
	Modes                  string
}
type winChMsg struct{ Cols, Rows, Wpx, Hpx uint32 }
type execMsg struct{ Command string }
type envMsg struct{ Key, Value string }
type exitMsg struct{ Status uint32 }

func sendExit(ch ssh.Channel, code int) {
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(exitMsg{Status: uint32(code)}))
}

func (s *Server) serveSession(conn *ssh.ServerConn, nc ssh.NewChannel, sessionID string) {
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	defer ch.Close()

	login := conn.User()
	u, err := hostid.Resolve(login)
	if err != nil {
		io.WriteString(ch.Stderr(), "access denied: "+err.Error()+"\r\n")
		slog.Warn("audit session", "result", "denied", "login", login, "reason", err.Error())
		sendExit(ch, 1)
		return
	}

	spec := hostid.SessionSpec{SessionID: sessionID, Env: map[string]string{}}
	var (
		setsize func(cols, rows uint16) error
		started bool
		done    = make(chan int, 1)
	)

	start := func() {
		if os.Geteuid() != 0 {
			slog.Warn("sshsrv: agent not root; running as current user (dev mode)", "requested_login", u.Login)
		}
		slog.Info("audit session.start", "session_id", sessionID, "login", u.Login, "uid", u.Uid, "node", s.cfg.NodeID, "pty", spec.PTY)
		ptmx, wait, ss, err := hostid.Start(u, spec, s.cfg.AllowEnv, nil)
		if err != nil {
			io.WriteString(ch.Stderr(), "failed to start session: "+err.Error()+"\r\n")
			done <- 1
			return
		}
		setsize = ss
		started = true
		go func() { _, _ = io.Copy(ptmx, ch) }()                 // stdin
		go func() { _, _ = io.Copy(ch, ptmx) }()                 // stdout (M6: MultiWriter w/ recorder)
		go func() { code, _ := wait(); ptmx.Close(); done <- code }()
	}

	for {
		select {
		case req, ok := <-reqs:
			if !ok {
				reqs = nil
				continue
			}
			switch req.Type {
			case "pty-req":
				var p ptyReqMsg
				if ssh.Unmarshal(req.Payload, &p) == nil {
					spec.PTY = true
					spec.Term = p.Term
					spec.Cols = uint16(p.Cols)
					spec.Rows = uint16(p.Rows)
				}
				req.Reply(true, nil)
			case "env":
				var e envMsg
				if ssh.Unmarshal(req.Payload, &e) == nil {
					spec.Env[e.Key] = e.Value // allowlist enforced in hostid.Start
				}
				req.Reply(true, nil)
			case "shell":
				req.Reply(true, nil)
				start()
			case "exec":
				var e execMsg
				_ = ssh.Unmarshal(req.Payload, &e)
				spec.Command = []string{e.Command}
				slog.Info("audit exec", "session_id", sessionID, "login", login, "command", e.Command)
				req.Reply(true, nil)
				start()
			case "window-change":
				var w winChMsg
				if ssh.Unmarshal(req.Payload, &w) == nil {
					if started && setsize != nil {
						_ = setsize(uint16(w.Cols), uint16(w.Rows))
					} else {
						spec.Cols = uint16(w.Cols)
						spec.Rows = uint16(w.Rows)
					}
				}
				req.Reply(false, nil)
			default:
				// "signal" and others: interactive Ctrl-C reaches the shell via the PTY
				// line discipline, so out-of-band signal forwarding is deferred (M3+).
				req.Reply(false, nil)
			}
		case code := <-done:
			sendExit(ch, code)
			slog.Info("audit session.end", "session_id", sessionID, "exit_status", code)
			return
		}
	}
}
```

- [ ] **Step 5: Run to verify they pass**

Run: `go test -race ./internal/sshsrv/`
Expected: PASS — exec echo → "hi" + exit 0; non-cert key rejected; wrong-CA cert rejected; non-session channel rejected; disallowed env dropped.

- [ ] **Step 6: Checkpoint**

`gofmt -l internal/sshsrv/`, `go vet ./internal/sshsrv/`, `go build ./...`. Clean. **Stop for review — do not commit.**

---

## Task 7: proto fields + control-plane SSH-cert issuance (join/renew)

Split from the spec's build-order step 7 (server side) for a cleaner review surface; Task 8 is the agent side.

**Files:** Modify `proto/ochyros/v1/join.proto`, `proto/ochyros/v1/renew.proto` (+ regenerate `internal/api/ochyros/v1/*.pb.go`), `internal/join/server.go`, `internal/auth/renew.go`; Test `internal/join/server_test.go` (extend or add)

**Interfaces:**
- Consumes: `ca.SignSSHHost`, `ca.SSHUserCAAuthorizedKey` (Task 1); `golang.org/x/crypto/ssh`.
- Produces: `JoinResponse`/`RenewResponse` gain `bytes ssh_host_cert = 4;` and `bytes ssh_user_ca = 5;` (Go fields `SshHostCert`, `SshUserCa`), filled by the join/renew servers.

- [ ] **Step 1: Edit the proto**

`proto/ochyros/v1/join.proto` — change `JoinResponse`:
```proto
message JoinResponse { bytes cert_pem = 1; bytes chain_pem = 2; bytes ca_bundle_pem = 3; bytes ssh_host_cert = 4; bytes ssh_user_ca = 5; }
```
`proto/ochyros/v1/renew.proto` — change `RenewResponse`:
```proto
message RenewResponse { bytes cert_pem = 1; bytes chain_pem = 2; bytes ca_bundle_pem = 3; bytes ssh_host_cert = 4; bytes ssh_user_ca = 5; }
```

- [ ] **Step 2: Regenerate (pin the plugin to the go.mod version to avoid drift)**

Run:
```bash
go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.12
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.5.1
make proto
```
Expected: only `internal/api/ochyros/v1/join.pb.go` and `renew.pb.go` change (new `SshHostCert`/`SshUserCa` fields + getters). The `*_grpc.pb.go` files are unchanged (no service/method change). If `git diff --stat` shows other generated files churning, your plugin version differs from go.mod — reinstall at the pinned versions and regenerate.

- [ ] **Step 3: Write the failing test**

```go
// internal/join/server_test.go  (add this test; keep existing tests)
func TestJoinIssuesSSHHostCert(t *testing.T) {
	// Reuse the package's existing helpers to stand up a backend + CA + a valid token,
	// then call Join and assert the SSH fields validate. (Mirror the existing Join happy-path
	// test's setup; the only new assertions are on resp.SshHostCert / resp.SshUserCa.)
	env := newJoinTestEnv(t)                 // existing helper in this test file
	resp := env.join(t, "node-7")            // existing helper returning *apiv1.JoinResponse
	if len(resp.SshHostCert) == 0 || len(resp.SshUserCa) == 0 {
		t.Fatal("join must return ssh_host_cert and ssh_user_ca")
	}
	hostPub, _, _, _, err := ssh.ParseAuthorizedKey(resp.SshHostCert)
	if err != nil {
		t.Fatalf("ssh_host_cert not an authorized key: %v", err)
	}
	cert, ok := hostPub.(*ssh.Certificate)
	if !ok || cert.CertType != ssh.HostCert {
		t.Fatal("ssh_host_cert is not a host certificate")
	}
	caAuth, _ := env.ca.SSHHostCAAuthorizedKey()
	caPub, _, _, _, _ := ssh.ParseAuthorizedKey(caAuth)
	checker := &ssh.CertChecker{IsHostAuthority: func(a ssh.PublicKey, _ string) bool {
		return bytes.Equal(a.Marshal(), caPub.Marshal())
	}}
	if err := checker.CheckHostKey("node-7:22", nil, cert); err != nil {
		t.Fatalf("ssh host cert does not chain to the SSH Host CA: %v", err)
	}
}
```
(If the existing test file lacks `newJoinTestEnv`/`env.join` helpers, adapt to whatever the existing Join test uses to build a request and call the server — the point is: call `Join` for host id `node-7` and assert on `resp.SshHostCert`/`resp.SshUserCa`. Add imports `bytes`, `golang.org/x/crypto/ssh`.)

- [ ] **Step 4: Run to verify it fails**

Run: `go test ./internal/join/ -run SSHHostCert`
Expected: FAIL — `resp.SshHostCert` empty (server not yet filling it).

- [ ] **Step 5: Fill the fields in the join server**

In `internal/join/server.go` `Join`, after the successful `SignHost` and before returning, mint the SSH host cert over the CSR's public key and fill the new fields:
```go
	// SSH host cert over the same key the X.509 host cert certified (csr.PublicKey).
	sshHostPub, err := ssh.NewPublicKey(csr.PublicKey)
	if err != nil {
		log.Printf("join method=token host_id=%q result=error reason=ssh_pub", req.HostId)
		return nil, status.Error(codes.Internal, "issuance failed")
	}
	sshCert, err := s.ca.SignSSHHost(sshHostPub, req.HostId, 24*time.Hour)
	if err != nil {
		log.Printf("join method=token host_id=%q result=error reason=ssh_sign", req.HostId)
		return nil, status.Error(codes.Internal, "issuance failed")
	}
	sshUserCA, err := s.ca.SSHUserCAAuthorizedKey()
	if err != nil {
		return nil, status.Error(codes.Internal, "issuance failed")
	}
	return &apiv1.JoinResponse{
		CertPem: bundle.CertPEM, ChainPem: bundle.ChainPEM, CaBundlePem: s.ca.TrustBundlePEM(),
		SshHostCert: ssh.MarshalAuthorizedKey(sshCert), SshUserCa: sshUserCA,
	}, nil
```
(Add imports `time` and `golang.org/x/crypto/ssh`. Keep the existing `gen.Reset` call before this return.)

- [ ] **Step 6: Fill the fields in the renew server**

In `internal/auth/renew.go` `renewSvc.Renew`, after the successful `SignHost` for `next` generation, mint the SSH host cert over `csr.PublicKey` and fill `SshHostCert`/`SshUserCa` on the `RenewResponse` exactly as in Step 5 (host id = `sid.ID` from the caller's SPIFFE id; TTL 24h). Add the same imports.

```go
	sshHostPub, err := ssh.NewPublicKey(csr.PublicKey)
	if err != nil {
		return nil, status.Error(codes.Internal, "renew failed")
	}
	sshCert, err := r.ca.SignSSHHost(sshHostPub, sid.ID, 24*time.Hour)
	if err != nil {
		return nil, status.Error(codes.Internal, "renew failed")
	}
	sshUserCA, err := r.ca.SSHUserCAAuthorizedKey()
	if err != nil {
		return nil, status.Error(codes.Internal, "renew failed")
	}
	// ... include SshHostCert: ssh.MarshalAuthorizedKey(sshCert), SshUserCa: sshUserCA on the response.
```
(Match the field names to `renewSvc`'s actual CA field — it is `r.ca` per `auth.New`. If the local variable differs, use it.)

- [ ] **Step 7: Run to verify pass**

Run: `go test -race ./internal/join/ ./internal/auth/`
Expected: PASS (join + renew return a valid SSH host cert; existing tests still green).

- [ ] **Step 8: Checkpoint**

`gofmt -l internal/join/ internal/auth/`, `go vet ./...`, `go build ./...`. Clean. **Stop for review — do not commit.**

---

## Task 8: agent — persist/load SSH creds + dispatch `ssh` streams

**Files:** Modify `internal/enroll/enroll.go`, `internal/agent/agent.go`, `internal/agent/run.go`; Create `internal/agent/ssh_test.go`

**Interfaces:**
- Consumes: `enroll.Identity` (+SSH fields), `sshsrv.Server`/`sshsrv.New`/`sshsrv.Config` (Task 6), `apiv1.JoinResponse`/`RenewResponse` (+SSH fields, Task 7), `golang.org/x/crypto/ssh`.
- Produces: `enroll.Identity` gains `SSHHostCert, SSHUserCA []byte`; `enroll.WriteIdentity`/`LoadIdentity` handle `ssh_host_cert.pub`/`ssh_user_ca.pub`; `agent.Config` gains `SSH *sshsrv.Server`; `handle` dispatches `Protocol=="ssh"` to it. `func enroll.SSHHostSigner(id *Identity) (ssh.Signer, error)` and `func enroll.SSHUserCA(id *Identity) (ssh.PublicKey, error)`.

- [ ] **Step 1: Write the failing test (agent dispatch)**

```go
// internal/agent/ssh_test.go
package agent

import (
	"bufio"
	"net"
	"testing"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/wire"
)

// a stub SSH handler that records it was invoked
type stubSSH struct{ got chan string }

func (s *stubSSH) Serve(stream net.Conn, sessionID string) error {
	s.got <- sessionID
	stream.Close()
	return nil
}

func TestHandleDispatchesSSH(t *testing.T) {
	stub := &stubSSH{got: make(chan string, 1)}
	c1, c2 := net.Pipe()
	go handle(c2, Config{SSH: stub}) // Config.SSH is an interface the stub satisfies
	// write an "ssh" preamble; handle must route to the SSH handler, not net.Dial
	go func() {
		wire.WriteDialRequest(c1, wire.DialRequest{Protocol: "ssh", RequestID: "req-1"})
	}()
	select {
	case sid := <-stub.got:
		if sid != "req-1" {
			t.Fatalf("sessionID=%q", sid)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ssh stream not dispatched to the SSH handler")
	}
	_ = bufio.NewReader(c1)
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `go test ./internal/agent/ -run DispatchesSSH`
Expected: FAIL — `Config` has no `SSH` field.

- [ ] **Step 3: Add the SSH handler seam to the agent (`agent.go`)**

Define a small interface (so the agent package need not import `sshsrv` directly — the cmd wires the concrete server) and dispatch on `Protocol`:
```go
// SSHHandler serves the SSH wire protocol on a relayed stream. *sshsrv.Server satisfies it.
type SSHHandler interface {
	Serve(stream net.Conn, sessionID string) error
}

type Config struct {
	Allowlist []string     // exact host:port targets for tcp dials (SSRF guard)
	SSH       SSHHandler   // optional; when set, Protocol=="ssh" streams go here
}
```
In `handle`, after reading the preamble, branch on `req.Protocol` BEFORE the allowlist/dial logic:
```go
	if req.Protocol == "ssh" {
		if cfg.SSH == nil {
			slog.Warn("agent: ssh stream but no SSH handler configured")
			return
		}
		if err := cfg.SSH.Serve(stream, req.RequestID); err != nil {
			slog.Warn("agent: ssh session ended", "err", err, "request_id", req.RequestID)
		}
		return
	}
	// existing tcp path (allowlist + net.Dial) unchanged below
```
(Note: the SSH server reads the raw stream, not the buffered `br`; since the preamble is length-prefixed and read via `wire.ReadDialRequest(br)`, ensure `br` has not buffered session bytes. `ReadDialRequest` uses the buffered reader — pass `br` to the SSH handler by wrapping, OR read the preamble directly from `stream` without a `bufio` layer for the ssh path. Simplest: give the SSH handler a reader that yields `br`'s buffered bytes first. Implement a tiny `type multiConn struct{ io.Reader; net.Conn }` that reads from `io.MultiReader(br, stream)` and writes/closes via `stream`, and pass that to `cfg.SSH.Serve`. Include this helper.)

Add the helper:
```go
// prefixConn presents br's buffered-then-stream bytes for reads while delegating
// writes/close/addrs/deadlines to the underlying stream.
type prefixConn struct {
	r io.Reader
	net.Conn
}

func (c prefixConn) Read(p []byte) (int, error) { return c.r.Read(p) }
```
and construct `sc := prefixConn{r: io.MultiReader(br, stream), Conn: stream}` and pass `sc` to `cfg.SSH.Serve`. (Add `io` import if missing.)

- [ ] **Step 4: Run to verify the dispatch test passes**

Run: `go test -race ./internal/agent/ -run DispatchesSSH`
Expected: PASS.

- [ ] **Step 5: Persist/load SSH creds in `enroll`**

Extend `enroll.Identity`:
```go
type Identity struct {
	CertPEM, KeyPEM, CABundlePEM []byte
	SSHHostCert, SSHUserCA       []byte
	TLS                          tls.Certificate
}
```
In `WriteIdentity`, after writing `ca.crt`, write the two SSH files when non-empty:
```go
	if len(sshHostCert) > 0 {
		if err := os.WriteFile(filepath.Join(dir, "ssh_host_cert.pub"), sshHostCert, 0o644); err != nil {
			return err
		}
	}
	if len(sshUserCA) > 0 {
		if err := os.WriteFile(filepath.Join(dir, "ssh_user_ca.pub"), sshUserCA, 0o644); err != nil {
			return err
		}
	}
```
Change `WriteIdentity`'s signature to `WriteIdentity(dir string, certPEM, keyPEM, caPEM, sshHostCert, sshUserCA []byte) error` and update ALL callers (`EnsureIdentity`, `ReplaceIdentity`, and the M2d `login` caller in Task 9) to pass the SSH bytes (`nil` where absent — e.g. the login user identity has no SSH host cert). In `LoadIdentity`, read the two files if present (ignore `os.IsNotExist`) and set them on the returned `Identity`. In `EnsureIdentity`, pass `resp.SshHostCert`/`resp.SshUserCa` from the Join response. In `RenewOnce`, pass `resp.SshHostCert`/`resp.SshUserCa` from the Renew response into `ReplaceIdentity` (extend its signature the same way).

Add the SSH signer/CA accessors:
```go
// SSHHostSigner builds the agent's SSH host cert signer from its Ed25519 host key + host cert.
func SSHHostSigner(id *Identity) (ssh.Signer, error) {
	signer, err := ssh.ParsePrivateKey(id.KeyPEM) // Ed25519 PKCS8 → ssh.Signer
	if err != nil {
		return nil, err
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(id.SSHHostCert)
	if err != nil {
		return nil, err
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		return nil, fmt.Errorf("enroll: ssh_host_cert is not a certificate")
	}
	return ssh.NewCertSigner(cert, signer)
}

// SSHUserCA parses the distributed SSH User CA public key.
func SSHUserCA(id *Identity) (ssh.PublicKey, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey(id.SSHUserCA)
	return pub, err
}
```
(Add `golang.org/x/crypto/ssh` import to enroll.go.)

- [ ] **Step 6: A round-trip test for the enroll SSH accessors**

```go
// internal/enroll/ssh_test.go
package enroll

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"golang.org/x/crypto/ssh"
)

func TestSSHHostSignerAndUserCA(t *testing.T) {
	c, _ := ca.Open(t.TempDir(), "example.test")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	hostCert, _ := c.SignSSHHost(sshPub, "node-7", time.Hour)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	userCA, _ := c.SSHUserCAAuthorizedKey()
	id := &Identity{KeyPEM: keyPEM, SSHHostCert: ssh.MarshalAuthorizedKey(hostCert), SSHUserCA: userCA}

	if _, err := SSHHostSigner(id); err != nil {
		t.Fatalf("SSHHostSigner: %v", err)
	}
	if _, err := SSHUserCA(id); err != nil {
		t.Fatalf("SSHUserCA: %v", err)
	}
}
```

- [ ] **Step 7: Run the enroll + agent tests, then the full build**

Run: `go test -race ./internal/enroll/ ./internal/agent/ && go build ./...`
Expected: PASS + build clean. (Fix any caller of `WriteIdentity`/`ReplaceIdentity` whose arity you changed — grep for them: `grep -rn 'WriteIdentity\|ReplaceIdentity' internal cmd`.)

- [ ] **Step 8: Checkpoint**

`gofmt -l internal/enroll/ internal/agent/`, `go vet ./...`. Clean. **Stop for review — do not commit.**

---

## Task 9: `internal/login` — dual-issue the SSH user cert

**Files:** Modify `internal/login/server.go`, `internal/login/client.go`; Test `internal/login/client_test.go` (extend)

**Interfaces:**
- Consumes: `ca.SignSSHUser`, `ca.SSHHostCAAuthorizedKey` (Task 1); `golang.org/x/crypto/ssh`.
- Produces: `sealedPayload` gains `SSHCert []byte` (marshaled SSH user cert) + `SSHHostCA []byte`; `RunLogin` writes `id_ed25519`, `id_ed25519-cert.pub`, `ssh_host_ca.pub` into `IdentityDir`.

- [ ] **Step 1: Extend `sealedPayload` and mint the SSH user cert (`server.go`)**

Add fields to `sealedPayload`:
```go
type sealedPayload struct {
	CertPEM     []byte `json:"cert_pem"`
	ChainPEM    []byte `json:"chain_pem"`
	CABundlePEM []byte `json:"ca_bundle_pem"`
	SSHCert     []byte `json:"ssh_cert"`     // marshaled SSH user cert (authorized_keys line)
	SSHHostCA   []byte `json:"ssh_host_ca"`  // SSH Host CA authorized key (for known_hosts)
}
```
In `callbackHandler`, after `s.ca.SignUser(...)` succeeds, mint the SSH user cert over the SAME login key and fetch the SSH Host CA:
```go
	sshUserPub, err := ssh.NewPublicKey(ed25519.PublicKey(sess.cliPubKey))
	if err != nil {
		fail("issue_failed")
		return
	}
	sshCert, err := s.ca.SignSSHUser(sshUserPub, id.String(), 12*time.Hour)
	if err != nil {
		fail("issue_failed")
		return
	}
	sshHostCA, err := s.ca.SSHHostCAAuthorizedKey()
	if err != nil {
		fail("server_error")
		return
	}
```
Include them in the marshaled payload: `SSHCert: ssh.MarshalAuthorizedKey(sshCert), SSHHostCA: sshHostCA`. (Add imports `golang.org/x/crypto/ssh`; `crypto/ed25519` and `time` are already used in the package.)

- [ ] **Step 2: Write the SSH files in `RunLogin` (`client.go`)**

After `enroll.ReplaceIdentity(...)` succeeds (now called with `nil, nil` for the SSH host fields per Task 8's signature change), write the SSH user credential files:
```go
	// OpenSSH-format private key for `ssh -i` / IdentityFile
	blk, err := ssh.MarshalPrivateKey(idPriv, "ochyros")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(cfg.IdentityDir, "id_ed25519"), pem.EncodeToMemory(blk), 0o600); err != nil {
		return nil, err
	}
	if len(pl.SSHCert) > 0 {
		if err := os.WriteFile(filepath.Join(cfg.IdentityDir, "id_ed25519-cert.pub"), pl.SSHCert, 0o644); err != nil {
			return nil, err
		}
	}
	if len(pl.SSHHostCA) > 0 {
		if err := os.WriteFile(filepath.Join(cfg.IdentityDir, "ssh_host_ca.pub"), pl.SSHHostCA, 0o644); err != nil {
			return nil, err
		}
	}
```
(Add `golang.org/x/crypto/ssh` import; `os`, `path/filepath`, `encoding/pem` are already imported.)

- [ ] **Step 3: Extend the client test**

In `client_test.go`, in `TestRunLoginPersistsIdentity`, after the existing assertions add:
```go
	for _, f := range []string{"id_ed25519", "id_ed25519-cert.pub", "ssh_host_ca.pub"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("missing %s: %v", f, err)
		}
	}
	// the SSH user cert must validate against the SSH User CA
	certBytes, _ := os.ReadFile(filepath.Join(dir, "id_ed25519-cert.pub"))
	pub, _, _, _, err := ssh.ParseAuthorizedKey(certBytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert, ok := pub.(*ssh.Certificate); !ok || cert.CertType != ssh.UserCert {
		t.Fatal("id_ed25519-cert.pub is not an SSH user certificate")
	}
```
(The test already has a `caObj := testCA(t)`; add `golang.org/x/crypto/ssh` import.)

- [ ] **Step 4: Run + build**

Run: `go test -race ./internal/login/ && go build ./...`
Expected: PASS + build clean. Grep for any other `WriteIdentity`/`ReplaceIdentity` caller to confirm the Task-8 arity change is fully propagated.

- [ ] **Step 5: Checkpoint**

`gofmt -l internal/login/`, `go vet ./internal/login/`. Clean. **Stop for review — do not commit.**

---

## Task 10: `cmd/och` — `proxy ssh` + `config ssh`

**Files:** Create `cmd/och/proxyssh.go`, `cmd/och/configssh.go`; Modify `cmd/och/main.go` (register); Test `cmd/och/configssh_test.go`

**Interfaces:**
- Consumes: `wire.ClientHello`/`wire.WriteClientHello` (Task 3).
- Produces: `och proxy ssh --node --proxy`; `och config ssh --proxy --domain --keys-dir --out`; helper `func sshConfigBlock(proxyAddr, domain, keysDir string) string`.

- [ ] **Step 1: Write the failing config test**

```go
// cmd/och/configssh_test.go
package main

import "testing"

func TestSSHConfigBlock(t *testing.T) {
	b := sshConfigBlock("127.0.0.1:8022", "acme", "/home/alice/.ochyros")
	for _, want := range []string{
		"# BEGIN ochyros", "# END ochyros",
		"Host *.acme",
		"ProxyCommand och proxy ssh --node %h --proxy 127.0.0.1:8022",
		"IdentityFile /home/alice/.ochyros/id_ed25519",
		"CertificateFile /home/alice/.ochyros/id_ed25519-cert.pub",
	} {
		if !contains(b, want) {
			t.Fatalf("config block missing %q\n%s", want, b)
		}
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `go test ./cmd/och/ -run SSHConfigBlock`
Expected: FAIL — `undefined: sshConfigBlock`.

- [ ] **Step 3: Write `configssh.go`**

```go
// cmd/och/configssh.go
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
)

func sshConfigBlock(proxyAddr, domain, keysDir string) string {
	return fmt.Sprintf(`# BEGIN ochyros
Host *.%s
  ProxyCommand och proxy ssh --node %%h --proxy %s
  IdentityFile %s/id_ed25519
  CertificateFile %s/id_ed25519-cert.pub
  PubkeyAuthentication yes
# END ochyros
`, domain, proxyAddr, keysDir, keysDir)
}

func newConfigCmd() *cobra.Command {
	c := &cobra.Command{Use: "config", Short: "Generate client config"}
	var proxyAddr, domain, keysDir, out, knownHosts string
	ssh := &cobra.Command{Use: "ssh", Short: "Emit an OpenSSH config + known_hosts CA line", RunE: func(cmd *cobra.Command, _ []string) error {
		block := sshConfigBlock(proxyAddr, domain, keysDir)
		if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
			return err
		}
		if err := appendManaged(out, block); err != nil {
			return err
		}
		// known_hosts @cert-authority line trusts any agent host cert
		caPub, err := os.ReadFile(filepath.Join(keysDir, "ssh_host_ca.pub"))
		if err != nil {
			return fmt.Errorf("read ssh_host_ca.pub (run `och login` first): %w", err)
		}
		line := fmt.Sprintf("@cert-authority *.%s %s", domain, string(caPub))
		if err := appendManaged(knownHosts, "# BEGIN ochyros\n"+line+"# END ochyros\n"); err != nil {
			return err
		}
		fmt.Printf("wrote %s and %s\n", out, knownHosts)
		return nil
	}}
	home, _ := os.UserHomeDir()
	ssh.Flags().StringVar(&proxyAddr, "proxy", "127.0.0.1:8022", "proxy ssh client listener")
	ssh.Flags().StringVar(&domain, "domain", "acme", "host domain suffix")
	ssh.Flags().StringVar(&keysDir, "keys-dir", filepath.Join(home, ".ochyros"), "where och login wrote the SSH key/cert")
	ssh.Flags().StringVar(&out, "out", filepath.Join(home, ".ssh", "config"), "OpenSSH config file")
	ssh.Flags().StringVar(&knownHosts, "known-hosts", filepath.Join(home, ".ssh", "known_hosts"), "OpenSSH known_hosts file")
	c.AddCommand(ssh)
	return c
}

// appendManaged replaces an existing "# BEGIN ochyros" … "# END ochyros" block in path
// (or appends one), leaving other content intact — idempotent.
func appendManaged(path, block string) error {
	existing, _ := os.ReadFile(path)
	out := stripManaged(string(existing)) + block
	return os.WriteFile(path, []byte(out), 0o600)
}

func stripManaged(s string) string {
	const begin, end = "# BEGIN ochyros", "# END ochyros"
	i := indexOf(s, begin)
	if i < 0 {
		return s
	}
	j := indexOf(s, end)
	if j < 0 || j < i {
		return s
	}
	return s[:i] + s[j+len(end)+1:]
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
```

- [ ] **Step 4: Write `proxyssh.go`**

```go
// cmd/och/proxyssh.go
package main

import (
	"io"
	"net"
	"os"

	"github.com/oklog/ulid/v2"
	"github.com/spf13/cobra"
	"github.com/zufardhiyaulhaq/ochyros/internal/wire"
)

func newProxyCmd() *cobra.Command {
	c := &cobra.Command{Use: "proxy", Short: "Client-side proxy shims (for ProxyCommand)"}
	var proxyAddr, node string
	ssh := &cobra.Command{Use: "ssh", Short: "Relay an SSH connection to a node through the proxy", RunE: func(cmd *cobra.Command, _ []string) error {
		conn, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			return err
		}
		defer conn.Close()
		if err := wire.WriteClientHello(conn, wire.ClientHello{Protocol: "ssh", Node: node, RequestID: ulid.Make().String()}); err != nil {
			return err
		}
		errc := make(chan error, 2)
		go func() { _, err := io.Copy(conn, os.Stdin); errc <- err }()
		go func() { _, err := io.Copy(os.Stdout, conn); errc <- err }()
		<-errc
		return nil
	}}
	ssh.Flags().StringVar(&proxyAddr, "proxy", "127.0.0.1:8022", "proxy ssh client listener")
	ssh.Flags().StringVar(&node, "node", "", "target node (agent host id)")
	ssh.MarkFlagRequired("node")
	c.AddCommand(ssh)
	return c
}
```

- [ ] **Step 5: Register in `main.go`**

In `cmd/och/main.go`, add `newProxyCmd()` and `newConfigCmd()` to `root.AddCommand(...)` alongside `newLoginCmd()`.

- [ ] **Step 6: Run + build**

Run: `go test -race ./cmd/och/ && go build -o /dev/null ./cmd/och`
Expected: PASS + builds (do NOT `go build ./cmd/och` from the repo root — that drops a stray `./och` binary; use `-o /dev/null` or `make build`).

- [ ] **Step 7: Checkpoint**

`gofmt -l cmd/och/`, `go vet ./cmd/och/`. Clean. **Stop for review — do not commit.**

---

## Task 11: `cmd/ochyros` — agent SSH + tunnel host-cert mTLS wiring

**Files:** Modify `cmd/ochyros/agent.go`, `cmd/ochyros/proxy.go`

**Interfaces:**
- Consumes: `enroll.EnsureIdentity`/`SSHHostSigner`/`SSHUserCA` (Task 8), `sshsrv.New`/`sshsrv.Config` (Task 6), `agent.Config.SSH`/`agent.Options` (Task 8), `identity.ParseSpiffeID`.
- Produces: the running agent presents its host cert on the tunnel and serves SSH; the proxy tunnel listener requires host-cert mTLS.

**Design note:** this is the demo/deployment wiring (single control-plane host). The in-process integration test in Task 12 builds TLS configs directly and does not depend on these flags.

- [ ] **Step 1: Agent — build the SSH server + present the host cert (`cmd/ochyros/agent.go`)**

After `enroll.EnsureIdentity` returns `id`, build the SSH server and the tunnel client TLS from the identity:
```go
	hostSigner, err := enroll.SSHHostSigner(id)
	if err != nil {
		return fmt.Errorf("agent: ssh host signer: %w", err)
	}
	userCA, err := enroll.SSHUserCA(id)
	if err != nil {
		return fmt.Errorf("agent: ssh user CA: %w", err)
	}
	// this agent's host id from its cert SPIFFE SAN
	leaf, _ := x509.ParseCertificate(id.TLS.Certificate[0])
	sid, _ := identity.ParseSpiffeID(leaf.URIs[0])
	sshSrv := sshsrv.New(sshsrv.Config{
		UserCA: userCA, HostSigner: hostSigner,
		AllowEnv: []string{"LANG", "LC_ALL", "TERM"}, NodeID: sid.ID,
	})
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(id.CABundlePEM)
	tunnelTLS := &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{id.TLS},
		RootCAs: pool, ServerName: "localhost", NextProtos: []string{"och"},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
```
Pass `SSH: sshSrv` on the agent `Options`/`Config` (thread it through `agent.Options` → `agent.Serve`'s `Config`) and use `tunnelTLS` as the tunnel dial TLS. (Add imports `crypto/tls`, `crypto/x509`, `fmt`, `internal/identity`, `internal/sshsrv`, `internal/enroll`.)

Thread `SSH` through `agent.Options` (add `SSH agent.SSHHandler` to `Options` in `internal/agent/run.go` and pass it into the `Config{...}` built in `Run`/`RunSupervised`).

- [ ] **Step 2: Proxy — require host-cert mTLS on the tunnel listener (`cmd/ochyros/proxy.go`)**

Load the proxy's server cert + the Host CA root and build a mTLS tunnel-listener config:
```go
	serverCert, err := tls.LoadX509KeyPair(serverCertPath, serverKeyPath)
	if err != nil {
		return err
	}
	caPEM, err := os.ReadFile(caCertPath)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	tunnelTLS := &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
		NextProtos: []string{"och"}, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
```
Pass `tunnelTLS` as `proxy.Options.TLS`. Add flags `--server-cert`/`--server-key`/`--ca-cert` (defaults `./bootstrap/server.crt`, `./bootstrap/server.key`, `./bootstrap/ca.crt`) and a `--client-listen` default `127.0.0.1:8022`. (Add imports `crypto/tls`, `crypto/x509`, `os`.)

- [ ] **Step 3: Build**

Run: `go build ./... && make build`
Expected: builds (bin/ochyros, bin/ochctl, bin/och). No stray root binaries.

- [ ] **Step 4: Checkpoint**

`gofmt -l cmd/ochyros/`, `go vet ./...`. Clean. **Stop for review — do not commit.**

---

## Task 12: end-to-end integration test + demo doc

**Files:** Create `internal/proxy/e2e_ssh_test.go` (package `proxy_test`), `docs/demo/m3a-ssh.md`

**Interfaces:** Consumes everything above. No new production code.

- [ ] **Step 1: Write the in-process end-to-end test**

```go
// internal/proxy/e2e_ssh_test.go
package proxy_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/zufardhiyaulhaq/ochyros/internal/agent"
	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"github.com/zufardhiyaulhaq/ochyros/internal/proxy"
	"github.com/zufardhiyaulhaq/ochyros/internal/sshsrv"
	"github.com/zufardhiyaulhaq/ochyros/internal/tunnel"
	"github.com/zufardhiyaulhaq/ochyros/internal/wire"
)

func TestSSHEndToEnd(t *testing.T) {
	c, err := ca.Open(t.TempDir(), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	const nodeID = "node-7"

	// --- agent host identity (X.509 host leaf + SSH host cert) ---
	hpub, hpriv, _ := ed25519.GenerateKey(rand.Reader)
	hb, _ := c.SignHost(ca.HostCertRequest{PublicKey: hpub,
		ID: identity.SpiffeID{TrustDomain: "example.test", Kind: "host", ID: nodeID}, DNSNames: []string{"localhost"}})
	hkeyDER, _ := x509.MarshalPKCS8PrivateKey(hpriv)
	hkeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: hkeyDER})
	agentCert, _ := tls.X509KeyPair(append(append([]byte{}, hb.CertPEM...), hb.ChainPEM...), hkeyPEM)
	sshHostPub, _ := ssh.NewPublicKey(hpub)
	sshHostCert, _ := c.SignSSHHost(sshHostPub, nodeID, time.Hour)
	rawHost, _ := ssh.NewSignerFromKey(hpriv)
	hostSigner, _ := ssh.NewCertSigner(sshHostCert, rawHost)
	userCAAuth, _ := c.SSHUserCAAuthorizedKey()
	userCA, _, _, _, _ := ssh.ParseAuthorizedKey(userCAAuth)

	// --- proxy (host-cert mTLS tunnel listener) ---
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(c.TrustBundlePEM())
	// proxy server identity = another host leaf with DNS SAN localhost
	ppub, ppriv, _ := ed25519.GenerateKey(rand.Reader)
	pb, _ := c.SignHost(ca.HostCertRequest{PublicKey: ppub,
		ID: identity.SpiffeID{TrustDomain: "example.test", Kind: "host", ID: "proxy-0"}, DNSNames: []string{"localhost"}})
	pkeyDER, _ := x509.MarshalPKCS8PrivateKey(ppriv)
	proxyCert, _ := tls.X509KeyPair(append(append([]byte{}, pb.CertPEM...), pb.ChainPEM...),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkeyDER}))
	proxyTLS := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{proxyCert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, NextProtos: []string{"och"}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	px, err := proxy.Start(ctx, proxy.Options{Transport: tunnel.NewYamux(),
		TunnelAddr: "127.0.0.1:0", ClientAddr: "127.0.0.1:0", TLS: proxyTLS})
	if err != nil {
		t.Fatal(err)
	}
	defer px.Close()

	// --- agent dials the proxy with its host cert and serves SSH ---
	agentTLS := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{agentCert},
		RootCAs: pool, ServerName: "localhost", NextProtos: []string{"och"}}
	tn, err := tunnel.NewYamux().Dial(ctx, px.TunnelAddr(), agentTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	srv := sshsrv.New(sshsrv.Config{UserCA: userCA, HostSigner: hostSigner, AllowEnv: nil, NodeID: nodeID})
	go agent.Serve(ctx, tn, agent.Config{SSH: srv})

	// wait until the proxy registered the agent by its host id
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ok := px.Lookup(nodeID); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("agent never registered")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// --- an ssh client via the proxy client listener ---
	upub, upriv, _ := ed25519.GenerateKey(rand.Reader)
	uSSHPub, _ := ssh.NewPublicKey(upub)
	uCert, _ := c.SignSSHUser(uSSHPub, "spiffe://example.test/user/tester", time.Hour)
	rawUser, _ := ssh.NewSignerFromKey(upriv)
	userSigner, _ := ssh.NewCertSigner(uCert, rawUser)

	clientConn, err := netDial(t, px.ClientAddr())
	if err != nil {
		t.Fatal(err)
	}
	if err := wire.WriteClientHello(clientConn, wire.ClientHello{Protocol: "ssh", Node: nodeID, RequestID: "r1"}); err != nil {
		t.Fatal(err)
	}
	cu := currentUsername(t)
	sc, chans, reqs, err := ssh.NewClientConn(clientConn, nodeID, &ssh.ClientConfig{
		User: cu, Auth: []ssh.AuthMethod{ssh.PublicKeys(userSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("ssh handshake through proxy: %v", err)
	}
	cl := ssh.NewClient(sc, chans, reqs)
	defer cl.Close()
	sess, _ := cl.NewSession()
	defer sess.Close()
	out, err := sess.Output("echo hi")
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if !strings.Contains(string(out), "hi") {
		t.Fatalf("output=%q", out)
	}
}
```
Add small helpers `netDial` (a `net.Dial("tcp", addr)`) and `currentUsername` (from `os/user`) in the test file, and add a `func (p *Proxy) Lookup(id string) (tunnel.Tunnel, bool)` accessor to `internal/proxy/run.go` that returns `p.reg.get(id)` (exported for the test).

- [ ] **Step 2: Run the end-to-end test**

Run: `go test -race ./internal/proxy/ -run SSHEndToEnd`
Expected: PASS — an SSH client, routed through the proxy by node id, gets a shell on the agent and `echo hi` returns "hi". If it is flaky (network timing), run it a few times and report honestly; do not mask a real failure.

- [ ] **Step 3: Write the demo doc**

Create `docs/demo/m3a-ssh.md`:

```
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
```

- [ ] **Step 4: Final full verification**

Run: `go test -race ./... && gofmt -l . && go vet ./... && make build`
Expected: all PASS; gofmt empty; vet clean; three binaries built; no stray root binaries.

- [ ] **Step 5: Checkpoint**

**Stop for review — do not commit.** M3a is complete: SSH-compat shell + session routing, end-to-end.

---

## Notes for the executor

- **NO COMMIT.** Every checkpoint is stop-for-review, not a `git commit`.
- **Dep:** only `github.com/creack/pty` is added (Task 1); `x/crypto/ssh` is already available. Record creack/pty's resolved version at the Task-1 checkpoint.
- **Proto regen (Task 7):** install the plugins at the versions matching go.mod (`protoc-gen-go@v1.36.12`) so only the two message files change; if other generated files churn, the plugin version is wrong.
- **`WriteIdentity`/`ReplaceIdentity` arity change (Task 8)** ripples to every caller (`EnsureIdentity`, `RenewOnce`, and the `login` client) — grep and update all in the same task.
- **Stray binaries:** never `go build ./cmd/<x>` from the repo root; use `go build -o /dev/null ./cmd/<x>` or `make build` (writes to `bin/`, git-ignored).
- **Root-only behavior:** privilege-drop setuid only happens when the agent runs as root; tests run as the current user (dev mode) and assert functional behavior, not the setuid itself.
- **M1 routing churn (Task 4):** `acceptTunnels` no longer auto-closes the previous tunnel; if an M1 test assumed that, update it and note the ruling.
