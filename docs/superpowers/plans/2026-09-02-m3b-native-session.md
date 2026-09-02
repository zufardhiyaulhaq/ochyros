# M3b — Native Session Protocol + `och ssh` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `och ssh alice@node-7` opens a real interactive shell over an end-to-end mTLS 1.3 channel terminated at the agent (the possession proof), relayed by the proxy which never reads it — the default M3 session protocol.

**Architecture:** A new `internal/session` package: a tag+length frame codec carrying control/stdin/stdout inside one client↔agent mTLS channel. The agent terminates the client mTLS (X.509 user cert vs the User CA) and runs the session via M3a's unchanged `hostid` PTY core; the client (`och ssh`) verifies the agent's host cert (SPIFFE id == node), streams the terminal, and forwards resize. The proxy routes `Protocol:"session"` to the node's agent as a dumb relay.

**Tech Stack:** Go 1.25; stdlib `crypto/tls`/`encoding/json`/`encoding/binary`; `golang.org/x/term` (new, pure-Go); reused `internal/hostid` (creack/pty), `internal/enroll`, `internal/proxy`, `internal/wire`, `spf13/cobra`.

**Spec:** `docs/superpowers/specs/2026-09-02-m3b-native-session-design.md` (read it alongside this plan).

## Global Constraints

- **DO NOT run `git commit`/`git add`/any git command.** Every task ends with a **Checkpoint** (stop for review), not a commit.
- **Module** `github.com/zufardhiyaulhaq/ochyros`, **go 1.25**; **`CGO_ENABLED=0` stays buildable** (x/term is pure-Go; no cgo in M3b).
- **New external dep limited to `golang.org/x/term`.** Run `go get golang.org/x/term@latest && go mod tidy`.
- **Every package has unit tests; `go test -race ./...` stays green; `gofmt -l .` empty; `go vet ./...` clean.** Security-critical (`session` mTLS + node verification) gets adversarial tests (wrong-CA client cert rejected; wrong agent SPIFFE id rejected).
- **Authorization is cert-valid-only** — the agent accepts any X.509 user cert that chains to the User CA and runs the requested login; no per-login RBAC (M4).
- **D-04 holds:** the proxy routes on the `ClientHello` metadata and relays ciphertext; it never terminates or reads the native session. The agent terminates the client mTLS.
- **PTY-always for M3b** (both interactive shells and `command` run over a PTY; tag-2 merged; tag-3 stderr reserved/deferred). Reuse `hostid.Start` unchanged.
- **Reuse unchanged:** `internal/hostid` (`Resolve`/`Start`/setsize), the proxy registry + `PeerIdentity` routing + `prefixConn`, `enroll.LoadIdentity`/`Identity`, the CA root, `wire.ClientHello`/`DialRequest`. SSH-compat mode (M3a) is untouched and coexists.
- **Telemetry + audit ship in-slice** (native-session metrics + `session.start`/`session.end`/`exec`/allow-deny).

---

## File Structure

| File | Responsibility |
|---|---|
| `internal/session/frame.go` | frame codec (`WriteFrame`/`ReadFrame`, tags, `MaxFrame`, `frameWriter`) |
| `internal/session/control.go` | `Control`/`StartMsg`/`ResizeMsg`/`SignalMsg`/`ExitMsg` + `writeControl`/`parseControl` |
| `internal/session/frame_test.go` | codec + concurrency tests |
| `internal/session/server.go` | `Serve` — agent half (mTLS terminate + hostid + frame pump) |
| `internal/session/server_test.go` | server+client in-process tests (socketpair + test CA) |
| `internal/session/client.go` | `RunSession` + `TerminalControl` + `ClientConfig` |
| `internal/session/client_test.go` | client↔server tests with a fake terminal |
| `internal/telemetry/telemetry.go` | +3 native-session metrics |
| `internal/proxy/registry.go` | `route` accepts `"session"`; routed handler uses `hello.Protocol` |
| `internal/agent/agent.go` | `SessionHandler` iface + `Config.Session` + dispatch `Protocol=="session"` |
| `internal/agent/run.go` | `Options.Session` threaded into `Run`/`RunSupervised` |
| `cmd/och/ssh.go` | `och ssh [user@]node [command]` + x/term terminal control |
| `cmd/och/main.go` | register `newSSHCmd()` |
| `cmd/ochyros/agent.go` | build the session server TLS + thread into `Options.Session` |
| `internal/session/integration_test.go` | in-process end-to-end (enrolled agent → proxy → RunSession) |
| `docs/demo/m3b-och-ssh.md` | manual demo |

---

## Task 1: `internal/session` — frame codec + control messages

**Files:** Create `internal/session/frame.go`, `internal/session/control.go`, `internal/session/frame_test.go`

**Interfaces:**
- Produces: `const TagControl/TagStdin/TagStdout/TagStderr uint8`; `const MaxFrame`; `type Frame struct{ Tag uint8; Payload []byte }`; `func WriteFrame(w io.Writer, tag uint8, payload []byte) error`; `func ReadFrame(r io.Reader) (Frame, error)`; `type frameWriter` (`newFrameWriter`, `write`); `type Control/StartMsg/ResizeMsg/SignalMsg/ExitMsg`; `func writeControl(*frameWriter, Control) error`; `func parseControl([]byte) (Control, error)`.

- [ ] **Step 1: Write the failing tests**

```go
// internal/session/frame_test.go
package session

import (
	"bytes"
	"io"
	"sync"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, TagStdout, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	f, err := ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if f.Tag != TagStdout || string(f.Payload) != "hello" {
		t.Fatalf("got tag=%d payload=%q", f.Tag, f.Payload)
	}
}

func TestReadFrameOversizeRejected(t *testing.T) {
	// header claiming MaxFrame+1 bytes
	hdr := []byte{TagStdin, 0, 0x10, 0, 0x01} // 0x00100001 = 1<<20 + 1
	if _, err := ReadFrame(bytes.NewReader(hdr)); err == nil {
		t.Fatal("oversize frame length must be rejected")
	}
}

func TestFrameWriterSerializes(t *testing.T) {
	// N goroutines writing concurrently must produce only whole, well-formed frames.
	pr, pw := io.Pipe()
	fw := newFrameWriter(pw)
	const n = 50
	go func() {
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); _ = fw.write(TagStdout, bytes.Repeat([]byte("x"), 1000)) }()
		}
		wg.Wait()
		pw.Close()
	}()
	count := 0
	for {
		f, err := ReadFrame(pr)
		if err != nil {
			break
		}
		if f.Tag != TagStdout || len(f.Payload) != 1000 {
			t.Fatalf("interleaved/corrupt frame: tag=%d len=%d", f.Tag, len(f.Payload))
		}
		count++
	}
	if count != n {
		t.Fatalf("got %d frames, want %d", count, n)
	}
}

func TestControlRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	fw := newFrameWriter(&buf)
	in := Control{Type: "start", Start: &StartMsg{Login: "alice", PTY: true, Term: "xterm", Cols: 80, Rows: 24}}
	if err := writeControl(fw, in); err != nil {
		t.Fatal(err)
	}
	f, _ := ReadFrame(&buf)
	if f.Tag != TagControl {
		t.Fatalf("tag=%d", f.Tag)
	}
	out, err := parseControl(f.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if out.Type != "start" || out.Start == nil || out.Start.Login != "alice" || !out.Start.PTY {
		t.Fatalf("got %+v", out)
	}
}
```

- [ ] **Step 2: Run to verify they fail**

Run: `go test ./internal/session/`
Expected: FAIL — `undefined: WriteFrame` etc.

- [ ] **Step 3: Write `frame.go`**

```go
// internal/session/frame.go
package session

import (
	"encoding/binary"
	"fmt"
	"io"
	"sync"
)

const (
	TagControl uint8 = 0
	TagStdin   uint8 = 1
	TagStdout  uint8 = 2
	TagStderr  uint8 = 3
)

// MaxFrame bounds one frame's payload so a peer cannot make us allocate arbitrarily.
const MaxFrame = 1 << 20 // 1 MiB

type Frame struct {
	Tag     uint8
	Payload []byte
}

// WriteFrame writes [tag:1][len:uint32 BE][payload].
func WriteFrame(w io.Writer, tag uint8, payload []byte) error {
	if len(payload) > MaxFrame {
		return fmt.Errorf("session: frame too large (%d bytes)", len(payload))
	}
	var hdr [5]byte
	hdr[0] = tag
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// ReadFrame reads one frame, rejecting a length prefix above MaxFrame.
func ReadFrame(r io.Reader) (Frame, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, err
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n > MaxFrame {
		return Frame{}, fmt.Errorf("session: frame length %d exceeds max", n)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return Frame{}, err
	}
	return Frame{Tag: hdr[0], Payload: payload}, nil
}

// frameWriter serializes concurrent WriteFrame calls on one conn — both session halves
// have concurrent producers (stdin+control / stdout+control) and an interleaved partial
// frame would corrupt the stream.
type frameWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func newFrameWriter(w io.Writer) *frameWriter { return &frameWriter{w: w} }

func (fw *frameWriter) write(tag uint8, payload []byte) error {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	return WriteFrame(fw.w, tag, payload)
}
```

- [ ] **Step 4: Write `control.go`**

```go
// internal/session/control.go
package session

import "encoding/json"

type Control struct {
	Type   string     `json:"type"` // "start" | "resize" | "signal" | "exit"
	Start  *StartMsg  `json:"start,omitempty"`
	Resize *ResizeMsg `json:"resize,omitempty"`
	Signal *SignalMsg `json:"signal,omitempty"`
	Exit   *ExitMsg   `json:"exit,omitempty"`
}

type StartMsg struct {
	Login   string            `json:"login"`
	Command []string          `json:"command,omitempty"`
	PTY     bool              `json:"pty"`
	Term    string            `json:"term"`
	Cols    uint16            `json:"cols"`
	Rows    uint16            `json:"rows"`
	Env     map[string]string `json:"env,omitempty"`
}
type ResizeMsg struct {
	Cols uint16 `json:"cols"`
	Rows uint16 `json:"rows"`
}
type SignalMsg struct {
	Name string `json:"name"`
}
type ExitMsg struct {
	Status int    `json:"status"`
	Signal string `json:"signal,omitempty"`
}

func writeControl(fw *frameWriter, c Control) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return fw.write(TagControl, b)
}

func parseControl(payload []byte) (Control, error) {
	var c Control
	err := json.Unmarshal(payload, &c)
	return c, err
}
```

- [ ] **Step 5: Run to verify they pass**

Run: `go test -race ./internal/session/`
Expected: PASS (round-trip, oversize rejected, concurrent writer produces 50 whole frames, control round-trip).

- [ ] **Step 6: Checkpoint**

`gofmt -l internal/session/`, `go vet ./internal/session/`, `go build ./...`. Clean. **Stop for review — do not commit.**

---

## Task 2: `internal/session` — agent half (`Serve`) + node verifier + native metrics

**Files:** Create `internal/session/server.go`, `internal/session/tls.go`, `internal/session/testsupport_test.go`, `internal/session/server_test.go`; Modify `internal/telemetry/telemetry.go`

**Interfaces:**
- Consumes: the codec + Control (Task 1); `internal/hostid` (`Resolve(login)`, `Start(u, SessionSpec, allowEnv, out)`, `User`, `SessionSpec`); `internal/telemetry.Metrics`; `internal/ca`/`internal/identity` (tests); `crypto/tls`.
- Produces: `func Serve(stream net.Conn, serverTLS *tls.Config, allowEnv []string, m *telemetry.Metrics, sessionID string) error`; `func verifyAgent(roots *x509.CertPool, td, node string) func([][]byte, [][]*x509.Certificate) error` (the client's node-identity verifier, reused by Task 3); shared test helpers `socketPair`, `mtlsPair`, `leafKeyPair`; `telemetry.Metrics` gains `NativeSessions`/`NativeSessionsActive`/`NativeSessionDuration`.

**Note (task self-containment):** this task owns `tls.go` (`verifyAgent`, a production helper Task 3's client consumes) and `testsupport_test.go` (`socketPair` — a real loopback pair, since `net.Pipe` deadlocks a TLS handshake — plus `mtlsPair`/`leafKeyPair`). Put `mtlsPair`/`leafKeyPair` in `testsupport_test.go` (shared with Task 3's `client_test.go`), not in `server_test.go`.

- [ ] **Step 1: Add the native metrics to `telemetry.go`**

In `internal/telemetry/telemetry.go`, add three fields to `Metrics` and register them in `NewMetrics` (mirroring the existing ssh-session metrics):
```go
// in struct Metrics:
NativeSessions        *prometheus.CounterVec // label: result (ok|denied|error)
NativeSessionsActive  prometheus.Gauge
NativeSessionDuration prometheus.Histogram
```
```go
// in NewMetrics, alongside the others:
NativeSessions: prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "ochyros_native_sessions_total", Help: "native sessions by result"}, []string{"result"}),
NativeSessionsActive: prometheus.NewGauge(prometheus.GaugeOpts{
	Name: "ochyros_native_sessions_active", Help: "active native sessions"}),
NativeSessionDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
	Name: "ochyros_native_session_duration_seconds", Help: "native session duration", Buckets: prometheus.DefBuckets}),
```
Add all three to the existing `reg.MustRegister(...)` call. Run `go build ./internal/telemetry/` to confirm it compiles.

- [ ] **Step 2: Write the failing server test**

```go
// internal/session/server_test.go
package session

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os/user"
	"strings"
	"testing"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
)

// mtlsPair builds (serverTLS for the agent, clientTLS for the client) sharing one CA:
// the agent presents a host leaf for hostID + RequireAndVerifyClientCert; the client
// presents a user leaf + verifies the agent leaf's SPIFFE id == host/hostID.
func mtlsPair(t *testing.T, hostID string) (*tls.Config, *tls.Config, *ca.CA) {
	t.Helper()
	c, err := ca.Open(t.TempDir(), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(c.TrustBundlePEM())
	// agent host leaf
	hpub, hpriv, _ := ed25519.GenerateKey(rand.Reader)
	hb, _ := c.SignHost(ca.HostCertRequest{PublicKey: hpub,
		ID: identity.SpiffeID{TrustDomain: "example.test", Kind: "host", ID: hostID}})
	hcert := leafKeyPair(t, hb.CertPEM, hb.ChainPEM, hpriv)
	serverTLS := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{hcert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	// client user leaf
	upub, upriv, _ := ed25519.GenerateKey(rand.Reader)
	ub, _ := c.SignUser(ca.UserCertRequest{PublicKey: upub,
		ID: identity.SpiffeID{TrustDomain: "example.test", Kind: "user", ID: "tester"}})
	ucert := leafKeyPair(t, ub.CertPEM, ub.ChainPEM, upriv)
	clientTLS := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{ucert},
		InsecureSkipVerify: true, VerifyPeerCertificate: verifyAgent(pool, "example.test", hostID)}
	return serverTLS, clientTLS, c
}

func leafKeyPair(t *testing.T, certPEM, chainPEM []byte, priv ed25519.PrivateKey) tls.Certificate {
	t.Helper()
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	kp, err := tls.X509KeyPair(append(append([]byte{}, certPEM...), chainPEM...), keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func TestServeExecEcho(t *testing.T) {
	serverTLS, clientTLS, _ := mtlsPair(t, "node-7")
	a, b := socketPair(t) // helper defined in client_test.go
	go Serve(a, serverTLS, nil, nil, "sess-1")

	tc := tls.Client(b, clientTLS)
	if err := tc.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	fw := newFrameWriter(tc)
	cu, _ := user.Current() // login must resolve on this host
	writeControl(fw, Control{Type: "start", Start: &StartMsg{Login: cu.Username, Command: []string{"echo hi"}, PTY: true, Term: "xterm", Cols: 80, Rows: 24}})

	var out strings.Builder
	status := -1
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		f, err := ReadFrame(tc)
		if err != nil {
			break
		}
		switch f.Tag {
		case TagStdout:
			out.WriteString(string(f.Payload))
		case TagControl:
			c, _ := parseControl(f.Payload)
			if c.Type == "exit" && c.Exit != nil {
				status = c.Exit.Status
			}
		}
		if status >= 0 {
			break
		}
	}
	if status != 0 {
		t.Fatalf("exit status=%d", status)
	}
	if !strings.Contains(out.String(), "hi") {
		t.Fatalf("stdout=%q", out.String())
	}
}

func TestServeRejectsWrongCAClient(t *testing.T) {
	serverTLS, _, _ := mtlsPair(t, "node-7")
	_, otherClient, _ := mtlsPair(t, "node-7") // a DIFFERENT CA's client cert
	a, b := socketPair(t)
	go Serve(a, serverTLS, nil, nil, "sess-x")
	tc := tls.Client(b, otherClient)
	if err := tc.Handshake(); err == nil {
		t.Fatal("a client cert from an untrusted CA must fail the agent handshake")
	}
}
```
Move `mtlsPair`/`leafKeyPair` into `testsupport_test.go` (next step). `socketPair` and `verifyAgent` are defined in THIS task (Steps 2a/2b below), so the test is self-contained.

- [ ] **Step 2a: Write `tls.go` (the node-identity verifier)**

```go
// internal/session/tls.go
package session

import (
	"crypto/x509"
	"fmt"
)

// verifyAgent returns a tls.Config.VerifyPeerCertificate that (a) verifies the presented
// chain against roots and (b) checks the leaf's single SPIFFE URI == spiffe://<td>/host/<node>.
// Used with InsecureSkipVerify because agent host certs carry no matching DNS SAN — the
// SPIFFE-id check IS the node-identity check.
func verifyAgent(roots *x509.CertPool, td, node string) func([][]byte, [][]*x509.Certificate) error {
	want := "spiffe://" + td + "/host/" + node
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return fmt.Errorf("session: agent presented no certificate")
		}
		var chain []*x509.Certificate
		for _, raw := range rawCerts {
			c, err := x509.ParseCertificate(raw)
			if err != nil {
				return err
			}
			chain = append(chain, c)
		}
		inter := x509.NewCertPool()
		for _, c := range chain[1:] {
			inter.AddCert(c)
		}
		if _, err := chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter}); err != nil {
			return fmt.Errorf("session: agent cert does not chain to CA: %w", err)
		}
		if len(chain[0].URIs) != 1 || chain[0].URIs[0].String() != want {
			return fmt.Errorf("session: agent identity mismatch (want %s)", want)
		}
		return nil
	}
}
```

- [ ] **Step 2b: Write `testsupport_test.go` (shared helpers)**

Put `mtlsPair` + `leafKeyPair` (moved out of the test block above) here, and add `socketPair`:
```go
// internal/session/testsupport_test.go
package session

import (
	"net"
	"testing"
)

// socketPair returns (serverSide, clientSide) real loopback conns — net.Pipe is unbuffered
// and deadlocks the TLS handshake (both peers block writing their hello before reading).
func socketPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type res struct {
		c net.Conn
		e error
	}
	ch := make(chan res, 1)
	go func() { c, e := ln.Accept(); ch <- res{c, e} }()
	cli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	r := <-ch
	if r.e != nil {
		t.Fatal(r.e)
	}
	t.Cleanup(func() { cli.Close(); r.c.Close() })
	return r.c, cli
}
```

- [ ] **Step 3: Write `server.go`**

```go
// internal/session/server.go
package session

import (
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/hostid"
	"github.com/zufardhiyaulhaq/ochyros/internal/telemetry"
)

// Serve terminates the client mTLS on stream (serverTLS presents the agent host cert and
// RequireAndVerifyClientCert vs the User CA root — this termination is the possession
// proof), reads control{Start}, runs the session via hostid, and pumps frames. m may be nil.
func Serve(stream net.Conn, serverTLS *tls.Config, allowEnv []string, m *telemetry.Metrics, sessionID string) error {
	tc := tls.Server(stream, serverTLS)
	if err := tc.Handshake(); err != nil {
		return err
	}
	defer tc.Close()
	userID := clientSpiffe(tc.ConnectionState()) // audit only

	f, err := ReadFrame(tc)
	if err != nil {
		return err
	}
	if f.Tag != TagControl {
		return fmt.Errorf("session: first frame must be control, got tag %d", f.Tag)
	}
	ctrl, err := parseControl(f.Payload)
	if err != nil {
		return err
	}
	if ctrl.Type != "start" || ctrl.Start == nil {
		return fmt.Errorf("session: first control must be start")
	}
	st := ctrl.Start
	fw := newFrameWriter(tc)

	u, err := hostid.Resolve(st.Login)
	if err != nil {
		nativeInc(m, "denied")
		slog.Warn("audit session", "protocol", "native", "result", "denied", "login", st.Login, "reason", err.Error(), "user", userID)
		_ = writeControl(fw, Control{Type: "exit", Exit: &ExitMsg{Status: 1}})
		return nil
	}
	slog.Info("audit session.start", "protocol", "native", "session_id", sessionID, "login", u.Login, "uid", u.Uid, "user", userID, "pty", st.PTY)

	spec := hostid.SessionSpec{Command: st.Command, PTY: st.PTY, Term: st.Term, Cols: st.Cols, Rows: st.Rows, SessionID: sessionID, Env: st.Env}
	ptmx, wait, setsize, err := hostid.Start(u, spec, allowEnv, nil)
	if err != nil {
		nativeInc(m, "error")
		_ = writeControl(fw, Control{Type: "exit", Exit: &ExitMsg{Status: 1}})
		return nil
	}
	defer ptmx.Close()
	if m != nil {
		m.NativeSessionsActive.Inc()
	}
	t0 := time.Now()

	// stdout: PTY → tag-2 frames
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := ptmx.Read(buf)
			if n > 0 {
				_ = fw.write(TagStdout, buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()

	// read loop: tag-1 stdin → PTY; control resize; closed when the client disconnects
	clientGone := make(chan struct{})
	go func() {
		defer close(clientGone)
		for {
			fr, err := ReadFrame(tc)
			if err != nil {
				return
			}
			switch fr.Tag {
			case TagStdin:
				_, _ = ptmx.Write(fr.Payload)
			case TagControl:
				if c, err := parseControl(fr.Payload); err == nil && c.Type == "resize" && c.Resize != nil {
					_ = setsize(c.Resize.Cols, c.Resize.Rows)
				}
			}
		}
	}()

	done := make(chan int, 1)
	go func() { code, _ := wait(); done <- code }()

	var code int
	select {
	case code = <-done:
	case <-clientGone:
		ptmx.Close() // SIGHUP the child so it exits, then reap it
		code = <-done
	}
	_ = writeControl(fw, Control{Type: "exit", Exit: &ExitMsg{Status: code}})
	if m != nil {
		m.NativeSessionsActive.Dec()
		m.NativeSessionDuration.Observe(time.Since(t0).Seconds())
		m.NativeSessions.WithLabelValues("ok").Inc()
	}
	slog.Info("audit session.end", "protocol", "native", "session_id", sessionID, "exit_status", code, "duration_ms", time.Since(t0).Milliseconds())
	return nil
}

func clientSpiffe(cs tls.ConnectionState) string {
	if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
		return ""
	}
	leaf := cs.VerifiedChains[0][0]
	if len(leaf.URIs) != 1 {
		return ""
	}
	return leaf.URIs[0].String()
}

func nativeInc(m *telemetry.Metrics, result string) {
	if m != nil {
		m.NativeSessions.WithLabelValues(result).Inc()
	}
}

var _ = io.Discard // keep io imported if the recorder seam is added later
```
(If `io` ends up unused after you finalize, remove it and the `var _ = io.Discard` line.)

- [ ] **Step 4: Run to verify they pass**

Run: `go test -race ./internal/session/ ./internal/telemetry/`
Expected: PASS (exec echo → "hi" + exit 0; wrong-CA client rejected at handshake). `socketPair`/`verifyAgent`/`mtlsPair` are all defined in this task (Steps 2a/2b), so the package is self-contained.

- [ ] **Step 5: Checkpoint**

`gofmt -l internal/session/ internal/telemetry/`, `go vet ./...`, `go build ./...`. Clean. **Stop for review — do not commit.**

---

## Task 3: `internal/session` — client half (`RunSession` + `TerminalControl`)

**Files:** Create `internal/session/client.go`, `internal/session/client_test.go`

**Interfaces:**
- Consumes: the codec + Control (Task 1); `verifyAgent` + `leafKeyPair` (Task 2); `internal/enroll` (`LoadIdentity`, `Identity`, `WriteIdentity`), `internal/identity` (`ParseSpiffeID`), `internal/wire` (`WriteClientHello`, `ClientHello`), `github.com/oklog/ulid/v2`.
- Produces: `type TerminalControl interface{ MakeRaw() (restore func(), err error); Size() (cols, rows uint16, err error); OnResize(cb func(cols, rows uint16)) (stop func()) }`; `type ClientConfig struct{ ProxyAddr, Node, Login string; Command []string; IdentityDir string; Stdin io.Reader; Stdout, Stderr io.Writer }`; `func RunSession(ctx context.Context, cfg ClientConfig, term TerminalControl) (status int, err error)`.

- [ ] **Step 1: Write the failing tests**

```go
// internal/session/client_test.go
package session

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"os/user"
	"strings"
	"testing"

	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/enroll"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"github.com/zufardhiyaulhaq/ochyros/internal/wire"
)

type fakeTerm struct{ cols, rows uint16 }

func (fakeTerm) MakeRaw() (func(), error)                       { return func() {}, nil }
func (f fakeTerm) Size() (uint16, uint16, error)               { return f.cols, f.rows, nil }
func (fakeTerm) OnResize(func(uint16, uint16)) func()           { return func() {} }

// agentServerTLS builds the agent's mTLS server config for hostID (host leaf + verify client vs CA root).
func agentServerTLS(t *testing.T, c *ca.CA, hostID string) *tls.Config {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	hb, _ := c.SignHost(ca.HostCertRequest{PublicKey: pub,
		ID: identity.SpiffeID{TrustDomain: "example.test", Kind: "host", ID: hostID}})
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(c.TrustBundlePEM())
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{leafKeyPair(t, hb.CertPEM, hb.ChainPEM, priv)},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
}

// writeUserIdentity mints a user identity and persists it (tls.crt/tls.key/ca.crt) to dir.
func writeUserIdentity(t *testing.T, c *ca.CA, dir string) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	ub, _ := c.SignUser(ca.UserCertRequest{PublicKey: pub,
		ID: identity.SpiffeID{TrustDomain: "example.test", Kind: "user", ID: "tester"}})
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	certChain := append(append([]byte{}, ub.CertPEM...), ub.ChainPEM...)
	if err := enroll.WriteIdentity(dir, certChain, keyPEM, c.TrustBundlePEM(), nil, nil); err != nil {
		t.Fatal(err)
	}
}

// fakeProxy accepts a client conn, reads its ClientHello, and hands the raw conn to Serve —
// mirroring the real proxy (relay) + agent (Serve) split. Returns the dial address.
func fakeProxy(t *testing.T, serverTLS *tls.Config) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				if _, err := wire.ReadClientHello(c); err != nil {
					c.Close()
					return
				}
				_ = Serve(c, serverTLS, nil, nil, "sess")
			}()
		}
	}()
	return ln.Addr().String()
}

func TestRunSessionExecEcho(t *testing.T) {
	c, _ := ca.Open(t.TempDir(), "example.test")
	addr := fakeProxy(t, agentServerTLS(t, c, "node-7"))
	dir := t.TempDir()
	writeUserIdentity(t, c, dir)
	cu, _ := user.Current()
	var out bytes.Buffer
	status, err := RunSession(context.Background(), ClientConfig{
		ProxyAddr: addr, Node: "node-7", Login: cu.Username, Command: []string{"echo hi"},
		IdentityDir: dir, Stdin: strings.NewReader(""), Stdout: &out, Stderr: io.Discard,
	}, fakeTerm{80, 24})
	if err != nil {
		t.Fatalf("RunSession: %v", err)
	}
	if status != 0 {
		t.Fatalf("status=%d", status)
	}
	if !strings.Contains(out.String(), "hi") {
		t.Fatalf("stdout=%q", out.String())
	}
}

func TestRunSessionRejectsWrongNode(t *testing.T) {
	c, _ := ca.Open(t.TempDir(), "example.test")
	// the agent identifies as node-7, but the client asks for (and pins) node-9
	addr := fakeProxy(t, agentServerTLS(t, c, "node-7"))
	dir := t.TempDir()
	writeUserIdentity(t, c, dir)
	cu, _ := user.Current()
	if _, err := RunSession(context.Background(), ClientConfig{
		ProxyAddr: addr, Node: "node-9", Login: cu.Username, Command: []string{"echo hi"},
		IdentityDir: dir, Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard,
	}, fakeTerm{80, 24}); err == nil {
		t.Fatal("client must reject an agent whose SPIFFE id != the requested node")
	}
}
```

- [ ] **Step 2: Run to verify they fail**

Run: `go test ./internal/session/ -run RunSession`
Expected: FAIL — `undefined: RunSession`.

- [ ] **Step 3: Write `client.go`**

```go
// internal/session/client.go
package session

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"os"

	"github.com/oklog/ulid/v2"
	"github.com/zufardhiyaulhaq/ochyros/internal/enroll"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"github.com/zufardhiyaulhaq/ochyros/internal/wire"
)

type TerminalControl interface {
	MakeRaw() (restore func(), err error)
	Size() (cols, rows uint16, err error)
	OnResize(cb func(cols, rows uint16)) (stop func())
}

type ClientConfig struct {
	ProxyAddr, Node, Login string
	Command                []string
	IdentityDir            string
	Stdin                  io.Reader
	Stdout, Stderr         io.Writer
}

// RunSession dials the proxy, establishes the e2e mTLS session to the agent (verifying its
// host cert chains to the CA AND its SPIFFE id == Node), runs the native protocol, and
// returns the remote exit status. The terminal is restored on every return path.
func RunSession(ctx context.Context, cfg ClientConfig, term TerminalControl) (int, error) {
	id, err := enroll.LoadIdentity(cfg.IdentityDir)
	if err != nil {
		return 1, err
	}
	td, err := trustDomainOf(id)
	if err != nil {
		return 1, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(id.CABundlePEM) {
		return 1, fmt.Errorf("session: no CA bundle in identity")
	}
	clientTLS := &tls.Config{
		MinVersion:            tls.VersionTLS13,
		Certificates:          []tls.Certificate{id.TLS},
		InsecureSkipVerify:    true, // verifyAgent below is the real check
		VerifyPeerCertificate: verifyAgent(roots, td, cfg.Node),
		CurvePreferences:      []tls.CurveID{tls.X25519MLKEM768},
	}

	conn, err := net.Dial("tcp", cfg.ProxyAddr)
	if err != nil {
		return 1, err
	}
	defer conn.Close()
	if err := wire.WriteClientHello(conn, wire.ClientHello{Protocol: "session", Node: cfg.Node, RequestID: ulid.Make().String()}); err != nil {
		return 1, err
	}
	tc := tls.Client(conn, clientTLS)
	if err := tc.HandshakeContext(ctx); err != nil {
		return 1, err
	}
	defer tc.Close()
	fw := newFrameWriter(tc)

	interactive := len(cfg.Command) == 0
	cols, rows := uint16(80), uint16(24)
	if interactive {
		if r, err := term.MakeRaw(); err == nil {
			defer r()
		}
		if c, rw, err := term.Size(); err == nil {
			cols, rows = c, rw
		}
	}

	if err := writeControl(fw, Control{Type: "start", Start: &StartMsg{
		Login: cfg.Login, Command: cfg.Command, PTY: true,
		Term: os.Getenv("TERM"), Cols: cols, Rows: rows,
	}}); err != nil {
		return 1, err
	}
	if interactive {
		stop := term.OnResize(func(c, r uint16) {
			_ = writeControl(fw, Control{Type: "resize", Resize: &ResizeMsg{Cols: c, Rows: r}})
		})
		defer stop()
	}

	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := cfg.Stdin.Read(buf)
			if n > 0 {
				_ = fw.write(TagStdin, buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()

	for {
		f, err := ReadFrame(tc)
		if err != nil {
			return 1, err
		}
		switch f.Tag {
		case TagStdout:
			_, _ = cfg.Stdout.Write(f.Payload)
		case TagStderr:
			_, _ = cfg.Stderr.Write(f.Payload)
		case TagControl:
			c, err := parseControl(f.Payload)
			if err != nil {
				continue
			}
			if c.Type == "exit" && c.Exit != nil {
				return c.Exit.Status, nil
			}
		}
	}
}

func trustDomainOf(id *enroll.Identity) (string, error) {
	if len(id.TLS.Certificate) == 0 {
		return "", fmt.Errorf("session: identity has no certificate")
	}
	leaf, err := x509.ParseCertificate(id.TLS.Certificate[0])
	if err != nil {
		return "", err
	}
	if len(leaf.URIs) != 1 {
		return "", fmt.Errorf("session: user cert has no SPIFFE SAN")
	}
	sid, err := identity.ParseSpiffeID(leaf.URIs[0])
	if err != nil {
		return "", err
	}
	return sid.TrustDomain, nil
}
```

- [ ] **Step 4: Run to verify they pass**

Run: `go test -race ./internal/session/`
Expected: PASS (exec echo → "hi" + status 0; wrong-node rejected; plus the Task 1/2 tests).

- [ ] **Step 5: Checkpoint**

`gofmt -l internal/session/`, `go vet ./internal/session/`, `go build ./...`. Clean. **Stop for review — do not commit.**

---

## Task 4: proxy `"session"` routing + agent `"session"` dispatch

**Files:** Modify `internal/proxy/registry.go`, `internal/proxy/run.go`, `internal/agent/agent.go`, `internal/agent/run.go`; Test `internal/proxy/registry_test.go`, `internal/agent/ssh_test.go` (extend)

**Interfaces:**
- Consumes: `wire.ClientHello`/`DialRequest`, the registry (M3a), the `prefixConn` pattern (M3a `agent.go`).
- Produces: `route` accepts `"session"`; the routed handler writes `DialRequest{Protocol: hello.Protocol}`; `agent.SessionHandler` interface + `Config.Session` + `Options.Session` + a `Protocol=="session"` dispatch branch.

- [ ] **Step 1: Write the failing tests**

Add to `internal/proxy/registry_test.go`:
```go
func TestRouteSession(t *testing.T) {
	r := newRegistry()
	r.add("node-7", &regTunnel{id: "node-7"})
	if _, err := route(r, wire.ClientHello{Protocol: "session", Node: "node-7"}); err != nil {
		t.Fatalf("session to a known node should route: %v", err)
	}
	if _, err := route(r, wire.ClientHello{Protocol: "bogus", Node: "node-7"}); err == nil {
		t.Fatal("an unknown protocol must be rejected")
	}
}
```
Add to `internal/agent/ssh_test.go` (or a new `session_test.go` in package `agent`):
```go
func TestHandleDispatchesSession(t *testing.T) {
	stub := &stubSSH{got: make(chan string, 1)} // reuse the stub shape from the ssh dispatch test
	c1, c2 := net.Pipe()
	go handle(c2, Config{Session: stub})
	go func() { wire.WriteDialRequest(c1, wire.DialRequest{Protocol: "session", RequestID: "req-s"}) }()
	select {
	case sid := <-stub.got:
		if sid != "req-s" {
			t.Fatalf("sessionID=%q", sid)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("session stream not dispatched to the Session handler")
	}
}
```
(`stubSSH.Serve(stream, sessionID)` already satisfies the `SessionHandler` shape — the interface is identical to `SSHHandler`. If you prefer, define `SessionHandler` as a distinct named interface with the same method set so `*session`-adapters and the stub both satisfy it.)

- [ ] **Step 2: Run to verify they fail**

Run: `go test ./internal/proxy/ -run RouteSession; go test ./internal/agent/ -run DispatchesSession`
Expected: FAIL — `route` rejects "session"; `Config` has no `Session` field.

- [ ] **Step 3: Generalize the proxy route (`registry.go` + `run.go`)**

In `internal/proxy/registry.go` `route`, accept both protocols:
```go
func route(reg *registry, hello wire.ClientHello) (tunnel.Tunnel, error) {
	if hello.Protocol != "ssh" && hello.Protocol != "session" {
		return nil, &routeError{"unsupported client protocol " + hello.Protocol}
	}
	t, ok := reg.get(hello.Node)
	if !ok {
		return nil, &routeError{"no agent for node " + hello.Node}
	}
	return t, nil
}
```
In the routed handler (`handleSSHRouted` in `registry.go`), write the client's protocol through instead of a hardcoded `"ssh"`:
```go
	if err := wire.WriteDialRequest(stream, wire.DialRequest{Protocol: hello.Protocol, RequestID: hello.RequestID}); err != nil {
		return err
	}
```
In `internal/proxy/run.go` `serveClient`, add `"session"` to the dispatch so it takes the registry-route path alongside `"ssh"`:
```go
	switch hello.Protocol {
	case "ssh", "session":
		_ = handleSSHRouted(ctx, br, c, p.reg, hello)
	case "tcp":
		// ... unchanged M1 fixed-upstream relay ...
	default:
		slog.Warn("proxy: unknown client protocol", "protocol", hello.Protocol)
	}
```

- [ ] **Step 4: Add the agent Session handler + dispatch (`agent.go` + `run.go`)**

In `internal/agent/agent.go`, define a `SessionHandler` interface (same method set as `SSHHandler`) and a `Config.Session` field:
```go
// SessionHandler serves the native session protocol on a relayed stream.
type SessionHandler interface {
	Serve(stream net.Conn, sessionID string) error
}
// in type Config:
	Session SessionHandler // optional; when set, Protocol=="session" streams go here
```
In `handle`, add a `"session"` branch mirroring the `"ssh"` branch (same `prefixConn` wrapping) BEFORE the tcp path:
```go
	if req.Protocol == "session" {
		if cfg.Session == nil {
			slog.Warn("agent: session stream but no Session handler configured")
			return
		}
		sc := prefixConn{r: io.MultiReader(br, stream), Conn: stream}
		if err := cfg.Session.Serve(sc, req.RequestID); err != nil {
			slog.Warn("agent: native session ended", "err", err, "request_id", req.RequestID)
		}
		return
	}
```
In `internal/agent/run.go`, add `Session SessionHandler` to `Options` and pass it into the `Config{...}` built in BOTH `Run` and `RunSupervised` (mirror the existing `SSH` threading).

- [ ] **Step 5: Run to verify pass + full proxy/agent suite**

Run: `go test -race ./internal/proxy/ ./internal/agent/`
Expected: PASS (session routes + dispatches; ssh + tcp paths unchanged; M1 tests still green).

- [ ] **Step 6: Checkpoint**

`gofmt -l internal/proxy/ internal/agent/`, `go vet ./...`, `go build ./...`. Clean. **Stop for review — do not commit.**

---

## Task 5: `cmd/och ssh` (x/term) + `cmd/ochyros` session-server wiring

**Files:** Create `cmd/och/ssh.go`, `cmd/och/ssh_test.go`; Modify `cmd/och/main.go`, `cmd/ochyros/agent.go`

**Interfaces:**
- Consumes: `session.RunSession`/`ClientConfig`/`TerminalControl` (Task 3); `session.Serve` (Task 2); `agent.SessionHandler`/`Options.Session` (Task 4); `golang.org/x/term`.
- Produces: `och ssh [user@]node [command]`; `func splitTarget(s string) (login, node string)`; the agent presents a session mTLS server and threads it into `Options.Session`.

- [ ] **Step 1: Add the dep + write the failing test**

Run: `go get golang.org/x/term@latest && go mod tidy`
```go
// cmd/och/ssh_test.go
package main

import (
	"os/user"
	"testing"
)

func TestSplitTarget(t *testing.T) {
	if l, n := splitTarget("alice@node-7"); l != "alice" || n != "node-7" {
		t.Fatalf("got %q %q", l, n)
	}
	cu, _ := user.Current()
	if l, n := splitTarget("node-7"); l != cu.Username || n != "node-7" {
		t.Fatalf("bare node: got login=%q node=%q", l, n)
	}
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `go test ./cmd/och/ -run SplitTarget`
Expected: FAIL — `undefined: splitTarget`.

- [ ] **Step 3: Write `ssh.go`**

```go
// cmd/och/ssh.go
package main

import (
	"os"
	"os/signal"
	"os/user"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/zufardhiyaulhaq/ochyros/internal/session"
)

// xterm implements session.TerminalControl over golang.org/x/term on os.Stdin.
type xterm struct{ fd int }

func (x xterm) MakeRaw() (func(), error) {
	if !term.IsTerminal(x.fd) {
		return func() {}, nil // not a tty (piped) — nothing to restore
	}
	st, err := term.MakeRaw(x.fd)
	if err != nil {
		return func() {}, err
	}
	return func() { _ = term.Restore(x.fd, st) }, nil
}

func (x xterm) Size() (uint16, uint16, error) {
	w, h, err := term.GetSize(x.fd)
	if err != nil {
		return 80, 24, err
	}
	return uint16(w), uint16(h), nil
}

func (x xterm) OnResize(cb func(cols, rows uint16)) func() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGWINCH)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-ch:
				if w, h, err := term.GetSize(x.fd); err == nil {
					cb(uint16(w), uint16(h))
				}
			case <-done:
				return
			}
		}
	}()
	return func() { signal.Stop(ch); close(done) }
}

func splitTarget(s string) (login, node string) {
	if i := strings.IndexByte(s, '@'); i >= 0 {
		return s[:i], s[i+1:]
	}
	if u, err := user.Current(); err == nil {
		return u.Username, s
	}
	return "", s
}

func newSSHCmd() *cobra.Command {
	var proxyAddr, identityDir string
	cmd := &cobra.Command{
		Use:   "ssh [user@]node [command...]",
		Short: "Open a shell (or run a command) on a node via the native protocol",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			login, node := splitTarget(args[0])
			status, err := session.RunSession(cmd.Context(), session.ClientConfig{
				ProxyAddr: proxyAddr, Node: node, Login: login, Command: args[1:],
				IdentityDir: identityDir, Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr,
			}, xterm{fd: int(os.Stdin.Fd())})
			if err != nil {
				return err
			}
			os.Exit(status)
			return nil
		},
	}
	cmd.Flags().StringVar(&proxyAddr, "proxy", "127.0.0.1:8022", "proxy client listener")
	cmd.Flags().StringVar(&identityDir, "identity-dir", "./user-identity", "where `och login` wrote the identity")
	return cmd
}
```

- [ ] **Step 4: Register in `main.go`**

In `cmd/och/main.go`, add `newSSHCmd()` to the `root.AddCommand(...)` line.

- [ ] **Step 5: Wire the agent session server (`cmd/ochyros/agent.go`)**

The agent already builds `id` (via `EnsureIdentity`), the CA-root `pool`, and its `sshsrv.Server` + a `*telemetry.Metrics` (M3a). Add a session mTLS server config and an adapter satisfying `agent.SessionHandler`, and pass it as `Options.Session`:
```go
	sessionTLS := &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{id.TLS},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
```
Define a small adapter (in `cmd/ochyros/agent.go`, package main) and pass it:
```go
type sessionAdapter struct {
	tls      *tls.Config
	allowEnv []string
	m        *telemetry.Metrics
}

func (a sessionAdapter) Serve(stream net.Conn, sessionID string) error {
	return session.Serve(stream, a.tls, a.allowEnv, a.m, sessionID)
}
```
…and set `Options.Session = sessionAdapter{tls: sessionTLS, allowEnv: []string{"LANG", "LC_ALL", "TERM"}, m: metrics}` on the same Options you already pass `SSH`. (Add imports `net`, `internal/session`, `internal/telemetry` as needed; `pool`/`metrics`/`id` already exist from the M3a wiring.)

- [ ] **Step 6: Run + build**

Run: `go test -race ./cmd/och/ && go build ./... && make build`
Expected: PASS + all 3 binaries built. No stray root binaries (do not `go build ./cmd/och` from root).

- [ ] **Step 7: Checkpoint**

`gofmt -l cmd/och/ cmd/ochyros/`, `go vet ./...`. Clean. **Stop for review — do not commit.**

---

## Task 6: end-to-end integration test + demo doc

**Files:** Create `internal/session/integration_test.go` (package `session_test`), `docs/demo/m3b-och-ssh.md`

**Interfaces:** Consumes everything above. No new production code.

- [ ] **Step 1: Write the failing integration test**

```go
// internal/session/integration_test.go
package session_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"os/user"
	"strings"
	"testing"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/agent"
	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"github.com/zufardhiyaulhaq/ochyros/internal/proxy"
	"github.com/zufardhiyaulhaq/ochyros/internal/session"
	"github.com/zufardhiyaulhaq/ochyros/internal/tunnel"
)

// sessAdapter satisfies agent.SessionHandler by calling session.Serve.
type sessAdapter struct{ tls *tls.Config }

func (a sessAdapter) Serve(stream net.Conn, sessionID string) error {
	return session.Serve(stream, a.tls, nil, nil, sessionID)
}

func hostLeaf(t *testing.T, c *ca.CA, id string) (tls.Certificate, ed25519.PublicKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	b, _ := c.SignHost(ca.HostCertRequest{PublicKey: pub,
		ID: identity.SpiffeID{TrustDomain: "example.test", Kind: "host", ID: id}, DNSNames: []string{"localhost"}})
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	kp, _ := tls.X509KeyPair(append(append([]byte{}, b.CertPEM...), b.ChainPEM...),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	return kp, pub
}

func TestNativeEndToEnd(t *testing.T) {
	c, err := ca.Open(t.TempDir(), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	const nodeID = "node-7"
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(c.TrustBundlePEM())

	// proxy (host-cert mTLS tunnel listener)
	proxyCert, _ := hostLeaf(t, c, "proxy-0")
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

	// agent: dial the proxy with a host cert, serve "session" via session.Serve
	agentCert, _ := hostLeaf(t, c, nodeID)
	agentTLS := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{agentCert},
		RootCAs: pool, ServerName: "localhost", NextProtos: []string{"och"}}
	tn, err := tunnel.NewYamux().Dial(ctx, px.TunnelAddr(), agentTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	sessTLS := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{agentCert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	go agent.Serve(ctx, tn, agent.Config{Session: sessAdapter{tls: sessTLS}})

	// wait for registration
	for deadline := time.Now().Add(5 * time.Second); ; {
		if _, ok := px.Lookup(nodeID); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("agent never registered")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// client: a persisted user identity, then RunSession through the proxy
	dir := t.TempDir()
	writeUser(t, c, dir)
	cu, _ := user.Current()
	var out bytes.Buffer
	status, err := session.RunSession(ctx, session.ClientConfig{
		ProxyAddr: px.ClientAddr(), Node: nodeID, Login: cu.Username, Command: []string{"echo hi"},
		IdentityDir: dir, Stdin: strings.NewReader(""), Stdout: &out, Stderr: io.Discard,
	}, fakeTermE{})
	if err != nil {
		t.Fatalf("RunSession: %v", err)
	}
	if status != 0 || !strings.Contains(out.String(), "hi") {
		t.Fatalf("status=%d out=%q", status, out.String())
	}
}

type fakeTermE struct{}

func (fakeTermE) MakeRaw() (func(), error)             { return func() {}, nil }
func (fakeTermE) Size() (uint16, uint16, error)        { return 80, 24, nil }
func (fakeTermE) OnResize(func(uint16, uint16)) func() { return func() {} }

// writeUser mints + persists a user identity (uses enroll.WriteIdentity, arity 6).
func writeUser(t *testing.T, c *ca.CA, dir string) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	ub, _ := c.SignUser(ca.UserCertRequest{PublicKey: pub,
		ID: identity.SpiffeID{TrustDomain: "example.test", Kind: "user", ID: "tester"}})
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	certChain := append(append([]byte{}, ub.CertPEM...), ub.ChainPEM...)
	writeIdentityFiles(t, dir, certChain, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), c.TrustBundlePEM())
}
```
Add a tiny `writeIdentityFiles(t, dir, certPEM, keyPEM, caPEM)` helper that calls `enroll.WriteIdentity(dir, certPEM, keyPEM, caPEM, nil, nil)` (import `internal/enroll`), OR reuse `enroll.WriteIdentity` directly inline. (The integration test is `package session_test`, so it can import `enroll` freely.)

- [ ] **Step 2: Run + verify the whole suite**

Run: `go test -race -timeout 120s ./internal/session/`
Expected: PASS (`TestNativeEndToEnd`: an enrolled agent, reached through the proxy by node id, runs `echo hi` over the native protocol → "hi", status 0). If flaky (network timing), run a few times and report honestly — do not mask a real failure.
Then the FINAL full check: `go test -race -timeout 300s ./... && gofmt -l . && go vet ./... && make build`. All pass; three binaries; no stray root binaries.

- [ ] **Step 3: Write the demo doc**

Create `docs/demo/m3b-och-ssh.md`:

```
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
```

- [ ] **Step 4: Checkpoint**

**Stop for review — do not commit.** M3b is complete: the native session protocol + `och ssh`, end-to-end, coexisting with M3a's SSH-compat mode.

---

## Notes for the executor

- **NO COMMIT.** Every checkpoint is stop-for-review, not a `git commit`.
- **Dep:** only `golang.org/x/term` is added (Task 5). Record its resolved version at that checkpoint.
- **`net.Pipe` deadlocks a TLS handshake** — the session tests use a real loopback `socketPair`/`fakeProxy` (this bit M3a's sshsrv too).
- **`SessionHandler` and `SSHHandler` have the identical method set** (`Serve(net.Conn, string) error`); keep them as two named interfaces so the dispatch reads clearly, or share one — either is fine, but the agent's `handle` must branch on `req.Protocol` (`"ssh"` vs `"session"`) to the right handler.
- **Stray binaries:** never `go build ./cmd/<x>` from the repo root; use `go build -o /dev/null ./cmd/<x>` or `make build`.
- **Metrics live in `telemetry.Metrics`** (Task 2 adds the 3 native counters; server.go increments; cmd threads the agent's existing `*telemetry.Metrics`). Milestone rule: telemetry ships in-slice.
