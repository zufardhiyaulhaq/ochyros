# M2b — Agent Enrollment (token join) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let an un-enrolled agent obtain a real host identity cert by joining the control plane with a shared-secret token, building the whole enrollment path (token resource, one-way-TLS `JoinService`, CA-pin verification, CSR issuance, identity persistence) on top of M2a.

**Architecture:** `ochyros auth` binds a second `:8443` one-way-TLS listener serving only `JoinService.Join` (token-authenticated, `NoClientCert`); the M2a mTLS `:8444` is untouched. A `token`-kind Backend resource stores `sha256(secret)`; join validates+consumes it (revision-CAS), verifies the agent's CSR (proof-of-possession), and `SignHost`s a `spiffe://<td>/host/<id>` cert. The agent verifies the server by CA pin, persists its identity, and proves it by an authenticated mTLS call.

**Tech Stack:** Go 1.25, `google.golang.org/grpc` + `google.golang.org/protobuf`, `modernc.org/sqlite`, stdlib `crypto/x509`/`crypto/ed25519`/`crypto/subtle`/`crypto/tls`, `spf13/cobra`. All already present — no new external deps.

**Spec:** `docs/superpowers/specs/2026-09-01-m2b-enrollment-design.md` (read it alongside this plan).

## Global Constraints

- **DO NOT run `git commit` or `git add`.** Every task ends with a **Checkpoint** (stop for review), not a commit.
- **Module:** `github.com/zufardhiyaulhaq/ochyros`, **go 1.25**. `CGO_ENABLED=0` must build (pure-Go deps only).
- **Every package has unit tests; `go test -race ./...` stays green; `gofmt -l .` empty; `go vet ./...` clean.**
- **Reuse M2a unchanged** where possible: `ca.CA.SignHost`/`TrustBundlePEM`, `backend.Backend` (+ revision-CAS), `auth.ServerTLS`/`auth.New` (mTLS `:8444`), `ochctl`'s mTLS `dial`. Do not modify M2a behavior except the one additive `ca.CA.TrustDomain()` accessor (Task 4).
- **Security:** token secrets stored **hashed only** (`sha256`, hex), compared **constant-time** (`crypto/subtle`); every join rejection returns **one generic error** (no oracle); CA pin = "pinned root is the ONLY trusted root", never "present in chain"; single-use tokens consumed atomically via revision-CAS.
- **SPIFFE:** issued host certs carry `spiffe://<trust-domain>/host/<host-id>`; `host_id` matches `^[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?$`.
- **token kind constant** is the string `"token"` (exported as `token.Kind`).

---

## File Structure

| File | Responsibility |
|---|---|
| `internal/token/token.go` | token string (`New`/`Parse`/`Hash`), `ProvisionToken` spec, `Generate`, `Validate`+consume |
| `internal/token/token_test.go` | token unit tests |
| `cmd/ochctl/tokens.go` | `ochctl tokens add`/`ls`, `ochctl ca-pin` |
| `proto/ochyros/v1/join.proto` | `JoinService` + messages |
| `internal/api/ochyros/v1/join*.pb.go` | generated (do not hand-edit) |
| `internal/join/server.go` | `JoinService` gRPC server (validate+CSR+SignHost+consume), `ServerTLS`, `New` |
| `internal/join/server_test.go` | join server unit tests |
| `internal/ca/ca.go` | +`TrustDomain()` accessor (Task 4) |
| `cmd/ochyros/auth.go` | +`:8443` join listener wired alongside `:8444` |
| `internal/enroll/pin.go` | `verifyPinned` CA-pin `VerifyPeerCertificate` |
| `internal/enroll/enroll.go` | `Config`, `Identity`, CSR gen, `EnsureIdentity`, identity load/store |
| `internal/enroll/enroll_test.go` | enroll unit tests |
| `cmd/ochyros/join.go` | `ochyros join` subcommand (enroll + mTLS proof) |
| `cmd/ochyros/main.go` | register `newJoinCmd()` |
| `internal/join/integration_test.go` | end-to-end: bootstrap → token → join → identity → mTLS proof |
| `docs/demo/m2b-enrollment.md` | manual demo |

---

## Task 1: `internal/token` — token model + validate/consume

**Files:** Create `internal/token/token.go`, `internal/token/token_test.go`

**Interfaces:**
- Consumes: `backend.Backend` (Get/Apply/Delete + `ErrConflict`), `backend.Resource`.
- Produces:
  - `const Kind = "token"`
  - `func New() (id, secret, full string)` — `full = id+"."+secret`, crypto/rand
  - `func Parse(full string) (id, secret string, err error)`
  - `func Hash(secret string) string` — hex sha256
  - `type ProvisionToken struct { SecretHash string; Roles []string; ExpiresAt time.Time; UsesRemaining int }` (JSON tags `secret_hash`/`roles`/`expires_at`/`uses_remaining`)
  - `func Generate(roles []string, ttl time.Duration, uses int) (full, name string, spec []byte, err error)`
  - `func Validate(ctx context.Context, b backend.Backend, full string) (*ProvisionToken, error)`
  - `var ErrInvalidToken = errors.New("token: invalid or expired")`

- [ ] **Step 1: Write the failing tests**

```go
// internal/token/token_test.go
package token

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
)

func newBackend(t *testing.T) backend.Backend {
	t.Helper()
	b, err := backend.OpenSQLite("file::memory:?cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return b
}

// store persists a generated token as a resource (what ochctl does over gRPC).
func store(t *testing.T, b backend.Backend, name string, spec []byte) {
	t.Helper()
	if _, err := b.Apply(context.Background(), backend.Resource{Kind: Kind, Name: name, Spec: spec}, 0); err != nil {
		t.Fatal(err)
	}
}

func TestGenerateValidateRoundTrip(t *testing.T) {
	ctx := context.Background()
	b := newBackend(t)
	full, name, spec, err := Generate([]string{"host"}, time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	store(t, b, name, spec)
	pt, err := Validate(ctx, b, full)
	if err != nil || pt.UsesRemaining != 0 { // decremented copy returned
		t.Fatalf("validate: %+v %v", pt, err)
	}
	// single-use consumed: second validate fails, generically
	if _, err := Validate(ctx, b, full); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken on reuse, got %v", err)
	}
}

func TestValidateWrongSecret(t *testing.T) {
	ctx := context.Background()
	b := newBackend(t)
	full, name, spec, _ := Generate([]string{"host"}, time.Hour, 1)
	store(t, b, name, spec)
	id, _, _ := Parse(full)
	if _, err := Validate(ctx, b, id+".wrongsecret"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("wrong secret must be ErrInvalidToken, got %v", err)
	}
}

func TestValidateExpired(t *testing.T) {
	ctx := context.Background()
	b := newBackend(t)
	full, name, spec, _ := Generate([]string{"host"}, -time.Minute, 1) // already expired
	store(t, b, name, spec)
	if _, err := Validate(ctx, b, full); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expired must be ErrInvalidToken, got %v", err)
	}
}

func TestValidateUnknown(t *testing.T) {
	b := newBackend(t)
	if _, err := Validate(context.Background(), b, "deadbeef.nope"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("unknown must be ErrInvalidToken, got %v", err)
	}
}

func TestParseRejectsMalformed(t *testing.T) {
	for _, bad := range []string{"", "nodot", ".secret", "id."} {
		if _, _, err := Parse(bad); err == nil {
			t.Fatalf("Parse accepted malformed %q", bad)
		}
	}
}
```

- [ ] **Step 2: Run to verify fail** — `go test ./internal/token/` → FAIL (undefined). First `go mod tidy` if needed (no new deps expected).

- [ ] **Step 3: Implement**

```go
// internal/token/token.go
package token

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
)

const Kind = "token"

var ErrInvalidToken = errors.New("token: invalid or expired")

type ProvisionToken struct {
	SecretHash    string    `json:"secret_hash"`
	Roles         []string  `json:"roles"`
	ExpiresAt     time.Time `json:"expires_at"`
	UsesRemaining int       `json:"uses_remaining"`
}

// New returns a fresh token: an 8-char base32 id and a 32-byte base64url secret.
func New() (id, secret, full string) {
	idb := make([]byte, 5) // 5 bytes -> 8 base32 chars
	sb := make([]byte, 32)
	_, _ = rand.Read(idb)
	_, _ = rand.Read(sb)
	id = strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(idb))
	secret = base64.RawURLEncoding.EncodeToString(sb)
	return id, secret, id + "." + secret
}

func Parse(full string) (id, secret string, err error) {
	i := strings.IndexByte(full, '.')
	if i <= 0 || i == len(full)-1 {
		return "", "", fmt.Errorf("token: malformed")
	}
	return full[:i], full[i+1:], nil
}

func Hash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func Generate(roles []string, ttl time.Duration, uses int) (full, name string, spec []byte, err error) {
	id, secret, full := New()
	pt := ProvisionToken{SecretHash: Hash(secret), Roles: roles, ExpiresAt: time.Now().Add(ttl).UTC(), UsesRemaining: uses}
	spec, err = json.Marshal(pt)
	if err != nil {
		return "", "", nil, err
	}
	return full, id, spec, nil
}

// Validate looks up the token, constant-time-compares the secret hash, checks
// expiry + uses, and atomically consumes one use. Every failure returns the SAME
// sentinel (no oracle). Server-side only (needs the Backend).
func Validate(ctx context.Context, b backend.Backend, full string) (*ProvisionToken, error) {
	id, secret, err := Parse(full)
	if err != nil {
		return nil, ErrInvalidToken
	}
	r, err := b.Get(ctx, Kind, id)
	if err != nil {
		return nil, ErrInvalidToken
	}
	var pt ProvisionToken
	if err := json.Unmarshal(r.Spec, &pt); err != nil {
		return nil, ErrInvalidToken
	}
	if subtle.ConstantTimeCompare([]byte(Hash(secret)), []byte(pt.SecretHash)) != 1 {
		return nil, ErrInvalidToken
	}
	if time.Now().After(pt.ExpiresAt) || pt.UsesRemaining <= 0 {
		return nil, ErrInvalidToken
	}
	pt.UsesRemaining--
	if pt.UsesRemaining <= 0 {
		if err := b.Delete(ctx, Kind, id, r.Revision); err != nil { // CAS: concurrent consume -> conflict
			return nil, ErrInvalidToken
		}
	} else {
		spec, _ := json.Marshal(pt)
		if _, err := b.Apply(ctx, backend.Resource{Kind: Kind, Name: id, Spec: spec}, r.Revision); err != nil {
			return nil, ErrInvalidToken
		}
	}
	return &pt, nil
}
```

- [ ] **Step 4: Run to verify pass** — `go test -race ./internal/token/` → PASS. `CGO_ENABLED=0 go build ./internal/token/` OK; `gofmt -l internal/token/` empty; `go vet ./internal/token/` clean.

- [ ] **Step 5: Checkpoint** — stop for review (security-critical: constant-time compare, generic errors, CAS consume).

---

## Task 2: `ochctl tokens add`/`ls` + `ochctl ca-pin`

**Files:** Create `cmd/ochctl/tokens.go`; Modify `cmd/ochctl/main.go` (register the new commands)

**Interfaces:**
- Consumes: `token.Generate`, `token.ProvisionToken`, `token.Kind`; the existing `dial(addr, credDir, serverName)` + `resourceClient` from `cmd/ochctl/client.go`; generated `apiv1`.
- Produces: cobra commands `tokens add`, `tokens ls`, `ca-pin`.

- [ ] **Step 1: Implement (no unit test — covered by Task 8 integration; smoke via build + --help)**

```go
// cmd/ochctl/tokens.go
package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"time"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/zufardhiyaulhaq/ochyros/internal/token"
	"github.com/spf13/cobra"
)

func caPinFromFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return "", fmt.Errorf("ca-pin: bad PEM in %s", path)
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func newTokensCmd(addr, credDir, serverName *string) *cobra.Command {
	tokens := &cobra.Command{Use: "tokens", Short: "Manage provisioning tokens"}

	var roles []string
	var ttl time.Duration
	var uses int
	var joinAddr string
	add := &cobra.Command{Use: "add", Short: "Create a join token", RunE: func(cmd *cobra.Command, _ []string) error {
		full, name, spec, err := token.Generate(roles, ttl, uses)
		if err != nil {
			return err
		}
		c, err := dial(*addr, *credDir, *serverName)
		if err != nil {
			return err
		}
		defer c.Close()
		if _, err := resourceClient(c).Apply(cmd.Context(), &apiv1.ApplyRequest{
			Resource: &apiv1.Resource{Kind: token.Kind, Name: name, Spec: spec}}); err != nil {
			return err
		}
		pin, err := caPinFromFile(filepath.Join(*credDir, "ca.crt"))
		if err != nil {
			return err
		}
		fmt.Printf("token %s created (roles=%v ttl=%s uses=%d)\n\n", name, roles, ttl, uses)
		fmt.Printf("Agent join config:\n  join-address: %s\n  ca-pin:       %s\n  token:        %s\n", joinAddr, pin, full)
		return nil
	}}
	add.Flags().StringSliceVar(&roles, "roles", []string{"host"}, "roles to grant")
	add.Flags().DurationVar(&ttl, "ttl", time.Hour, "token validity")
	add.Flags().IntVar(&uses, "uses", 1, "how many joins the token permits")
	add.Flags().StringVar(&joinAddr, "join-address", "127.0.0.1:8443", "join listener the agent should dial")

	ls := &cobra.Command{Use: "ls", Short: "List join tokens", RunE: func(cmd *cobra.Command, _ []string) error {
		c, err := dial(*addr, *credDir, *serverName)
		if err != nil {
			return err
		}
		defer c.Close()
		resp, err := resourceClient(c).List(cmd.Context(), &apiv1.ListRequest{Kind: token.Kind})
		if err != nil {
			return err
		}
		for _, r := range resp.Resources {
			var pt token.ProvisionToken
			_ = json.Unmarshal(r.Spec, &pt)
			fmt.Printf("%s\troles=%v\texpires=%s\tuses=%d\n", r.Name, pt.Roles, pt.ExpiresAt.Format(time.RFC3339), pt.UsesRemaining)
		}
		return nil
	}}

	tokens.AddCommand(add, ls)
	return tokens
}

func newCAPinCmd(credDir *string) *cobra.Command {
	return &cobra.Command{Use: "ca-pin", Short: "Print the control-plane CA pin", RunE: func(cmd *cobra.Command, _ []string) error {
		pin, err := caPinFromFile(filepath.Join(*credDir, "ca.crt"))
		if err != nil {
			return err
		}
		fmt.Println(pin)
		return nil
	}}
}
```

Register in `cmd/ochctl/main.go`: the persistent flags `addr`, `credDir`, `serverName` are declared as locals in `main()` — pass their addresses. After `root.AddCommand(apply, get, list, watch)` add:
```go
	root.AddCommand(newTokensCmd(&addr, &credDir, &serverName), newCAPinCmd(&credDir))
```

- [ ] **Step 2: Verify** — `go build ./... && ./bin/ochctl tokens add --help && ./bin/ochctl ca-pin --help` (build via `make build`). `go vet ./...`, `gofmt -l .` clean.

- [ ] **Step 3: Checkpoint** — stop for review.

---

## Task 3: `JoinService` proto + codegen

**Files:** Create `proto/ochyros/v1/join.proto`; Modify generated `internal/api/...`; Test `internal/api/join_test.go`

**Interfaces:**
- Produces: `apiv1.JoinService{Join}`, `apiv1.JoinRequest{Token string; Csr []byte; HostId string; Labels map[string]string}`, `apiv1.JoinResponse{CertPem, ChainPem, CaBundlePem []byte}`; `apiv1.NewJoinServiceClient`, `apiv1.RegisterJoinServiceServer`, `apiv1.UnimplementedJoinServiceServer`.

- [ ] **Step 1: Write the proto**

```proto
// proto/ochyros/v1/join.proto
syntax = "proto3";
package ochyros.v1;
option go_package = "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1;apiv1";

message JoinRequest  { string token = 1; bytes csr = 2; string host_id = 3; map<string,string> labels = 4; }
message JoinResponse { bytes cert_pem = 1; bytes chain_pem = 2; bytes ca_bundle_pem = 3; }

service JoinService { rpc Join(JoinRequest) returns (JoinResponse); }
```

- [ ] **Step 2: Generate**

The M2a `buf.gen.yaml` uses LOCAL plugins (per M2a ruling R4). Ensure they're installed, then generate:
```
go install google.golang.org/protobuf/cmd/protoc-gen-go@latest
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest
make proto
```
Expected: `internal/api/ochyros/v1/join.pb.go` and `join_grpc.pb.go` appear; `go build ./internal/api/...` succeeds. Do NOT hand-write the generated files.

- [ ] **Step 3: Round-trip smoke test**

```go
// internal/api/join_test.go
package api_test

import (
	"testing"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"google.golang.org/protobuf/proto"
)

func TestJoinRoundTrip(t *testing.T) {
	in := &apiv1.JoinRequest{Token: "id.secret", Csr: []byte{1, 2, 3}, HostId: "node-1"}
	b, err := proto.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out apiv1.JoinRequest
	if err := proto.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.Token != "id.secret" || out.HostId != "node-1" || len(out.Csr) != 3 {
		t.Fatalf("round-trip mismatch: %+v", &out)
	}
}
```

- [ ] **Step 4: Run** — `go test ./internal/api/` → PASS; `go build ./...` OK.

- [ ] **Step 5: Checkpoint** — stop for review (generated `.pb.go` is machine output — review the `.proto` + smoke test, not the generated code).

---

## Task 4: `internal/join` — JoinService server (+ `ca.CA.TrustDomain()`)

**Files:** Create `internal/join/server.go`, `internal/join/server_test.go`; Modify `internal/ca/ca.go` (add `TrustDomain()`)

**Interfaces:**
- Consumes: `token.Validate`/`token.Kind`, `ca.CA` (`SignHost`, `TrustBundlePEM`, new `TrustDomain`), `identity.SpiffeID`, `backend.Backend`, generated `apiv1`.
- Produces:
  - `func (ca *CA) TrustDomain() string` (in `internal/ca`)
  - `func ServerTLS(caObj *ca.CA, serverCertPEM, serverKeyPEM []byte) (*tls.Config, error)` — presents the server cert, `ClientAuth: NoClientCert`
  - `func New(b backend.Backend, caObj *ca.CA, serverTLS *tls.Config) *grpc.Server` — registers only `JoinService`
  - (internal) `type server struct{...}` implementing `apiv1.JoinServiceServer`

- [ ] **Step 1: Add the `TrustDomain` accessor to `internal/ca/ca.go`**

```go
// TrustDomain returns the CA's trust domain (the DNS-format name set at Open).
func (ca *CA) TrustDomain() string { return ca.trustDomain }
```
(Place beside the existing `TrustBundle`/`TrustBundlePEM` methods. `ca.trustDomain` already exists on the struct.)

- [ ] **Step 2: Write the failing tests**

```go
// internal/join/server_test.go
package join

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
	"time"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"github.com/zufardhiyaulhaq/ochyros/internal/token"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func fixtures(t *testing.T) (*server, backend.Backend, *ca.CA) {
	t.Helper()
	caObj, err := ca.Open(t.TempDir(), "ochyros.acme.example")
	if err != nil {
		t.Fatal(err)
	}
	b, err := backend.OpenSQLite("file::memory:?cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return &server{b: b, ca: caObj}, b, caObj
}

func makeCSR(t *testing.T, cn string) []byte {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}, priv)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func storeToken(t *testing.T, b backend.Backend) string {
	t.Helper()
	full, name, spec, _ := token.Generate([]string{"host"}, time.Hour, 1)
	if _, err := b.Apply(context.Background(), backend.Resource{Kind: token.Kind, Name: name, Spec: spec}, 0); err != nil {
		t.Fatal(err)
	}
	return full
}

func TestJoinIssuesVerifiableHostCert(t *testing.T) {
	s, b, caObj := fixtures(t)
	full := storeToken(t, b)
	resp, err := s.Join(context.Background(), &apiv1.JoinRequest{Token: full, Csr: makeCSR(t, "n1"), HostId: "n1"})
	if err != nil {
		t.Fatal(err)
	}
	leaf := parseLeaf(t, resp.CertPem)
	// chains to root via chain
	roots := x509.NewCertPool()
	for _, c := range caObj.TrustBundle() {
		roots.AddCert(c)
	}
	inter := x509.NewCertPool()
	inter.AddCert(parseLeaf(t, resp.ChainPem))
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("issued cert does not chain: %v", err)
	}
	want := identity.SpiffeID{TrustDomain: "ochyros.acme.example", Kind: "host", ID: "n1"}
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != want.String() {
		t.Fatalf("bad SPIFFE SAN: %v", leaf.URIs)
	}
}

func TestJoinBadTokenIsGeneric(t *testing.T) {
	s, _, _ := fixtures(t)
	_, err := s.Join(context.Background(), &apiv1.JoinRequest{Token: "no.token", Csr: makeCSR(t, "n1"), HostId: "n1"})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("want PermissionDenied, got %v", err)
	}
}

func TestJoinBadCSRSignature(t *testing.T) {
	s, b, _ := fixtures(t)
	full := storeToken(t, b)
	csr := makeCSR(t, "n1")
	csr[len(csr)-1] ^= 0xff // corrupt the signature
	_, err := s.Join(context.Background(), &apiv1.JoinRequest{Token: full, Csr: csr, HostId: "n1"})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("want InvalidArgument, got %v", err)
	}
}

func TestJoinBadHostID(t *testing.T) {
	s, b, _ := fixtures(t)
	full := storeToken(t, b)
	_, err := s.Join(context.Background(), &apiv1.JoinRequest{Token: full, Csr: makeCSR(t, "x"), HostId: "Bad/ID"})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("want InvalidArgument, got %v", err)
	}
}

func parseLeaf(t *testing.T, pemBytes []byte) *x509.Certificate {
	t.Helper()
	blk, _ := pemDecode(pemBytes)
	c, err := x509.ParseCertificate(blk)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
```

> The test uses a tiny `pemDecode` helper returning the first block's DER; the implementer adds it to the test file: `func pemDecode(b []byte) ([]byte, []byte) { blk, _ := pem.Decode(b); return blk.Bytes, nil }` (import `encoding/pem`). Note `TestJoinBadHostID` orders token-validate before host_id — since the token is validated (and consumed) first per the spec, this test's token is spent; that's fine, the test only asserts the InvalidArgument code.

- [ ] **Step 3: Run to verify fail** — `go test ./internal/join/` → FAIL (undefined `server`).

- [ ] **Step 4: Implement the server**

```go
// internal/join/server.go
package join

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"log"
	"regexp"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"github.com/zufardhiyaulhaq/ochyros/internal/token"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

var hostIDRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?$`)

type server struct {
	apiv1.UnimplementedJoinServiceServer
	b  backend.Backend
	ca *ca.CA
}

func ServerTLS(caObj *ca.CA, serverCertPEM, serverKeyPEM []byte) (*tls.Config, error) {
	cert, err := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert},
		ClientAuth:       tls.NoClientCert, // token-authenticated; no client cert
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}, nil
}

func New(b backend.Backend, caObj *ca.CA, serverTLS *tls.Config) *grpc.Server {
	s := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)))
	apiv1.RegisterJoinServiceServer(s, &server{b: b, ca: caObj})
	return s
}

func (s *server) Join(ctx context.Context, req *apiv1.JoinRequest) (*apiv1.JoinResponse, error) {
	// 1. token: validate + atomically consume. Generic error, no oracle.
	if _, err := token.Validate(ctx, s.b, req.Token); err != nil {
		log.Printf("join method=token host_id=%q result=denied reason=token", req.HostId)
		return nil, status.Error(codes.PermissionDenied, "join denied")
	}
	// 2. CSR: parse + verify self-signature (proof of possession).
	csr, err := x509.ParseCertificateRequest(req.Csr)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid CSR")
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid CSR signature")
	}
	// 3. host_id shape.
	if !hostIDRe.MatchString(req.HostId) {
		return nil, status.Error(codes.InvalidArgument, "invalid host_id")
	}
	// 4. sign a host cert for spiffe://<td>/host/<host_id> — only the CSR's public key is used.
	id := identity.SpiffeID{TrustDomain: s.ca.TrustDomain(), Kind: "host", ID: req.HostId}
	bundle, err := s.ca.SignHost(ca.HostCertRequest{PublicKey: csr.PublicKey, ID: id})
	if err != nil {
		log.Printf("join method=token host_id=%q result=error reason=sign", req.HostId)
		return nil, status.Error(codes.Internal, "issuance failed")
	}
	log.Printf("join method=token host_id=%q spiffe=%s result=ok", req.HostId, id.String())
	return &apiv1.JoinResponse{CertPem: bundle.CertPEM, ChainPem: bundle.ChainPEM, CaBundlePem: s.ca.TrustBundlePEM()}, nil
}
```

- [ ] **Step 5: Run to verify pass** — `go test -race ./internal/join/ ./internal/ca/` → PASS. `CGO_ENABLED=0 go build ./...` OK; `gofmt`/`vet` clean.

- [ ] **Step 6: Checkpoint** — stop for review (security-critical: generic errors, POP via CSR, SignHost only from the CSR public key, token consumed before signing).

---

## Task 5: wire the `:8443` join listener into `ochyros auth`

**Files:** Modify `cmd/ochyros/auth.go`

**Interfaces:** Consumes `join.ServerTLS`, `join.New`; the existing `auth.RunBootstrap`/`auth.ServerTLS`/`auth.New`, `backend.OpenSQLite`.

- [ ] **Step 1: Add the join listener (no unit test — Task 8 integration covers it; smoke via build + --help)**

Modify `newAuthCmd()` in `cmd/ochyros/auth.go`:
- add a flag `joinListen` (`--join-listen`, default `127.0.0.1:8443`);
- reuse the already-read `serverCert`/`serverKey` for a join TLS config;
- build + serve the join gRPC server on its own listener; shut down both on ctx cancel.

Replace the block from `tlsCfg, err := auth.ServerTLS(...)` through `return srv.Serve(lis)` with:

```go
			tlsCfg, err := auth.ServerTLS(caObj, serverCert, serverKey)
			if err != nil {
				return err
			}
			joinTLS, err := join.ServerTLS(caObj, serverCert, serverKey)
			if err != nil {
				return err
			}
			mtlsSrv := auth.New(be, caObj, tlsCfg)
			joinSrv := join.New(be, caObj, joinTLS)

			mtlsLis, err := net.Listen("tcp", listen)
			if err != nil {
				return err
			}
			joinLis, err := net.Listen("tcp", joinListen)
			if err != nil {
				mtlsLis.Close()
				return err
			}
			go func() {
				<-cmd.Context().Done()
				mtlsSrv.GracefulStop()
				joinSrv.GracefulStop()
			}()
			errc := make(chan error, 2)
			go func() { errc <- serveGRPC(mtlsSrv, mtlsLis) }()
			go func() { errc <- serveGRPC(joinSrv, joinLis) }()
			if err := <-errc; err != nil {
				return err
			}
			return nil
```

Add a small helper in the same file (grpc.ErrServerStopped on graceful stop is clean, per the M2a shutdown convention):
```go
func serveGRPC(s *grpc.Server, lis net.Listener) error {
	if err := s.Serve(lis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
		return err
	}
	return nil
}
```
Add the flag near the other flags:
```go
	cmd.Flags().StringVar(&joinListen, "join-listen", "127.0.0.1:8443", "one-way-TLS join listener")
```
and declare `joinListen` in the `var listen, dataDir, ...` line. Ensure imports include `errors`, `net`, `google.golang.org/grpc`, and `github.com/zufardhiyaulhaq/ochyros/internal/join`.

- [ ] **Step 2: Verify** — `make build && ./bin/ochyros auth --help` shows `--join-listen`; `go build ./...`, `go vet ./...`, `gofmt -l .` clean.

- [ ] **Step 3: Checkpoint** — stop for review.

---

## Task 6: `internal/enroll` — CA-pin verify, CSR, `EnsureIdentity`

**Files:** Create `internal/enroll/pin.go`, `internal/enroll/enroll.go`, `internal/enroll/enroll_test.go`

**Interfaces:**
- Consumes: generated `apiv1` (`JoinServiceClient`, `JoinRequest`), grpc/credentials, stdlib crypto.
- Produces:
  - `func verifyPinned(pins []string) func(rawCerts [][]byte, _ [][]*x509.Certificate) error` (unexported; tested in-package)
  - `type Config struct { Address string; CAPins []string; Token, HostID, IdentityDir string }`
  - `type Identity struct { CertPEM, KeyPEM, CABundlePEM []byte; TLS tls.Certificate }`
  - `func WriteIdentity(dir string, certPEM, keyPEM, caPEM []byte) error`
  - `func LoadIdentity(dir string) (*Identity, error)`
  - `func EnsureIdentity(ctx context.Context, cfg Config) (*Identity, error)`

- [ ] **Step 1: Write the failing tests** (pieces: pin verify, identity roundtrip, CSR shape — full `EnsureIdentity` is exercised in Task 8)

```go
// internal/enroll/enroll_test.go
package enroll

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
)

func pinOf(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestVerifyPinnedAcceptsRootRejectsForeign(t *testing.T) {
	caObj, err := ca.Open(t.TempDir(), "ochyros.acme.example")
	if err != nil {
		t.Fatal(err)
	}
	root := caObj.TrustBundle()[0]
	// Simulate the server presenting leaf+intermediate (host cert bundle).
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	b, err := caObj.SignHost(ca.HostCertRequest{PublicKey: pub, ID: mustID("ochyros.acme.example", "host", "srv")})
	if err != nil {
		t.Fatal(err)
	}
	leaf := derOf(t, b.CertPEM)
	inter := derOf(t, b.ChainPEM)

	// correct pin (the root) accepts
	if err := verifyPinned([]string{pinOf(root)})([][]byte{leaf, inter}, nil); err != nil {
		t.Fatalf("correct pin rejected: %v", err)
	}
	// wrong pin rejects
	if err := verifyPinned([]string{"sha256:deadbeef"})([][]byte{leaf, inter}, nil); err == nil {
		t.Fatal("wrong pin accepted")
	}
}

func TestIdentityRoundTrip(t *testing.T) {
	caObj, _ := ca.Open(t.TempDir(), "ochyros.acme.example")
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	b, _ := caObj.SignHost(ca.HostCertRequest{PublicKey: pub, ID: mustID("ochyros.acme.example", "host", "n1")})
	// a valid keypair is needed for LoadIdentity's X509KeyPair; generate via generateCSR
	csrDER, keyPEM, err := generateCSR("n1")
	if err != nil {
		t.Fatal(err)
	}
	_ = csrDER
	// sign THAT key so cert+key match
	blk, _ := pemBlock(b.CertPEM)
	_ = blk
	dir := t.TempDir()
	// Re-issue against the CSR's public key so cert and keyPEM correspond.
	csr, _ := x509.ParseCertificateRequest(csrDER)
	b2, _ := caObj.SignHost(ca.HostCertRequest{PublicKey: csr.PublicKey, ID: mustID("ochyros.acme.example", "host", "n1")})
	certChain := append(append([]byte{}, b2.CertPEM...), b2.ChainPEM...)
	if err := WriteIdentity(dir, certChain, keyPEM, caObj.TrustBundlePEM()); err != nil {
		t.Fatal(err)
	}
	id, err := LoadIdentity(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if id.TLS.Certificate == nil {
		t.Fatal("loaded identity has no TLS cert")
	}
	if fi, _ := os.Stat(filepath.Join(dir, "tls.key")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("tls.key perms = %v, want 0600", fi.Mode().Perm())
	}
}
```

> The implementer adds tiny test helpers to the file: `mustID(td,k,id)` returning `identity.SpiffeID{td,k,id}` (import `internal/identity`), `derOf(t, pemBytes)` returning the first PEM block's DER bytes, and `pemBlock` similarly (import `encoding/pem`). Keep them minimal.

- [ ] **Step 2: Run to verify fail** — `go test ./internal/enroll/` → FAIL (undefined).

- [ ] **Step 3: Implement `pin.go`**

```go
// internal/enroll/pin.go
package enroll

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"slices"
)

// verifyPinned is a tls.Config.VerifyPeerCertificate that trusts ONLY the pinned
// CA: it builds a root pool from pinned certs found in the presented chain and
// requires the leaf to actually chain to one. "Present in the chain" is not enough.
func verifyPinned(pins []string) func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		var chain []*x509.Certificate
		for _, der := range rawCerts {
			c, err := x509.ParseCertificate(der)
			if err != nil {
				return err
			}
			chain = append(chain, c)
		}
		if len(chain) == 0 {
			return fmt.Errorf("enroll: server presented no certificate")
		}
		roots := x509.NewCertPool()
		for _, c := range chain {
			sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
			if slices.Contains(pins, "sha256:"+hex.EncodeToString(sum[:])) {
				roots.AddCert(c)
			}
		}
		if len(roots.Subjects()) == 0 {
			return fmt.Errorf("enroll: no pinned CA in presented chain — refusing to join")
		}
		inter := x509.NewCertPool()
		for _, c := range chain[1:] {
			inter.AddCert(c)
		}
		if _, err := chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter}); err != nil {
			return fmt.Errorf("enroll: server cert does not chain to a pinned CA: %w", err)
		}
		return nil
	}
}
```

- [ ] **Step 4: Implement `enroll.go`**

```go
// internal/enroll/enroll.go
package enroll

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"os"
	"path/filepath"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

type Config struct {
	Address     string
	CAPins      []string
	Token       string
	HostID      string
	IdentityDir string
}

type Identity struct {
	CertPEM, KeyPEM, CABundlePEM []byte
	TLS                          tls.Certificate
}

// generateCSR makes an Ed25519 key and a self-signed PKCS#10 CSR (proof of possession).
func generateCSR(hostID string) (csrDER, keyPEM []byte, err error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csrDER, err = x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: hostID}}, priv)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	return csrDER, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

func WriteIdentity(dir string, certPEM, keyPEM, caPEM []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "tls.crt"), certPEM, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "tls.key"), keyPEM, 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "ca.crt"), caPEM, 0o644)
}

func LoadIdentity(dir string) (*Identity, error) {
	certPEM, err := os.ReadFile(filepath.Join(dir, "tls.crt"))
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, "tls.key"))
	if err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return nil, err
	}
	tc, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &Identity{CertPEM: certPEM, KeyPEM: keyPEM, CABundlePEM: caPEM, TLS: tc}, nil
}

// EnsureIdentity loads the persisted identity, or joins to obtain one.
func EnsureIdentity(ctx context.Context, cfg Config) (*Identity, error) {
	if _, err := os.Stat(filepath.Join(cfg.IdentityDir, "tls.crt")); err == nil {
		return LoadIdentity(cfg.IdentityDir)
	}
	csrDER, keyPEM, err := generateCSR(cfg.HostID)
	if err != nil {
		return nil, err
	}
	tc := &tls.Config{
		MinVersion:            tls.VersionTLS13,
		InsecureSkipVerify:    true, // default verification off; verifyPinned below is the check
		VerifyPeerCertificate: verifyPinned(cfg.CAPins),
		ServerName:            "localhost",
		CurvePreferences:      []tls.CurveID{tls.X25519MLKEM768},
	}
	conn, err := grpc.NewClient(cfg.Address, grpc.WithTransportCredentials(credentials.NewTLS(tc)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	resp, err := apiv1.NewJoinServiceClient(conn).Join(ctx, &apiv1.JoinRequest{
		Token: cfg.Token, Csr: csrDER, HostId: cfg.HostID})
	if err != nil {
		return nil, err
	}
	certChain := append(append([]byte{}, resp.CertPem...), resp.ChainPem...)
	if err := WriteIdentity(cfg.IdentityDir, certChain, keyPEM, resp.CaBundlePem); err != nil {
		return nil, err
	}
	return LoadIdentity(cfg.IdentityDir)
}
```

- [ ] **Step 5: Run to verify pass** — `go test -race ./internal/enroll/` → PASS; build/vet/gofmt clean.

- [ ] **Step 6: Checkpoint** — stop for review (security-critical: `verifyPinned` must reject a foreign cert and a wrong pin; `InsecureSkipVerify:true` is intentional and paired with `VerifyPeerCertificate`).

---

## Task 7: `ochyros join` subcommand

**Files:** Create `cmd/ochyros/join.go`; Modify `cmd/ochyros/main.go` (register `newJoinCmd()`)

**Interfaces:** Consumes `enroll.EnsureIdentity`/`enroll.Config`/`enroll.Identity`, generated `apiv1` (`ResourceServiceClient`), grpc/credentials, `token.Kind`.

- [ ] **Step 1: Implement (smoke via build + --help; end-to-end in Task 8)**

```go
// cmd/ochyros/join.go
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/zufardhiyaulhaq/ochyros/internal/enroll"
	"github.com/zufardhiyaulhaq/ochyros/internal/token"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func newJoinCmd() *cobra.Command {
	var cfg enroll.Config
	var authAddr string
	cmd := &cobra.Command{
		Use:   "join",
		Short: "Enroll this agent (obtain a host identity) and prove it over mTLS",
		RunE: func(cmd *cobra.Command, _ []string) error {
			id, err := enroll.EnsureIdentity(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			fmt.Printf("enrolled: identity written to %s\n", cfg.IdentityDir)

			// Prove the new identity works on the mTLS listener.
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(id.CABundlePEM)
			tc := &tls.Config{
				MinVersion:       tls.VersionTLS13,
				Certificates:     []tls.Certificate{id.TLS},
				RootCAs:          pool,
				ServerName:       "localhost",
				CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			}
			conn, err := grpc.NewClient(authAddr, grpc.WithTransportCredentials(credentials.NewTLS(tc)))
			if err != nil {
				return err
			}
			defer conn.Close()
			if _, err := apiv1.NewResourceServiceClient(conn).List(cmd.Context(), &apiv1.ListRequest{Kind: token.Kind}); err != nil {
				return fmt.Errorf("mTLS proof call failed: %w", err)
			}
			fmt.Println("mTLS proof: authenticated ResourceService call succeeded")
			return nil
		},
	}
	cmd.Flags().StringVar(&cfg.Address, "join-address", "127.0.0.1:8443", "join listener")
	cmd.Flags().StringArrayVar(&cfg.CAPins, "ca-pin", nil, "pinned CA (sha256:...); repeatable")
	cmd.Flags().StringVar(&cfg.Token, "token", "", "join token (id.secret)")
	cmd.Flags().StringVar(&cfg.HostID, "host-id", "", "stable host id for this agent")
	cmd.Flags().StringVar(&cfg.IdentityDir, "identity-dir", "./identity", "where to persist the host identity")
	cmd.Flags().StringVar(&authAddr, "auth-address", "127.0.0.1:8444", "mTLS listener for the proof call")
	cmd.MarkFlagRequired("token")
	cmd.MarkFlagRequired("host-id")
	cmd.MarkFlagRequired("ca-pin")
	return cmd
}
```

Register in `cmd/ochyros/main.go` `newRootCmd()`: add `newJoinCmd()` to the `AddCommand(...)` list (now `newProxyCmd(), newAgentCmd(), newGenCertsCmd(), newAuthCmd(), newJoinCmd()`).

- [ ] **Step 2: Verify** — `make build && ./bin/ochyros join --help` lists the flags; `go build ./...`, `go vet ./...`, `gofmt -l .` clean.

- [ ] **Step 3: Checkpoint** — stop for review.

---

## Task 8: end-to-end integration test + demo doc

**Files:** Create `internal/join/integration_test.go`, `docs/demo/m2b-enrollment.md`

**Interfaces:** Consumes everything above.

- [ ] **Step 1: Write the integration test (the M2b acceptance, in code)**

```go
// internal/join/integration_test.go
package join_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/zufardhiyaulhaq/ochyros/internal/auth"
	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
	"github.com/zufardhiyaulhaq/ochyros/internal/enroll"
	"github.com/zufardhiyaulhaq/ochyros/internal/join"
	"github.com/zufardhiyaulhaq/ochyros/internal/token"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func TestEnrollEndToEnd(t *testing.T) {
	dir := t.TempDir()
	caObj, err := auth.RunBootstrap(auth.Bootstrap{
		CADir: filepath.Join(dir, "ca"), OutDir: filepath.Join(dir, "out"), TrustDomain: "ochyros.acme.example"})
	if err != nil {
		t.Fatal(err)
	}
	be, _ := backend.OpenSQLite("file::memory:?cache=shared")
	defer be.Close()

	// create + store a single-use token (what `ochctl tokens add` does)
	full, name, spec, _ := token.Generate([]string{"host"}, time.Hour, 1)
	if _, err := be.Apply(context.Background(), backend.Resource{Kind: token.Kind, Name: name, Spec: spec}, 0); err != nil {
		t.Fatal(err)
	}

	sc, _ := os.ReadFile(filepath.Join(dir, "out", "server.crt"))
	sk, _ := os.ReadFile(filepath.Join(dir, "out", "server.key"))

	// mTLS listener (:8444 role)
	mtlsTLS, _ := auth.ServerTLS(caObj, sc, sk)
	mtlsSrv := auth.New(be, caObj, mtlsTLS)
	mtlsLis, _ := net.Listen("tcp", "127.0.0.1:0")
	go mtlsSrv.Serve(mtlsLis)
	defer mtlsSrv.GracefulStop()

	// join listener (:8443 role)
	joinTLS, _ := join.ServerTLS(caObj, sc, sk)
	joinSrv := join.New(be, caObj, joinTLS)
	joinLis, _ := net.Listen("tcp", "127.0.0.1:0")
	go joinSrv.Serve(joinLis)
	defer joinSrv.GracefulStop()

	pin := caPin(t, caObj.TrustBundlePEM())
	idDir := filepath.Join(dir, "agent-identity")

	// AGENT: enroll with only {address, pin, token, host_id}
	id, err := enroll.EnsureIdentity(context.Background(), enroll.Config{
		Address: joinLis.Addr().String(), CAPins: []string{pin}, Token: full, HostID: "n1", IdentityDir: idDir})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if _, err := os.Stat(filepath.Join(idDir, "tls.crt")); err != nil {
		t.Fatal("identity not persisted")
	}

	// PROOF: the new identity authenticates on the mTLS listener
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(id.CABundlePEM)
	conn, _ := grpc.NewClient(mtlsLis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{id.TLS}, RootCAs: pool,
		ServerName: "localhost", CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})))
	defer conn.Close()
	if _, err := apiv1.NewResourceServiceClient(conn).List(context.Background(), &apiv1.ListRequest{Kind: token.Kind}); err != nil {
		t.Fatalf("mTLS proof call failed: %v", err)
	}

	// NEGATIVE 1: the single-use token is spent — a fresh join with it fails
	if _, err := enroll.EnsureIdentity(context.Background(), enroll.Config{
		Address: joinLis.Addr().String(), CAPins: []string{pin}, Token: full, HostID: "n2",
		IdentityDir: filepath.Join(dir, "agent2")}); err == nil {
		t.Fatal("replayed single-use token must fail")
	}

	// NEGATIVE 2: a wrong CA pin makes the agent refuse to join
	full2, name2, spec2, _ := token.Generate([]string{"host"}, time.Hour, 1)
	be.Apply(context.Background(), backend.Resource{Kind: token.Kind, Name: name2, Spec: spec2}, 0)
	if _, err := enroll.EnsureIdentity(context.Background(), enroll.Config{
		Address: joinLis.Addr().String(), CAPins: []string{"sha256:deadbeef"}, Token: full2, HostID: "n3",
		IdentityDir: filepath.Join(dir, "agent3")}); err == nil {
		t.Fatal("wrong CA pin must make the agent refuse to join")
	}
}

func caPin(t *testing.T, caPEM []byte) string {
	t.Helper()
	blk, _ := pemBlk(caPEM)
	c, err := x509.ParseCertificate(blk)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:])
}
```

> Add a `pemBlk(b []byte) ([]byte, []byte)` helper in the test (import `encoding/pem`) returning the first block DER. NOTE the gRPC watch-subscription-barrier lesson from M2a does not apply here (no watch), but if `EnsureIdentity` ever flakes on connection timing, it's the client dialing a real listener — not a race; investigate rather than adding sleeps.

- [ ] **Step 2: Run** — `go test -race ./internal/join/` → PASS. Then the whole suite: `go test -race ./...`, `CGO_ENABLED=0 go build ./...`, `go vet ./...`, `gofmt -l .` empty.

- [ ] **Step 3: Smoke the real binaries + write the demo**

Build `bin/ochyros` + `bin/ochctl`, then (using `/tmp` dirs OUTSIDE the repo):
```
./bin/ochyros auth --trust-domain ochyros.local \
    --ca-dir /tmp/ochb-ca --bootstrap-out /tmp/ochb-boot --data /tmp/ochb.db \
    --listen 127.0.0.1:8444 --join-listen 127.0.0.1:8443 &
sleep 1
./bin/ochctl --creds /tmp/ochb-boot tokens add --roles host --ttl 1h --uses 1   # prints token + ca-pin + join-address
# paste those into:
./bin/ochyros join --join-address 127.0.0.1:8443 --auth-address 127.0.0.1:8444 \
    --ca-pin <PIN> --token <TOKEN> --host-id demo-node-1 --identity-dir /tmp/ochb-id
# then show the consumed token failing on a second join:
./bin/ochyros join --ca-pin <PIN> --token <TOKEN> --host-id demo-node-2 --identity-dir /tmp/ochb-id2   # fails
```
Capture the REAL output into `docs/demo/m2b-enrollment.md` (read `docs/demo/m2a-controlplane.md` first for tone). Kill the auth server and delete `/tmp/ochb-*` afterward. Confirm `git status --short` shows only the two new files (plus the expected untracked M2b source) — NO runtime artifacts in the repo.

- [ ] **Step 4: Checkpoint** — **M2b complete** when the suite is green, the agent enrolls with only `{address, pin, token, host_id}` and proves the cert over mTLS, and both negatives (spent token, wrong pin) hold.

---

## Self-Review

**Spec coverage:** ProvisionToken + hashed secret + CAS consume (T1); `ochctl tokens add/ls` + `ca-pin` (T2); Join proto (T3); JoinService server + CSR/POP + SignHost + generic errors + audit log + `ca.TrustDomain()` (T4); `:8443` one-way-TLS listener wired into `auth` (T5); CA-pin verify + CSR + identity persistence + `EnsureIdentity` (T6); `ochyros join` + mTLS proof (T7); end-to-end acceptance + negatives + demo (T8). Every spec §2–§9 element maps to a task. Attestation methods, proxy-fronted join, renewal, RBAC are out of scope (spec §1) — no task, correct.

**Placeholder scan:** No TBD/TODO. Test-helper notes (T4 `pemDecode`, T6 `mustID`/`derOf`, T8 `pemBlk`) name the exact small helper to add — deliberate, not vague.

**Type consistency:** `token.Kind="token"`, `token.Generate(roles,ttl,uses)→(full,name,spec,err)`, `token.Validate(ctx,b,full)→(*ProvisionToken,err)` consistent T1↔T2↔T4↔T8. `apiv1.JoinRequest{Token,Csr,HostId,Labels}`/`JoinResponse{CertPem,ChainPem,CaBundlePem}` consistent T3↔T4↔T6↔T8. `join.ServerTLS(caObj,cert,key)`/`join.New(b,caObj,tls)` consistent T4↔T5↔T8. `enroll.Config{Address,CAPins,Token,HostID,IdentityDir}`/`EnsureIdentity`/`Identity{...,TLS}` consistent T6↔T7↔T8. `ca.CA.TrustDomain()` defined T4, used T4. `caPinFromFile`/`caPin` compute `sha256(RawSubjectPublicKeyInfo)` identically in T2/T8. SPIFFE `host` kind + host_id regex consistent T4↔spec.
