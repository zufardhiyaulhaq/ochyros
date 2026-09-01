# M2a — Control-Plane Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Stand up the `ochyros auth` control plane — a `Backend` with a resumable revision-log watch stream (SQLite), an embedded two-tier CA issuing SPIFFE-identity certs, and an mTLS gRPC service (`ResourceService` + `WatchService`) with a self-minting bootstrap — driven by a minimal `ochctl`.

**Architecture:** New highest-trust `ochyros auth` role. All logic in `internal/` (`identity`, `backend`, `ca`, `auth`, generated `api`); `cmd/` is thin. Backend is SQLite (pure-Go driver) with an in-process broadcast watch; the CA is file-backed `crypto.Signer` (tier 0); `auth` terminates the caller's mTLS itself and bootstraps its own CA + server cert + admin credential.

**Tech Stack:** Go 1.25, `google.golang.org/grpc` + `google.golang.org/protobuf`, `modernc.org/sqlite` (pure-Go), stdlib `crypto/x509`/`crypto/ecdsa`/`crypto/ed25519`/`crypto/tls`, `spf13/cobra`.

**Spec:** `docs/superpowers/specs/2026-09-01-m2a-control-plane-design.md` (read it alongside this plan).

## Global Constraints

- **DO NOT run `git commit` or `git add`.** The user manages version control manually. Every task ends with a **Checkpoint** (stop for review), not a commit.
- **Module:** `github.com/zufardhiyaulhaq/ochyros`, **go 1.25**.
- **`CGO_ENABLED=0` must build** — use `modernc.org/sqlite` (pure-Go), never `mattn/go-sqlite3`.
- **Every package has unit tests; `go test -race ./...` must stay green; `gofmt -l .` empty; `go vet ./...` clean.**
- **Trust domain** is a DNS-format string, set once at bootstrap, immutable (D-25a).
- **CA:** two-tier (root → host/user intermediates → leaves); leaves **Ed25519**, CA **ECDSA P-384**; leaf `IsCA:false`,`MaxPathLen:0`; serial ≥64 bits from `crypto/rand`; **only the public key is taken from a CSR** (D-23c); TrustBundle = the root; TTLs host 24h / user 12h.
- **`auth` terminates the caller's mTLS** and derives identity from the verified cert's SPIFFE ID (D-04). M2a authz: any valid cert from our CA is allowed (real RBAC is M4).

---

## File Structure

| File | Responsibility |
|---|---|
| `proto/ochyros/v1/*.proto` | `ochyros.v1` service + message definitions |
| `buf.yaml`, `buf.gen.yaml` | codegen config |
| `internal/api/…` | generated gRPC/protobuf (do not hand-edit) |
| `internal/identity/spiffe.go` | `SpiffeID` type, parse/format, trust-domain validation |
| `internal/backend/backend.go` | `Backend` interface, `Resource`/`Change`, `ErrConflict` |
| `internal/backend/sqlite.go` | SQLite store: schema, Apply/Get/Delete/List |
| `internal/backend/watch.go` | in-process broadcaster + `Watch` snapshot-then-stream |
| `internal/ca/custody.go` | file-backed `crypto.Signer` gen/load |
| `internal/ca/ca.go` | two-tier CA, `SignHost`/`SignUser`, templates, `TrustBundle` |
| `internal/auth/bootstrap.go` | idempotent bootstrap: mint CA + server + admin certs |
| `internal/auth/server.go` | mTLS gRPC server; `ResourceService` + `WatchService` |
| `cmd/ochyros/auth.go` | the `auth` subcommand |
| `cmd/ochctl/*.go` | `ochctl`: apply/get/list/watch over mTLS |
| `internal/auth/integration_test.go` | bootstrap → apply/get/watch → resume gap-free |
| `docs/demo/m2a-controlplane.md` | manual demo |

---

## Task 1: Proto definitions + gRPC codegen

**Files:**
- Create: `proto/ochyros/v1/resource.proto`, `proto/ochyros/v1/watch.proto`, `buf.yaml`, `buf.gen.yaml`
- Modify: `Makefile` (add `proto` target)
- Test: `internal/api/api_test.go`

**Interfaces:**
- Produces: generated package `apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"` with messages `Resource{Kind,Name string; Spec []byte; Revision int64}`, `Change{Revision int64; Kind,Name string; Value []byte; Deleted bool}`, `WatchRequest{Kinds []string; SinceRevision int64}`, `WatchEvent{...}`, `ApplyRequest`/`ApplyResponse`, `GetRequest`, `DeleteRequest`, `ListRequest`/`ListResponse`; services `ResourceService`, `WatchService`.

- [ ] **Step 1: Write the proto**

```proto
// proto/ochyros/v1/resource.proto
syntax = "proto3";
package ochyros.v1;
option go_package = "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1;apiv1";

message Resource { string kind = 1; string name = 2; bytes spec = 3; int64 revision = 4; }

message ApplyRequest  { Resource resource = 1; int64 expected_revision = 2; }
message ApplyResponse { Resource resource = 1; }
message GetRequest    { string kind = 1; string name = 2; }
message GetResponse   { Resource resource = 1; }
message DeleteRequest { string kind = 1; string name = 2; int64 expected_revision = 3; }
message DeleteResponse{}
message ListRequest   { string kind = 1; }
message ListResponse  { repeated Resource resources = 1; }

service ResourceService {
  rpc Apply(ApplyRequest) returns (ApplyResponse);
  rpc Get(GetRequest) returns (GetResponse);
  rpc Delete(DeleteRequest) returns (DeleteResponse);
  rpc List(ListRequest) returns (ListResponse);
}
```

```proto
// proto/ochyros/v1/watch.proto
syntax = "proto3";
package ochyros.v1;
option go_package = "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1;apiv1";

message Change { int64 revision = 1; string kind = 2; string name = 3; bytes value = 4; bool deleted = 5; }
message WatchRequest { repeated string kinds = 1; int64 since_revision = 2; }
message WatchEvent   { Change change = 1; }

service WatchService {
  rpc Watch(WatchRequest) returns (stream WatchEvent);
}
```

- [ ] **Step 2: Codegen config + Makefile target**

```yaml
# buf.yaml
version: v2
modules:
  - path: proto
```

```yaml
# buf.gen.yaml
version: v2
plugins:
  - remote: buf.build/protocolbuffers/go
    out: internal/api
    opt: paths=source_relative
  - remote: buf.build/grpc/go
    out: internal/api
    opt: paths=source_relative
```

Add to `Makefile`:
```makefile
proto:
	go run github.com/bufbuild/buf/cmd/buf@v1.47.2 generate
```

- [ ] **Step 3: Generate + add deps**

Run: `make proto` then `go get google.golang.org/grpc google.golang.org/protobuf && go mod tidy`
Expected: generated files appear under `internal/api/ochyros/v1/`; `go build ./internal/api/...` succeeds. (buf resolves `paths=source_relative` so files land at `internal/api/ochyros/v1/*.pb.go`.)

- [ ] **Step 4: Write a round-trip smoke test**

```go
// internal/api/api_test.go
package api_test

import (
	"testing"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"google.golang.org/protobuf/proto"
)

func TestResourceRoundTrip(t *testing.T) {
	in := &apiv1.Resource{Kind: "role", Name: "dev", Spec: []byte(`{"x":1}`), Revision: 7}
	b, err := proto.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out apiv1.Resource
	if err := proto.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.Kind != "role" || out.Name != "dev" || out.Revision != 7 || string(out.Spec) != `{"x":1}` {
		t.Fatalf("round-trip mismatch: %+v", &out)
	}
}
```

- [ ] **Step 5: Run test**

Run: `go test ./internal/api/`
Expected: PASS. Also `go build ./...` succeeds.

- [ ] **Step 6: Checkpoint** — stop for review.

---

## Task 2: `internal/identity` — SPIFFE ID + trust domain

**Files:**
- Create: `internal/identity/spiffe.go`
- Test: `internal/identity/spiffe_test.go`

**Interfaces:**
- Produces:
  - `type SpiffeID struct { TrustDomain, Kind, ID string }`
  - `func (s SpiffeID) URI() *url.URL` (→ `spiffe://<td>/<kind>/<id>`)
  - `func (s SpiffeID) String() string`
  - `func ParseSpiffeID(u *url.URL) (SpiffeID, error)`
  - `func ValidateTrustDomain(td string) error` (DNS-format, non-empty, lowercase, has a dot)

- [ ] **Step 1: Write the failing test**

```go
// internal/identity/spiffe_test.go
package identity

import (
	"net/url"
	"testing"
)

func TestSpiffeRoundTrip(t *testing.T) {
	s := SpiffeID{TrustDomain: "ochyros.acme.example", Kind: "user", ID: "alice"}
	if got := s.String(); got != "spiffe://ochyros.acme.example/user/alice" {
		t.Fatalf("String()=%q", got)
	}
	back, err := ParseSpiffeID(s.URI())
	if err != nil {
		t.Fatal(err)
	}
	if back != s {
		t.Fatalf("parse mismatch: %+v", back)
	}
}

func TestParseRejectsNonSpiffe(t *testing.T) {
	u, _ := url.Parse("https://ochyros.acme.example/user/alice")
	if _, err := ParseSpiffeID(u); err == nil {
		t.Fatal("expected error on non-spiffe scheme")
	}
}

func TestValidateTrustDomain(t *testing.T) {
	if err := ValidateTrustDomain("ochyros.acme.example"); err != nil {
		t.Fatalf("valid td rejected: %v", err)
	}
	for _, bad := range []string{"", "acme", "Acme.Example", "has space.example"} {
		if err := ValidateTrustDomain(bad); err == nil {
			t.Fatalf("bad td accepted: %q", bad)
		}
	}
}
```

- [ ] **Step 2: Run to verify fail**

Run: `go test ./internal/identity/`
Expected: FAIL (undefined `SpiffeID` etc.).

- [ ] **Step 3: Implement**

```go
// internal/identity/spiffe.go
package identity

import (
	"fmt"
	"net/url"
	"strings"
)

type SpiffeID struct {
	TrustDomain string
	Kind        string
	ID          string
}

func (s SpiffeID) URI() *url.URL {
	return &url.URL{Scheme: "spiffe", Host: s.TrustDomain, Path: "/" + s.Kind + "/" + s.ID}
}

func (s SpiffeID) String() string { return s.URI().String() }

func ParseSpiffeID(u *url.URL) (SpiffeID, error) {
	if u == nil || u.Scheme != "spiffe" {
		return SpiffeID{}, fmt.Errorf("identity: not a spiffe:// URI")
	}
	parts := strings.SplitN(strings.TrimPrefix(u.Path, "/"), "/", 2)
	if u.Host == "" || len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return SpiffeID{}, fmt.Errorf("identity: malformed spiffe id %q", u.String())
	}
	return SpiffeID{TrustDomain: u.Host, Kind: parts[0], ID: parts[1]}, nil
}

// ValidateTrustDomain enforces a DNS-format, unique, lowercase name (D-25a).
func ValidateTrustDomain(td string) error {
	if td == "" || td != strings.ToLower(td) || strings.ContainsAny(td, " \t/") {
		return fmt.Errorf("identity: trust domain must be lowercase DNS-format: %q", td)
	}
	if !strings.Contains(td, ".") {
		return fmt.Errorf("identity: trust domain must be a DNS name (contain a dot): %q", td)
	}
	return nil
}
```

- [ ] **Step 4: Run to verify pass**

Run: `go test -race ./internal/identity/`
Expected: PASS.

- [ ] **Step 5: Checkpoint** — stop for review.

---

## Task 3: `internal/backend` — interface + SQLite CRUD

**Files:**
- Create: `internal/backend/backend.go`, `internal/backend/sqlite.go`
- Test: `internal/backend/sqlite_test.go`

**Interfaces:**
- Produces:
  - `type Resource struct { Kind, Name string; Spec []byte; Revision int64 }`
  - `type Change struct { Revision int64; Kind, Name string; Value []byte; Deleted bool }`
  - `type ErrConflict struct { Current Resource }` with `Error() string`
  - `type Backend interface { Apply(ctx, Resource, expectedRev int64) (Resource, error); Get(ctx, kind, name string) (Resource, error); Delete(ctx, kind, name string, expectedRev int64) error; List(ctx, kind string) ([]Resource, error); Watch(ctx, kinds []string, since int64) ([]Resource, <-chan Change, error); Close() error }`
  - `func OpenSQLite(path string) (*SQLite, error)` (path `":memory:"` allowed; `*SQLite` implements `Backend`)
  - Sentinel `var ErrNotFound = errors.New("backend: not found")`

- [ ] **Step 1: Write the failing test**

```go
// internal/backend/sqlite_test.go
package backend

import (
	"context"
	"errors"
	"testing"
)

func newTestBackend(t *testing.T) *SQLite {
	t.Helper()
	b, err := OpenSQLite("file::memory:?cache=shared") // shared so multiple conns see it
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return b
}

func TestApplyGetListDelete(t *testing.T) {
	ctx := context.Background()
	b := newTestBackend(t)

	r1, err := b.Apply(ctx, Resource{Kind: "role", Name: "dev", Spec: []byte("a")}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if r1.Revision == 0 {
		t.Fatal("revision should be assigned")
	}
	got, err := b.Get(ctx, "role", "dev")
	if err != nil || string(got.Spec) != "a" || got.Revision != r1.Revision {
		t.Fatalf("get mismatch: %+v err=%v", got, err)
	}
	// update bumps revision monotonically
	r2, err := b.Apply(ctx, Resource{Kind: "role", Name: "dev", Spec: []byte("b")}, r1.Revision)
	if err != nil || r2.Revision <= r1.Revision {
		t.Fatalf("update revision not monotonic: %+v err=%v", r2, err)
	}
	list, err := b.List(ctx, "role")
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v %v", list, err)
	}
	if err := b.Delete(ctx, "role", "dev", r2.Revision); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Get(ctx, "role", "dev"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}

func TestApplyConflict(t *testing.T) {
	ctx := context.Background()
	b := newTestBackend(t)
	r1, _ := b.Apply(ctx, Resource{Kind: "role", Name: "dev", Spec: []byte("a")}, 0) // rev 1
	// expectedRev==0 is "no precondition" (blind create-or-update), so a stale value
	// must be NONZERO. Bump to rev 2 via a valid CAS update, then reuse the now-stale rev 1.
	r2, err := b.Apply(ctx, Resource{Kind: "role", Name: "dev", Spec: []byte("b")}, r1.Revision)
	if err != nil {
		t.Fatal(err)
	}
	_, err = b.Apply(ctx, Resource{Kind: "role", Name: "dev", Spec: []byte("c")}, r1.Revision) // stale
	var conflict *ErrConflict
	if !errors.As(err, &conflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}
	if conflict.Current.Revision != r2.Revision {
		t.Fatalf("conflict should carry current revision (%d), got %d", r2.Revision, conflict.Current.Revision)
	}
}
```

- [ ] **Step 2: Run to verify fail**

Run: `go test ./internal/backend/`
Expected: FAIL (undefined). First `go get modernc.org/sqlite && go mod tidy`.

- [ ] **Step 3: Implement the interface + errors**

```go
// internal/backend/backend.go
package backend

import (
	"context"
	"errors"
	"fmt"
)

var ErrNotFound = errors.New("backend: not found")

type Resource struct {
	Kind, Name string
	Spec       []byte
	Revision   int64
}

type Change struct {
	Revision   int64
	Kind, Name string
	Value      []byte
	Deleted    bool
}

type ErrConflict struct{ Current Resource }

func (e *ErrConflict) Error() string {
	return fmt.Sprintf("backend: revision conflict (current=%d)", e.Current.Revision)
}

type Backend interface {
	Apply(ctx context.Context, r Resource, expectedRev int64) (Resource, error)
	Get(ctx context.Context, kind, name string) (Resource, error)
	Delete(ctx context.Context, kind, name string, expectedRev int64) error
	List(ctx context.Context, kind string) ([]Resource, error)
	Watch(ctx context.Context, kinds []string, since int64) ([]Resource, <-chan Change, error)
	Close() error
}
```

```go
// internal/backend/sqlite.go
package backend

import (
	"context"
	"database/sql"
	"errors"
	"time"

	_ "modernc.org/sqlite"
)

type SQLite struct {
	db *sql.DB
	bc *broadcaster // defined in watch.go
}

func OpenSQLite(path string) (*SQLite, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // single writer; simplest correct model for M2a
	if _, err := db.Exec(`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;`); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS resources(
			kind TEXT NOT NULL, name TEXT NOT NULL, spec BLOB, revision INTEGER NOT NULL,
			PRIMARY KEY(kind,name));
		CREATE TABLE IF NOT EXISTS changes(
			revision INTEGER PRIMARY KEY AUTOINCREMENT,
			kind TEXT NOT NULL, name TEXT NOT NULL, value BLOB, committed TEXT NOT NULL);
	`); err != nil {
		db.Close()
		return nil, err
	}
	return &SQLite{db: db, bc: newBroadcaster()}, nil
}

func (s *SQLite) Close() error { return s.db.Close() }

// writeChange inserts a change row (value nil = tombstone) and returns its revision.
func writeChange(tx *sql.Tx, kind, name string, value []byte) (int64, error) {
	res, err := tx.Exec(`INSERT INTO changes(kind,name,value,committed) VALUES(?,?,?,?)`,
		kind, name, value, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *SQLite) currentRevision(ctx context.Context, tx *sql.Tx, kind, name string) (int64, bool, error) {
	var rev int64
	err := tx.QueryRowContext(ctx, `SELECT revision FROM resources WHERE kind=? AND name=?`, kind, name).Scan(&rev)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return rev, err == nil, err
}

func (s *SQLite) Apply(ctx context.Context, r Resource, expectedRev int64) (Resource, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Resource{}, err
	}
	defer tx.Rollback()

	cur, exists, err := s.currentRevision(ctx, tx, r.Kind, r.Name)
	if err != nil {
		return Resource{}, err
	}
	if expectedRev != 0 && (!exists || cur != expectedRev) {
		return Resource{}, &ErrConflict{Current: Resource{Kind: r.Kind, Name: r.Name, Revision: cur}}
	}
	rev, err := writeChange(tx, r.Kind, r.Name, r.Spec)
	if err != nil {
		return Resource{}, err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO resources(kind,name,spec,revision) VALUES(?,?,?,?)
		 ON CONFLICT(kind,name) DO UPDATE SET spec=excluded.spec, revision=excluded.revision`,
		r.Kind, r.Name, r.Spec, rev); err != nil {
		return Resource{}, err
	}
	if err := tx.Commit(); err != nil {
		return Resource{}, err
	}
	s.bc.broadcast(rev)
	r.Revision = rev
	return r, nil
}

func (s *SQLite) Get(ctx context.Context, kind, name string) (Resource, error) {
	r := Resource{Kind: kind, Name: name}
	err := s.db.QueryRowContext(ctx, `SELECT spec,revision FROM resources WHERE kind=? AND name=?`,
		kind, name).Scan(&r.Spec, &r.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return Resource{}, ErrNotFound
	}
	return r, err
}

func (s *SQLite) Delete(ctx context.Context, kind, name string, expectedRev int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	cur, exists, err := s.currentRevision(ctx, tx, kind, name)
	if err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	if expectedRev != 0 && cur != expectedRev {
		return &ErrConflict{Current: Resource{Kind: kind, Name: name, Revision: cur}}
	}
	if _, err := writeChange(tx, kind, name, nil); err != nil { // tombstone
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM resources WHERE kind=? AND name=?`, kind, name); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.bc.broadcast(cur + 1)
	return nil
}

func (s *SQLite) List(ctx context.Context, kind string) ([]Resource, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name,spec,revision FROM resources WHERE kind=? ORDER BY name`, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Resource
	for rows.Next() {
		r := Resource{Kind: kind}
		if err := rows.Scan(&r.Name, &r.Spec, &r.Revision); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
```

> `Watch` is added in Task 4 (it needs the broadcaster). Until then `*SQLite` does not satisfy `Backend` — that's fine; Task 3's test only calls the CRUD methods directly on `*SQLite`. Do NOT add a stub `Watch` that would need removing.

- [ ] **Step 4: Run to verify pass**

Run: `go test -race ./internal/backend/`
Expected: PASS (both tests). `CGO_ENABLED=0 go build ./internal/backend/` succeeds (pure-Go sqlite).

- [ ] **Step 5: Checkpoint** — stop for review.

---

## Task 4: `internal/backend` — the Watch stream (the core)

**Files:**
- Create: `internal/backend/watch.go`
- Test: `internal/backend/watch_test.go`

**Interfaces:**
- Consumes: `SQLite`, `Resource`, `Change`.
- Produces: `type broadcaster` with `newBroadcaster()`, `(*broadcaster).broadcast(rev int64)`, and `(*broadcaster).subscribe() (ch <-chan int64, cancel func())`; and `func (s *SQLite) Watch(ctx, kinds []string, since int64) ([]Resource, <-chan Change, error)` — completing the `Backend` interface.

- [ ] **Step 1: Write the failing test**

```go
// internal/backend/watch_test.go
package backend

import (
	"context"
	"testing"
	"time"
)

func recv(t *testing.T, ch <-chan Change) Change {
	t.Helper()
	select {
	case c, ok := <-ch:
		if !ok {
			t.Fatal("watch channel closed unexpectedly")
		}
		return c
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for change")
		return Change{}
	}
}

func TestWatchDeliversLiveChange(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := newTestBackend(t)
	_, ch, err := b.Watch(ctx, []string{"role"}, 0) // since 0: snapshot (empty) then stream
	if err != nil {
		t.Fatal(err)
	}
	r, _ := b.Apply(ctx, Resource{Kind: "role", Name: "dev", Spec: []byte("a")}, 0)
	c := recv(t, ch)
	if c.Kind != "role" || c.Name != "dev" || c.Revision != r.Revision || string(c.Value) != "a" {
		t.Fatalf("unexpected change: %+v", c)
	}
}

func TestWatchResumeGapFree(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := newTestBackend(t)

	// first watcher, take one change, then drop it
	wctx, wcancel := context.WithCancel(ctx)
	_, ch, _ := b.Watch(wctx, []string{"role"}, 0)
	r1, _ := b.Apply(ctx, Resource{Kind: "role", Name: "a", Spec: []byte("1")}, 0)
	_ = recv(t, ch)
	wcancel() // drop the stream

	// mutate DURING the gap
	r2, _ := b.Apply(ctx, Resource{Kind: "role", Name: "b", Spec: []byte("2")}, 0)

	// resume from r1's revision → must deliver the missed change (r2), in order, no gap
	_, ch2, err := b.Watch(ctx, []string{"role"}, r1.Revision)
	if err != nil {
		t.Fatal(err)
	}
	c := recv(t, ch2)
	if c.Name != "b" || c.Revision != r2.Revision {
		t.Fatalf("resume did not deliver the missed change: %+v", c)
	}
}

func TestWatchSnapshotThenStream(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := newTestBackend(t)
	b.Apply(ctx, Resource{Kind: "role", Name: "pre", Spec: []byte("x")}, 0)
	snap, ch, err := b.Watch(ctx, []string{"role"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap) != 1 || snap[0].Name != "pre" {
		t.Fatalf("snapshot should contain pre-existing resource: %+v", snap)
	}
	r, _ := b.Apply(ctx, Resource{Kind: "role", Name: "post", Spec: []byte("y")}, 0)
	c := recv(t, ch)
	if c.Name != "post" || c.Revision != r.Revision {
		t.Fatalf("stream should deliver only post-snapshot change: %+v", c)
	}
}
```

- [ ] **Step 2: Run to verify fail**

Run: `go test ./internal/backend/ -run TestWatch`
Expected: FAIL (no `Watch` / broadcaster).

- [ ] **Step 3: Implement broadcaster + Watch**

```go
// internal/backend/watch.go
package backend

import (
	"context"
	"database/sql"
	"sync"
)

// broadcaster wakes all subscribers whenever a new revision commits. In-process
// only (single control-plane process in M2a); Postgres LISTEN/NOTIFY replaces
// this later behind the same Backend interface.
type broadcaster struct {
	mu   sync.Mutex
	subs map[chan int64]struct{}
}

func newBroadcaster() *broadcaster { return &broadcaster{subs: map[chan int64]struct{}{}} }

func (b *broadcaster) broadcast(rev int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for ch := range b.subs {
		select {
		case ch <- rev:
		default: // subscriber already has a pending wake; coalesce
		}
	}
}

func (b *broadcaster) subscribe() (<-chan int64, func()) {
	ch := make(chan int64, 1)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		delete(b.subs, ch)
		b.mu.Unlock()
	}
}

func inKinds(kinds []string, kind string) bool {
	if len(kinds) == 0 {
		return true
	}
	for _, k := range kinds {
		if k == kind {
			return true
		}
	}
	return false
}

// changesAfter reads ordered changes with revision > cursor, filtered by kinds.
func (s *SQLite) changesAfter(ctx context.Context, kinds []string, cursor int64) ([]Change, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT revision,kind,name,value FROM changes WHERE revision>? ORDER BY revision`, cursor)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Change
	for rows.Next() {
		var c Change
		var val []byte
		if err := rows.Scan(&c.Revision, &c.Kind, &c.Name, &val); err != nil {
			return nil, err
		}
		if !inKinds(kinds, c.Kind) {
			continue
		}
		c.Value, c.Deleted = val, val == nil
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *SQLite) Watch(ctx context.Context, kinds []string, since int64) ([]Resource, <-chan Change, error) {
	wake, unsub := s.subscribe()

	var snap []Resource
	cursor := since
	if since == 0 {
		// snapshot + max revision from ONE consistent read → no gap between them
		tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			unsub()
			return nil, nil, err
		}
		for _, kind := range kindsOrAll(s, ctx, tx, kinds) {
			rs, err := listTx(ctx, tx, kind)
			if err != nil {
				tx.Rollback()
				unsub()
				return nil, nil, err
			}
			snap = append(snap, rs...)
		}
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(revision),0) FROM changes`).Scan(&cursor); err != nil {
			tx.Rollback()
			unsub()
			return nil, nil, err
		}
		tx.Rollback()
	}

	out := make(chan Change)
	go func() {
		defer close(out)
		defer unsub()
		emit := func() bool {
			cs, err := s.changesAfter(ctx, kinds, cursor)
			if err != nil {
				return false
			}
			for _, c := range cs {
				select {
				case out <- c:
					cursor = c.Revision
				case <-ctx.Done():
					return false
				}
			}
			return true
		}
		if !emit() { // drain any backlog immediately (matters for resume)
			return
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-wake:
				if !emit() {
					return
				}
			}
		}
	}()
	s.bc.broadcast(cursor) // self-wake so a resume with pending backlog drains without a new Apply
	return snap, out, nil
}
```

Add the two small helpers `sqlite.go` doesn't yet have (put them in `watch.go`):

```go
// kindsOrAll returns the given kinds, or every distinct kind if none were specified.
func kindsOrAll(s *SQLite, ctx context.Context, tx *sql.Tx, kinds []string) []string {
	if len(kinds) > 0 {
		return kinds
	}
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT kind FROM resources`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var k string
		if rows.Scan(&k) == nil {
			out = append(out, k)
		}
	}
	return out
}

func listTx(ctx context.Context, tx *sql.Tx, kind string) ([]Resource, error) {
	rows, err := tx.QueryContext(ctx, `SELECT name,spec,revision FROM resources WHERE kind=? ORDER BY name`, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Resource
	for rows.Next() {
		r := Resource{Kind: kind}
		if err := rows.Scan(&r.Name, &r.Spec, &r.Revision); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
```

- [ ] **Step 4: Run to verify pass**

Run: `go test -race ./internal/backend/`
Expected: PASS (live change, resume-gap-free, snapshot-then-stream, plus Task-3 CRUD). `*SQLite` now satisfies `Backend`.

- [ ] **Step 5: Checkpoint** — stop for review. This is the load-bearing task; scrutinize the resume/gap-free path.

---

## Task 5: `internal/ca` — two-tier CA + issuance

**Files:**
- Create: `internal/ca/custody.go`, `internal/ca/ca.go`
- Test: `internal/ca/ca_test.go`

**Interfaces:**
- Consumes: `identity.SpiffeID`.
- Produces:
  - `type Bundle struct { CertPEM, ChainPEM []byte }`  (leaf PEM; intermediate PEM)
  - `type HostCertRequest struct { PublicKey crypto.PublicKey; ID identity.SpiffeID; Generation int64 }`
  - `type UserCertRequest struct { PublicKey crypto.PublicKey; ID identity.SpiffeID; Roles []string; Generation int64 }`
  - `type CA` with `func Open(dir, trustDomain string) (*CA, error)` (generates on first use, loads after), `SignHost`, `SignUser`, `TrustBundle() []*x509.Certificate`, `TrustBundlePEM() []byte`
  - `func GenerationFromCert(c *x509.Certificate) (int64, bool)` and `var OIDGeneration asn1.ObjectIdentifier`

- [ ] **Step 1: Write the failing test**

```go
// internal/ca/ca_test.go
package ca

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"testing"

	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
)

func TestTwoTierIssueAndVerify(t *testing.T) {
	ca, err := Open(t.TempDir(), "ochyros.acme.example")
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	id := identity.SpiffeID{TrustDomain: "ochyros.acme.example", Kind: "user", ID: "alice"}
	bundle, err := ca.SignUser(UserCertRequest{PublicKey: pub, ID: id, Roles: []string{"admin"}, Generation: 3})
	if err != nil {
		t.Fatal(err)
	}
	leaf := parsePEM(t, bundle.CertPEM)

	// chains to the root via the intermediate
	roots := x509.NewCertPool()
	for _, c := range ca.TrustBundle() {
		roots.AddCert(c)
	}
	inter := x509.NewCertPool()
	inter.AddCert(parsePEM(t, bundle.ChainPEM))
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("leaf did not chain to root: %v", err)
	}

	// SPIFFE ID present
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != id.String() {
		t.Fatalf("bad SPIFFE SAN: %v", leaf.URIs)
	}
	// generation parses back
	if g, ok := GenerationFromCert(leaf); !ok || g != 3 {
		t.Fatalf("generation not readable: %d %v", g, ok)
	}
}

func TestLeafCannotSign(t *testing.T) {
	ca, _ := Open(t.TempDir(), "ochyros.acme.example")
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	b, err := ca.SignHost(HostCertRequest{PublicKey: pub,
		ID: identity.SpiffeID{TrustDomain: "ochyros.acme.example", Kind: "agent", ID: "n1"}, Generation: 0})
	if err != nil {
		t.Fatal(err)
	}
	leaf := parsePEM(t, b.CertPEM)
	if leaf.IsCA {
		t.Fatal("leaf must not be a CA")
	}
	if !leaf.BasicConstraintsValid {
		t.Fatal("leaf must carry an explicit basic-constraints extension (cA=FALSE)")
	}
}

func TestReopenLoadsSameCA(t *testing.T) {
	dir := t.TempDir()
	ca1, _ := Open(dir, "ochyros.acme.example")
	ca2, err := Open(dir, "ochyros.acme.example")
	if err != nil {
		t.Fatal(err)
	}
	if string(ca1.TrustBundlePEM()) != string(ca2.TrustBundlePEM()) {
		t.Fatal("reopening must load the SAME root, not regenerate")
	}
}

func parsePEM(t *testing.T, pemBytes []byte) *x509.Certificate {
	t.Helper()
	c, err := parseCertPEM(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
```

- [ ] **Step 2: Run to verify fail**

Run: `go test ./internal/ca/`
Expected: FAIL (undefined).

- [ ] **Step 3: Implement custody (file-backed keys)**

```go
// internal/ca/custody.go
package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
)

// loadOrGenECDSA returns a P-384 signer, generating+persisting it at path if absent.
func loadOrGenECDSA(path string) (*ecdsa.PrivateKey, bool, error) {
	if b, err := os.ReadFile(path); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, false, fmt.Errorf("ca: bad key PEM at %s", path)
		}
		k, err := x509.ParseECPrivateKey(blk.Bytes)
		return k, false, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, false, err
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, false, err
	}
	return k, true, nil
}

var _ crypto.Signer = (*ecdsa.PrivateKey)(nil) // custody is any crypto.Signer; file-backed here
```

- [ ] **Step 4: Implement the CA**

```go
// internal/ca/ca.go
package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
)

// OIDGeneration is the private-arc OID carrying the cert generation counter.
// 1.3.6.1.4.1.<PEN>.1.4 — placeholder PEN 55555 until a real IANA PEN is assigned.
var OIDGeneration = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1, 4}

type Bundle struct{ CertPEM, ChainPEM []byte }

type HostCertRequest struct {
	PublicKey  crypto.PublicKey
	ID         identity.SpiffeID
	Generation int64
}
type UserCertRequest struct {
	PublicKey  crypto.PublicKey
	ID         identity.SpiffeID
	Roles      []string
	Generation int64
}

type tier struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	pem  []byte
}

type CA struct {
	trustDomain string
	root        tier
	host        tier
	user        tier
}

func serial() (*big.Int, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(b), nil
}

func Open(dir, trustDomain string) (*CA, error) {
	if err := identity.ValidateTrustDomain(trustDomain); err != nil {
		return nil, err
	}
	rootKey, _, err := loadOrGenECDSA(filepath.Join(dir, "root.key"))
	if err != nil {
		return nil, err
	}
	root, err := loadOrMakeCA(filepath.Join(dir, "root.crt"), rootKey, nil, "ochyros-root")
	if err != nil {
		return nil, err
	}
	hostKey, _, err := loadOrGenECDSA(filepath.Join(dir, "host-int.key"))
	if err != nil {
		return nil, err
	}
	host, err := loadOrMakeCA(filepath.Join(dir, "host-int.crt"), hostKey, &root, "ochyros-host-intermediate")
	if err != nil {
		return nil, err
	}
	userKey, _, err := loadOrGenECDSA(filepath.Join(dir, "user-int.key"))
	if err != nil {
		return nil, err
	}
	user, err := loadOrMakeCA(filepath.Join(dir, "user-int.crt"), userKey, &root, "ochyros-user-intermediate")
	if err != nil {
		return nil, err
	}
	return &CA{trustDomain: trustDomain, root: root, host: host, user: user}, nil
}

// loadOrMakeCA loads a CA cert from path, or creates one signed by `parent`
// (nil parent = self-signed root) and persists it.
func loadOrMakeCA(path string, key *ecdsa.PrivateKey, parent *tier, cn string) (tier, error) {
	if b, err := os.ReadFile(path); err == nil {
		c, err := parseCertPEM(b)
		return tier{key: key, cert: c, pem: b}, err
	}
	sn, err := serial()
	if err != nil {
		return tier{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: sn, Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: parent != nil,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	signer, signee := key, parent
	var parentCert *x509.Certificate = tmpl
	var signKey crypto.Signer = key
	if parent != nil {
		parentCert = parent.cert
		signKey = signee.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, signer.Public(), signKey)
	if err != nil {
		return tier{}, err
	}
	p := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, p, 0o644); err != nil {
		return tier{}, err
	}
	c, err := x509.ParseCertificate(der)
	return tier{key: key, cert: c, pem: p}, err
}

func (ca *CA) TrustBundle() []*x509.Certificate { return []*x509.Certificate{ca.root.cert} }
func (ca *CA) TrustBundlePEM() []byte           { return ca.root.pem }

func (ca *CA) SignHost(req HostCertRequest) (*Bundle, error) {
	return ca.signLeaf(ca.host, req.PublicKey, req.ID, req.Generation, 24*time.Hour, nil)
}
func (ca *CA) SignUser(req UserCertRequest) (*Bundle, error) {
	return ca.signLeaf(ca.user, req.PublicKey, req.ID, req.Generation, 12*time.Hour, req.Roles)
}

func (ca *CA) signLeaf(t tier, pub crypto.PublicKey, id identity.SpiffeID, gen int64, ttl time.Duration, _ []string) (*Bundle, error) {
	if id.TrustDomain != ca.trustDomain {
		return nil, fmt.Errorf("ca: id trust domain %q != CA %q", id.TrustDomain, ca.trustDomain)
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	genDER, err := asn1.Marshal(gen)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: id.ID},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true, // explicit critical basicConstraints, cA=FALSE
		IsCA:                  false,
		// NOTE: do NOT set MaxPathLenZero on a leaf — go1.25 x509 rejects MaxPathLen on non-CAs.
		// Leaving MaxPathLen/MaxPathLenZero at zero yields "unset" (parses back as MaxPathLen=-1).
		URIs:                  []*urlURL{id.URI()}[0:1], // see note below
		ExtraExtensions:       []pkix.Extension{{Id: OIDGeneration, Value: genDER}},
	}
	// take ONLY the public key from the caller; every field above is ours (D-23c)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, t.cert, pub, t.key)
	if err != nil {
		return nil, err
	}
	return &Bundle{
		CertPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		ChainPEM: t.pem,
	}, nil
}

func GenerationFromCert(c *x509.Certificate) (int64, bool) {
	for _, e := range c.Extensions {
		if e.Id.Equal(OIDGeneration) {
			var g int64
			if _, err := asn1.Unmarshal(e.Value, &g); err == nil {
				return g, true
			}
		}
	}
	return 0, false
}

func parseCertPEM(b []byte) (*x509.Certificate, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("ca: bad certificate PEM")
	}
	return x509.ParseCertificate(blk.Bytes)
}
```

> **Two fixups the implementer must apply** (the plan can't cleanly express them inline): (a) `URIs` takes `[]*url.URL{id.URI()}` — import `net/url` and write `URIs: []*url.URL{id.URI()}` (delete the `urlURL` placeholder). (b) In `loadOrMakeCA`, simplify the signer wiring to: if `parent==nil` self-sign with `tmpl,tmpl,key.Public(),key`; else `tmpl,parent.cert,key.Public(),parent.key`. Keep behavior identical to the tests. Run `go vet` to catch any unused vars.

- [ ] **Step 5: Run to verify pass**

Run: `go test -race ./internal/ca/`
Expected: PASS (issue+verify chain, leaf-cannot-sign, reopen-loads-same-CA).

- [ ] **Step 6: Checkpoint** — stop for review (crypto — scrutinize the chain, the leaf constraints, and that only the public key comes from the caller).

---

## Task 6: `internal/auth` — mTLS gRPC service + bootstrap

**Files:**
- Create: `internal/auth/bootstrap.go`, `internal/auth/server.go`
- Test: `internal/auth/server_test.go`

**Interfaces:**
- Consumes: `backend.Backend`, `ca.CA`, generated `apiv1`.
- Produces:
  - `type Bootstrap struct { CADir, OutDir, TrustDomain, ListenSpiffeID string }`
  - `func RunBootstrap(b Bootstrap) (*ca.CA, error)` — idempotent: opens/creates the CA, and if `OutDir` lacks an admin credential, mints the server cert + admin user cert and writes `admin.crt`/`admin.key`/`server.crt`/`server.key`/`ca.crt` (skips if present).
  - `func ServerTLS(caObj *ca.CA, serverCertPEM, serverKeyPEM []byte) (*tls.Config, error)` — presents the server cert, `RequireAndVerifyClientCert` vs the trust bundle.
  - `func New(b backend.Backend, caObj *ca.CA) *grpc.Server` — a gRPC server with `ResourceService` + `WatchService` registered (adds the TLS creds via `grpc.Creds`).
  - `func CallerSpiffeID(ctx context.Context) (identity.SpiffeID, bool)` — from the verified peer cert.

- [ ] **Step 1: Write the failing test**

```go
// internal/auth/server_test.go
package auth

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func TestBootstrapMintsVerifiableAdminCert(t *testing.T) {
	dir := t.TempDir()
	caObj, err := RunBootstrap(Bootstrap{
		CADir: filepath.Join(dir, "ca"), OutDir: filepath.Join(dir, "out"),
		TrustDomain: "ochyros.acme.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	// admin cert exists and carries spiffe://.../user/admin
	adminPEM, _ := os.ReadFile(filepath.Join(dir, "out", "admin.crt"))
	leaf := mustLeaf(t, adminPEM)
	if len(leaf.URIs) != 1 {
		t.Fatal("admin cert missing SPIFFE SAN")
	}
	id, err := identity.ParseSpiffeID(leaf.URIs[0])
	if err != nil || id.Kind != "user" || id.ID != "admin" {
		t.Fatalf("unexpected admin identity: %+v %v", id, err)
	}
	_ = caObj

	// re-running bootstrap must NOT change the CA (idempotent)
	caObj2, err := RunBootstrap(Bootstrap{
		CADir: filepath.Join(dir, "ca"), OutDir: filepath.Join(dir, "out"),
		TrustDomain: "ochyros.acme.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(caObj.TrustBundlePEM()) != string(caObj2.TrustBundlePEM()) {
		t.Fatal("bootstrap must be idempotent")
	}
}

func TestApplyAndWatchOverMTLS(t *testing.T) {
	dir := t.TempDir()
	caObj, err := RunBootstrap(Bootstrap{
		CADir: filepath.Join(dir, "ca"), OutDir: filepath.Join(dir, "out"),
		TrustDomain: "ochyros.acme.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	be, _ := backend.OpenSQLite("file::memory:?cache=shared")
	defer be.Close()

	serverTLS := mustServerTLS(t, caObj, filepath.Join(dir, "out"))
	srv := New(be, caObj)
	lis, _ := net.Listen("tcp", "127.0.0.1:0")
	go srv.Serve(tlsWrap(lis, serverTLS))
	defer srv.Stop()

	conn := mustDial(t, lis.Addr().String(), caObj, filepath.Join(dir, "out"))
	defer conn.Close()
	rc := apiv1.NewResourceServiceClient(conn)
	wc := apiv1.NewWatchServiceClient(conn)

	// watch, then apply, then assert the change arrives over the wire
	ws, err := wc.Watch(context.Background(), &apiv1.WatchRequest{Kinds: []string{"role"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rc.Apply(context.Background(), &apiv1.ApplyRequest{
		Resource: &apiv1.Resource{Kind: "role", Name: "dev", Spec: []byte("a")}}); err != nil {
		t.Fatal(err)
	}
	ev, err := ws.Recv()
	if err != nil || ev.Change.Name != "dev" || string(ev.Change.Value) != "a" {
		t.Fatalf("watch over mTLS failed: %+v err=%v", ev, err)
	}
	_ = grpc.WaitForStateChange // keep import if unused elsewhere
	_ = credentials.NewTLS
}
```

> Test helpers `mustLeaf`, `mustServerTLS`, `mustDial`, `tlsWrap` are small; the implementer writes them in the test file using `ServerTLS`, `credentials.NewTLS`, `tls.Server` on the accepted conn (or `credentials` transport creds on the `grpc.Server` instead of a manual `tlsWrap` — either is fine; simplest is to build the server with `grpc.Creds(credentials.NewTLS(serverTLS))` and drop `tlsWrap`). The client dials with `grpc.WithTransportCredentials(credentials.NewTLS(clientTLS))`, loading `admin.crt`/`admin.key` and trusting `ca.crt`, with `ServerName` set to the server cert's SPIFFE-derived name or `InsecureSkipVerify:false` + a custom `VerifyPeerCertificate` — keep it simple: set `clientTLS.ServerName = ""` won't verify hostname; instead trust the root and rely on the server presenting a cert chaining to it. Match whatever makes the handshake succeed with mutual verification against the shared root.

- [ ] **Step 2: Run to verify fail**

Run: `go test ./internal/auth/`
Expected: FAIL (undefined `RunBootstrap`, `New`, etc.).

- [ ] **Step 3: Implement bootstrap**

```go
// internal/auth/bootstrap.go
package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"

	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
)

type Bootstrap struct {
	CADir       string
	OutDir      string
	TrustDomain string
}

func RunBootstrap(b Bootstrap) (*ca.CA, error) {
	caObj, err := ca.Open(b.CADir, b.TrustDomain) // idempotent: loads existing keys/certs
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(b.OutDir, 0o700); err != nil {
		return nil, err
	}
	// already bootstrapped? leave it (do not re-mint over existing creds)
	if _, err := os.Stat(filepath.Join(b.OutDir, "admin.crt")); err == nil {
		writeIfAbsent(filepath.Join(b.OutDir, "ca.crt"), caObj.TrustBundlePEM(), 0o644)
		return caObj, nil
	}
	// server identity
	if err := mintLeaf(caObj, b.OutDir, "server",
		identity.SpiffeID{TrustDomain: b.TrustDomain, Kind: "auth", ID: "server-0"}, true); err != nil {
		return nil, err
	}
	// admin identity
	if err := mintLeaf(caObj, b.OutDir, "admin",
		identity.SpiffeID{TrustDomain: b.TrustDomain, Kind: "user", ID: "admin"}, false); err != nil {
		return nil, err
	}
	writeIfAbsent(filepath.Join(b.OutDir, "ca.crt"), caObj.TrustBundlePEM(), 0o644)
	return caObj, nil
}

func mintLeaf(caObj *ca.CA, dir, name string, id identity.SpiffeID, host bool) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	var bundle *ca.Bundle
	if host {
		bundle, err = caObj.SignHost(ca.HostCertRequest{PublicKey: pub, ID: id})
	} else {
		bundle, err = caObj.SignUser(ca.UserCertRequest{PublicKey: pub, ID: id, Roles: []string{"admin"}})
	}
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	// cert file = leaf + intermediate (a chain the peer can present)
	certChain := append(append([]byte{}, bundle.CertPEM...), bundle.ChainPEM...)
	if err := os.WriteFile(filepath.Join(dir, name+".crt"), certChain, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, name+".key"),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
}

func writeIfAbsent(path string, data []byte, mode os.FileMode) {
	if _, err := os.Stat(path); err != nil {
		_ = os.WriteFile(path, data, mode)
	}
}
```

- [ ] **Step 4: Implement the server (TLS + services)**

```go
// internal/auth/server.go
package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

func ServerTLS(caObj *ca.CA, serverCertPEM, serverKeyPEM []byte) (*tls.Config, error) {
	cert, err := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	for _, c := range caObj.TrustBundle() {
		pool.AddCert(c)
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert},
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        pool,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}, nil
}

func New(b backend.Backend, caObj *ca.CA, serverTLS *tls.Config) *grpc.Server {
	s := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)))
	apiv1.RegisterResourceServiceServer(s, &resourceSvc{b: b})
	apiv1.RegisterWatchServiceServer(s, &watchSvc{b: b})
	return s
}

// CallerSpiffeID extracts the verified peer's SPIFFE ID from the gRPC context.
func CallerSpiffeID(ctx context.Context) (identity.SpiffeID, bool) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return identity.SpiffeID{}, false
	}
	ti, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(ti.State.VerifiedChains) == 0 || len(ti.State.VerifiedChains[0]) == 0 {
		return identity.SpiffeID{}, false
	}
	leaf := ti.State.VerifiedChains[0][0]
	if len(leaf.URIs) != 1 {
		return identity.SpiffeID{}, false
	}
	id, err := identity.ParseSpiffeID(leaf.URIs[0])
	return id, err == nil
}

// authorize: M2a — any caller with a valid cert (verified by mTLS) is allowed.
func authorize(ctx context.Context) error {
	if _, ok := CallerSpiffeID(ctx); !ok {
		return status.Error(codes.Unauthenticated, "no verified client identity")
	}
	return nil
}

type resourceSvc struct {
	apiv1.UnimplementedResourceServiceServer
	b backend.Backend
}

func (r *resourceSvc) Apply(ctx context.Context, req *apiv1.ApplyRequest) (*apiv1.ApplyResponse, error) {
	if err := authorize(ctx); err != nil {
		return nil, err
	}
	in := req.Resource
	out, err := r.b.Apply(ctx, backend.Resource{Kind: in.Kind, Name: in.Name, Spec: in.Spec}, req.ExpectedRevision)
	if err != nil {
		return nil, toStatus(err)
	}
	return &apiv1.ApplyResponse{Resource: &apiv1.Resource{Kind: out.Kind, Name: out.Name, Spec: out.Spec, Revision: out.Revision}}, nil
}

func (r *resourceSvc) Get(ctx context.Context, req *apiv1.GetRequest) (*apiv1.GetResponse, error) {
	if err := authorize(ctx); err != nil {
		return nil, err
	}
	out, err := r.b.Get(ctx, req.Kind, req.Name)
	if err != nil {
		return nil, toStatus(err)
	}
	return &apiv1.GetResponse{Resource: &apiv1.Resource{Kind: out.Kind, Name: out.Name, Spec: out.Spec, Revision: out.Revision}}, nil
}

func (r *resourceSvc) Delete(ctx context.Context, req *apiv1.DeleteRequest) (*apiv1.DeleteResponse, error) {
	if err := authorize(ctx); err != nil {
		return nil, err
	}
	if err := r.b.Delete(ctx, req.Kind, req.Name, req.ExpectedRevision); err != nil {
		return nil, toStatus(err)
	}
	return &apiv1.DeleteResponse{}, nil
}

func (r *resourceSvc) List(ctx context.Context, req *apiv1.ListRequest) (*apiv1.ListResponse, error) {
	if err := authorize(ctx); err != nil {
		return nil, err
	}
	rs, err := r.b.List(ctx, req.Kind)
	if err != nil {
		return nil, toStatus(err)
	}
	out := &apiv1.ListResponse{}
	for _, x := range rs {
		out.Resources = append(out.Resources, &apiv1.Resource{Kind: x.Kind, Name: x.Name, Spec: x.Spec, Revision: x.Revision})
	}
	return out, nil
}

type watchSvc struct {
	apiv1.UnimplementedWatchServiceServer
	b backend.Backend
}

func (w *watchSvc) Watch(req *apiv1.WatchRequest, stream apiv1.WatchService_WatchServer) error {
	if err := authorize(stream.Context()); err != nil {
		return err
	}
	_, ch, err := w.b.Watch(stream.Context(), req.Kinds, req.SinceRevision)
	if err != nil {
		return toStatus(err)
	}
	for c := range ch {
		if err := stream.Send(&apiv1.WatchEvent{Change: &apiv1.Change{
			Revision: c.Revision, Kind: c.Kind, Name: c.Name, Value: c.Value, Deleted: c.Deleted}}); err != nil {
			return err
		}
	}
	return nil
}

func toStatus(err error) error {
	var conflict *backend.ErrConflict
	switch {
	case err == nil:
		return nil
	case errorsAs(err, &conflict):
		return status.Errorf(codes.Aborted, "conflict: current revision %d", conflict.Current.Revision)
	case err == backend.ErrNotFound:
		return status.Error(codes.NotFound, "not found")
	default:
		return status.Error(codes.Internal, fmt.Sprintf("%v", err))
	}
}
```

> Implementer fixups: import `errors` and replace `errorsAs` with `errors.As`; add `grpc.Creds` server-side (done); update the `New` signature the test uses — the test builds the server via `New(be, caObj, serverTLS)` where `serverTLS` comes from `ServerTLS(caObj, out/server.crt, out/server.key)`. Drop the `_ = grpc.WaitForStateChange` line from the test. For the client, build `clientTLS` from `admin.crt`/`admin.key` + a RootCAs pool from `ca.crt`; because the server leaf's SANs are a SPIFFE URI (no DNS name), set `clientTLS.ServerName` to something and provide `InsecureSkipVerify:true` **with** a `VerifyPeerCertificate` that verifies the chain against the root pool — OR simpler, add a DNS SAN `localhost` to the auth server cert in `mintLeaf` (host case) and dial `127.0.0.1` with `ServerName:"localhost"`. Choose the DNS-SAN route: in `ca.signLeaf`, when it's a host cert, also set `DNSNames: []string{"localhost"}` for M2a. Keep the SPIFFE URI as the identity; the DNS SAN is only so standard TLS hostname verification succeeds locally.

- [ ] **Step 5: Run to verify pass**

Run: `go test -race ./internal/auth/`
Expected: PASS (bootstrap idempotent + admin cert verifiable; apply+watch over real mTLS gRPC).

- [ ] **Step 6: Checkpoint** — stop for review (mTLS wiring + bootstrap idempotency are the risk).

---

## Task 7: `cmd/ochyros/auth.go` — the `auth` subcommand

**Files:**
- Create: `cmd/ochyros/auth.go`
- Modify: `cmd/ochyros/main.go` (register `newAuthCmd()`)

**Interfaces:**
- Consumes: `auth.RunBootstrap`, `auth.ServerTLS`, `auth.New`, `backend.OpenSQLite`.

- [ ] **Step 1: Implement (no new unit test — covered by Task 9 integration; smoke via `--help`)**

```go
// cmd/ochyros/auth.go
package main

import (
	"net"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"github.com/zufardhiyaulhaq/ochyros/internal/auth"
	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
)

func newAuthCmd() *cobra.Command {
	var listen, dataDir, caDir, outDir, trustDomain string
	cmd := &cobra.Command{
		Use:   "auth",
		Short: "Run the control plane (CA + backend + watch stream)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			caObj, err := auth.RunBootstrap(auth.Bootstrap{CADir: caDir, OutDir: outDir, TrustDomain: trustDomain})
			if err != nil {
				return err
			}
			be, err := backend.OpenSQLite(dataDir)
			if err != nil {
				return err
			}
			defer be.Close()
			serverCert, err := os.ReadFile(filepath.Join(outDir, "server.crt"))
			if err != nil {
				return err
			}
			serverKey, err := os.ReadFile(filepath.Join(outDir, "server.key"))
			if err != nil {
				return err
			}
			tlsCfg, err := auth.ServerTLS(caObj, serverCert, serverKey)
			if err != nil {
				return err
			}
			srv := auth.New(be, caObj, tlsCfg)
			lis, err := net.Listen("tcp", listen)
			if err != nil {
				return err
			}
			go func() { <-cmd.Context().Done(); srv.GracefulStop() }()
			return srv.Serve(lis)
		},
	}
	cmd.Flags().StringVar(&listen, "listen", "127.0.0.1:8444", "gRPC listen addr")
	cmd.Flags().StringVar(&dataDir, "data", "file:ochyros.db?_pragma=busy_timeout(5000)", "sqlite DSN")
	cmd.Flags().StringVar(&caDir, "ca-dir", "./ca", "CA key/cert directory")
	cmd.Flags().StringVar(&outDir, "bootstrap-out", "./bootstrap", "where the admin credential is written")
	cmd.Flags().StringVar(&trustDomain, "trust-domain", "", "DNS-format trust domain (required, immutable)")
	cmd.MarkFlagRequired("trust-domain")
	return cmd
}
```

Register in `main.go`: `root.AddCommand(newProxyCmd(), newAgentCmd(), newGenCertsCmd(), newAuthCmd())`.

- [ ] **Step 2: Verify**

Run: `go build ./... && ./bin/ochyros auth --help`
Expected: builds; `auth` lists its flags. (`make build` first.)

- [ ] **Step 3: Checkpoint** — stop for review.

---

## Task 8: `cmd/ochctl` — apply / get / list / watch

**Files:**
- Create: `cmd/ochctl/main.go`, `cmd/ochctl/client.go`
- Modify: `Makefile` (build `ochctl` too)

**Interfaces:**
- Consumes: generated `apiv1`, `grpc`, `credentials`.

- [ ] **Step 1: Implement the mTLS client + commands**

```go
// cmd/ochctl/client.go
package main

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func dial(addr, credDir, serverName string) (*grpc.ClientConn, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(credDir, "admin.crt"), filepath.Join(credDir, "admin.key"))
	if err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(filepath.Join(credDir, "ca.crt"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	tc := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert},
		RootCAs:          pool,
		ServerName:       serverName, // "localhost" (auth server cert carries this DNS SAN in M2a)
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
	return grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(tc)))
}

func resourceClient(c *grpc.ClientConn) apiv1.ResourceServiceClient { return apiv1.NewResourceServiceClient(c) }
func watchClient(c *grpc.ClientConn) apiv1.WatchServiceClient       { return apiv1.NewWatchServiceClient(c) }
```

```go
// cmd/ochctl/main.go
package main

import (
	"context"
	"fmt"
	"os"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/spf13/cobra"
)

func main() {
	var addr, credDir, serverName string
	root := &cobra.Command{Use: "ochctl", Short: "Ochyros operator CLI"}
	root.PersistentFlags().StringVar(&addr, "addr", "127.0.0.1:8444", "auth gRPC addr")
	root.PersistentFlags().StringVar(&credDir, "creds", "./bootstrap", "credential dir (admin.crt/key, ca.crt)")
	root.PersistentFlags().StringVar(&serverName, "server-name", "localhost", "expected server cert name")
	root.SilenceUsage, root.SilenceErrors = true, true

	apply := &cobra.Command{Use: "apply <kind> <name> <spec>", Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, a []string) error {
			c, err := dial(addr, credDir, serverName)
			if err != nil { return err }
			defer c.Close()
			r, err := resourceClient(c).Apply(cmd.Context(), &apiv1.ApplyRequest{
				Resource: &apiv1.Resource{Kind: a[0], Name: a[1], Spec: []byte(a[2])}})
			if err != nil { return err }
			fmt.Printf("applied %s/%s revision=%d\n", r.Resource.Kind, r.Resource.Name, r.Resource.Revision)
			return nil
		}}
	get := &cobra.Command{Use: "get <kind> <name>", Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, a []string) error {
			c, err := dial(addr, credDir, serverName); if err != nil { return err }
			defer c.Close()
			r, err := resourceClient(c).Get(cmd.Context(), &apiv1.GetRequest{Kind: a[0], Name: a[1]})
			if err != nil { return err }
			fmt.Printf("%s/%s revision=%d spec=%s\n", r.Resource.Kind, r.Resource.Name, r.Resource.Revision, r.Resource.Spec)
			return nil
		}}
	list := &cobra.Command{Use: "list <kind>", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			c, err := dial(addr, credDir, serverName); if err != nil { return err }
			defer c.Close()
			r, err := resourceClient(c).List(cmd.Context(), &apiv1.ListRequest{Kind: a[0]})
			if err != nil { return err }
			for _, x := range r.Resources { fmt.Printf("%s/%s revision=%d\n", x.Kind, x.Name, x.Revision) }
			return nil
		}}
	var since int64
	watch := &cobra.Command{Use: "watch <kind>", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			c, err := dial(addr, credDir, serverName); if err != nil { return err }
			defer c.Close()
			var kinds []string
			if len(a) == 1 { kinds = []string{a[0]} }
			ws, err := watchClient(c).Watch(cmd.Context(), &apiv1.WatchRequest{Kinds: kinds, SinceRevision: since})
			if err != nil { return err }
			for {
				ev, err := ws.Recv()
				if err != nil { return err }
				fmt.Printf("rev=%d %s/%s deleted=%v spec=%s\n",
					ev.Change.Revision, ev.Change.Kind, ev.Change.Name, ev.Change.Deleted, ev.Change.Value)
			}
		}}
	watch.Flags().Int64Var(&since, "since", 0, "resume from this revision")
	root.AddCommand(apply, get, list, watch)
	if err := root.ExecuteContext(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
```

Add to `Makefile` `build`: `go build -o bin/ochctl ./cmd/ochctl`.

- [ ] **Step 2: Verify**

Run: `go build ./... && ./bin/ochctl --help && ./bin/ochctl apply --help`
Expected: builds; commands listed.

- [ ] **Step 3: Checkpoint** — stop for review.

---

## Task 9: End-to-end integration test + demo doc

**Files:**
- Create: `internal/auth/integration_test.go`
- Create: `docs/demo/m2a-controlplane.md`

**Interfaces:** Consumes everything above.

- [ ] **Step 1: Write the integration test (the M2a acceptance demo, as code)**

```go
// internal/auth/integration_test.go
package auth_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/zufardhiyaulhaq/ochyros/internal/auth"
	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func TestControlPlaneEndToEnd(t *testing.T) {
	dir := t.TempDir()
	caObj, err := auth.RunBootstrap(auth.Bootstrap{
		CADir: filepath.Join(dir, "ca"), OutDir: filepath.Join(dir, "out"), TrustDomain: "ochyros.acme.example"})
	if err != nil {
		t.Fatal(err)
	}
	be, _ := backend.OpenSQLite("file::memory:?cache=shared")
	defer be.Close()

	sc, _ := os.ReadFile(filepath.Join(dir, "out", "server.crt"))
	sk, _ := os.ReadFile(filepath.Join(dir, "out", "server.key"))
	serverTLS, _ := auth.ServerTLS(caObj, sc, sk)
	srv := auth.New(be, caObj, serverTLS)
	lis, _ := net.Listen("tcp", "127.0.0.1:0")
	go srv.Serve(lis)
	defer srv.GracefulStop()

	conn := dialClient(t, lis.Addr().String(), filepath.Join(dir, "out"))
	defer conn.Close()
	rc := apiv1.NewResourceServiceClient(conn)
	wc := apiv1.NewWatchServiceClient(conn)
	ctx := context.Background()

	// apply → get
	if _, err := rc.Apply(ctx, &apiv1.ApplyRequest{Resource: &apiv1.Resource{Kind: "role", Name: "a", Spec: []byte("1")}}); err != nil {
		t.Fatal(err)
	}
	got, err := rc.Get(ctx, &apiv1.GetRequest{Kind: "role", Name: "a"})
	if err != nil || string(got.Resource.Spec) != "1" {
		t.Fatalf("get: %+v %v", got, err)
	}
	firstRev := got.Resource.Revision

	// watch from 0, take the snapshot-era change, then simulate a drop + gap + resume
	wctx, wcancel := context.WithCancel(ctx)
	ws, _ := wc.Watch(wctx, &apiv1.WatchRequest{Kinds: []string{"role"}})
	_, _ = ws.Recv() // "a"
	wcancel()

	// mutate during the gap
	r2, _ := rc.Apply(ctx, &apiv1.ApplyRequest{Resource: &apiv1.Resource{Kind: "role", Name: "b", Spec: []byte("2")}})

	// resume since firstRev → must deliver the missed "b"
	ws2, err := wc.Watch(ctx, &apiv1.WatchRequest{Kinds: []string{"role"}, SinceRevision: firstRev})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan *apiv1.WatchEvent, 1)
	go func() { ev, _ := ws2.Recv(); done <- ev }()
	select {
	case ev := <-done:
		if ev == nil || ev.Change.Name != "b" || ev.Change.Revision != r2.Resource.Revision {
			t.Fatalf("resume did not deliver missed change: %+v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("resume timed out — gap not delivered")
	}
}

func dialClient(t *testing.T, addr, credDir string) *grpc.ClientConn {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(filepath.Join(credDir, "admin.crt"), filepath.Join(credDir, "admin.key"))
	if err != nil {
		t.Fatal(err)
	}
	caPEM, _ := os.ReadFile(filepath.Join(credDir, "ca.crt"))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	tc := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		RootCAs: pool, ServerName: "localhost", CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(tc)))
	if err != nil {
		t.Fatal(err)
	}
	return conn
}
```

- [ ] **Step 2: Run to verify pass**

Run: `go test -race ./internal/auth/`
Expected: PASS. Then the whole suite: `go test -race ./...`, `CGO_ENABLED=0 go build ./...`, `go vet ./...`, `gofmt -l .` (empty).

- [ ] **Step 3: Smoke-test the real binaries + write the demo doc**

Build `bin/ochyros` + `bin/ochctl`; run:
```
./bin/ochyros auth --trust-domain ochyros.acme.example \
    --ca-dir /tmp/och-ca --bootstrap-out /tmp/och-boot --data file:/tmp/och.db --listen 127.0.0.1:8444 &
./bin/ochctl --creds /tmp/och-boot apply role dev '{"env":"prod"}'
./bin/ochctl --creds /tmp/och-boot get  role dev
./bin/ochctl --creds /tmp/och-boot watch role &     # then apply again → see the event
```
Capture the real output into `docs/demo/m2a-controlplane.md` (bootstrap, apply/get/list, a live watch event, and a `--since` resume). Note the trust domain is immutable once set.

- [ ] **Step 4: Checkpoint** — stop for review. **M2a complete** when the suite is green, the binaries round-trip apply/get/watch over mTLS, and the resume-gap-free path holds.

---

## Self-Review

**Spec coverage:** Backend interface + SQLite CRUD (T3) + revision CAS (T3) + Watch snapshot/resume/broadcast (T4); two-tier CA + custody + SignHost/SignUser + SPIFFE/generation templates + leaf-cannot-sign + trust bundle (T5); identity/SPIFFE + trust-domain (T2); auth mTLS gRPC + bootstrap self-mint + thin authz (T6); `auth` role (T7); `ochctl` apply/get/list/watch (T8); proto/codegen + CGO-free sqlite dep (T1); integration demo + resume-gap-free (T9). Every spec section maps to a task. Postgres, compaction, fan-out, join, renewal, login, RBAC are explicitly out of scope (spec §2) and have no task — correct.

**Placeholder scan:** No "TBD/TODO". Two tasks carry explicit implementer-fixup notes (T5 `url.URL`/signer wiring; T6 `errors.As`, `New` signature, DNS-SAN-on-server-cert for local hostname verification) — each names the exact change, not a vague "handle it." These are deliberate, because the plan's inline code can't perfectly express a couple of Go stdlib idioms; the tests pin the required behavior.

**Type consistency:** `Backend` method set is identical across T3 (defined), T4 (Watch added), T6 (consumed). `Resource`/`Change` fields consistent T3↔T4↔T6↔T8. `ca.CA` methods (`SignHost`/`SignUser`/`TrustBundle`/`TrustBundlePEM`) consistent T5↔T6. `auth.New(b, caObj, serverTLS)` — three args — consistent T6↔T7↔T9 (the T6 test's earlier two-arg `New` is corrected by the fixup note; T7/T9 use three). `identity.SpiffeID` fields consistent T2↔T5↔T6. Generated `apiv1` names (`ResourceService`, `WatchService`, `Resource`, `Change`, `WatchEvent`, `ApplyRequest`…) consistent T1↔T6↔T8↔T9.
