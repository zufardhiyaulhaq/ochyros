// internal/token/token_test.go
package token

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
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

func TestValidateMultiUse(t *testing.T) {
	ctx := context.Background()
	b := newBackend(t)
	full, name, spec, _ := Generate([]string{"host"}, time.Hour, 2)
	store(t, b, name, spec)
	pt1, err := Validate(ctx, b, full)
	if err != nil || pt1.UsesRemaining != 1 { // decremented, still valid
		t.Fatalf("first validate: %+v %v", pt1, err)
	}
	pt2, err := Validate(ctx, b, full)
	if err != nil || pt2.UsesRemaining != 0 { // second use consumes the last
		t.Fatalf("second validate: %+v %v", pt2, err)
	}
	if _, err := Validate(ctx, b, full); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("third validate must fail (token exhausted), got %v", err)
	}
}

func TestValidateConcurrentSingleUse(t *testing.T) {
	ctx := context.Background()
	b := newBackend(t)
	full, name, spec, _ := Generate([]string{"host"}, time.Hour, 1)
	store(t, b, name, spec)
	const n = 8
	var wg sync.WaitGroup
	var okCount int32
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			if _, err := Validate(ctx, b, full); err == nil {
				atomic.AddInt32(&okCount, 1)
			}
		}()
	}
	wg.Wait()
	if okCount != 1 {
		t.Fatalf("exactly one concurrent Validate must succeed, got %d", okCount)
	}
}
