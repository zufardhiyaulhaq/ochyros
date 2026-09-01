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
	r1, _ := b.Apply(ctx, Resource{Kind: "role", Name: "dev", Spec: []byte("a")}, 0)             // rev 1
	r2, err := b.Apply(ctx, Resource{Kind: "role", Name: "dev", Spec: []byte("b")}, r1.Revision) // valid CAS update -> rev 2
	if err != nil {
		t.Fatal(err)
	}
	// stale (nonzero) expectedRev -> conflict
	_, err = b.Apply(ctx, Resource{Kind: "role", Name: "dev", Spec: []byte("c")}, r1.Revision)
	var conflict *ErrConflict
	if !errors.As(err, &conflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}
	if conflict.Current.Revision != r2.Revision {
		t.Fatalf("conflict should carry current revision (%d), got %d", r2.Revision, conflict.Current.Revision)
	}
}
