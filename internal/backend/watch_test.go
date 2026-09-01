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

// drain blocks until ch is closed, i.e. until the Watch goroutine backing it
// has fully returned (its deferred unsub/close have run). newTestBackend uses
// a single shared in-memory SQLite DSN across all tests in this package, so a
// Watch goroutine that outlives its test can keep that shared DB attached
// into the next test's setup; draining after cancel() removes that race
// before the backend is torn down (or the next newTestBackend runs).
func drain(ch <-chan Change) {
	for range ch {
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
	cancel()
	drain(ch)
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
	drain(ch) // wait for the dropped watcher's goroutine to fully exit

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
	cancel()
	drain(ch2)
}

func TestWatchEmptySpecIsNotTombstoneDeleteIs(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := newTestBackend(t)
	_, ch, err := b.Watch(ctx, []string{"role"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Apply(ctx, Resource{Kind: "role", Name: "e", Spec: []byte{}}, 0); err != nil {
		t.Fatal(err)
	}
	c := recv(t, ch)
	if c.Deleted {
		t.Fatalf("empty-spec create must NOT be a tombstone: %+v", c)
	}

	got, err := b.Get(ctx, "role", "e")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Delete(ctx, "role", "e", got.Revision); err != nil {
		t.Fatal(err)
	}
	c = recv(t, ch)
	if !c.Deleted {
		t.Fatalf("delete MUST be a tombstone: %+v", c)
	}
	cancel()
	drain(ch)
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
	cancel()
	drain(ch)
}
