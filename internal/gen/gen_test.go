// internal/gen/gen_test.go
package gen

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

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

func TestResetThenBumpIncrements(t *testing.T) {
	ctx := context.Background()
	b := newBackend(t)
	if err := Reset(ctx, b, "sid-a"); err != nil {
		t.Fatal(err)
	}
	if n, err := Bump(ctx, b, "sid-a", 0); err != nil || n != 1 {
		t.Fatalf("bump 0→1: %d %v", n, err)
	}
	if n, err := Bump(ctx, b, "sid-a", 1); err != nil || n != 2 {
		t.Fatalf("bump 1→2: %d %v", n, err)
	}
}

func TestBumpReplay(t *testing.T) {
	ctx := context.Background()
	b := newBackend(t)
	Reset(ctx, b, "sid-a")
	Bump(ctx, b, "sid-a", 0) // stored → 1
	if _, err := Bump(ctx, b, "sid-a", 0); !errors.Is(err, ErrReplay) {
		t.Fatalf("stale presented(0) vs stored(1) must be ErrReplay, got %v", err)
	}
}

func TestBumpAnomaly(t *testing.T) {
	ctx := context.Background()
	b := newBackend(t)
	Reset(ctx, b, "sid-a") // stored 0
	if _, err := Bump(ctx, b, "sid-a", 5); !errors.Is(err, ErrAnomaly) {
		t.Fatalf("presented(5) > stored(0) must be ErrAnomaly, got %v", err)
	}
}

func TestBumpNoIdentity(t *testing.T) {
	if _, err := Bump(context.Background(), newBackend(t), "unknown", 0); !errors.Is(err, ErrNoIdentity) {
		t.Fatalf("missing record must be ErrNoIdentity, got %v", err)
	}
}

func TestResetOverwritesAdvanced(t *testing.T) {
	ctx := context.Background()
	b := newBackend(t)
	Reset(ctx, b, "sid-a")
	if _, err := Bump(ctx, b, "sid-a", 0); err != nil {
		t.Fatal(err)
	} // stored → 1
	if _, err := Bump(ctx, b, "sid-a", 1); err != nil {
		t.Fatal(err)
	} // stored → 2
	if err := Reset(ctx, b, "sid-a"); err != nil {
		t.Fatal(err)
	} // must overwrite back to 0
	if n, err := Bump(ctx, b, "sid-a", 0); err != nil || n != 1 {
		t.Fatalf("after Reset, Bump(0) must be 1 (record reset to 0), got %d %v", n, err)
	}
}

func TestBumpConcurrentOneWinner(t *testing.T) {
	ctx := context.Background()
	b := newBackend(t)
	Reset(ctx, b, "sid-a") // stored 0
	const n = 8
	var wins int32
	var mu sync.Mutex
	var losers []error
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			next, err := Bump(ctx, b, "sid-a", 0)
			if err == nil && next == 1 {
				atomic.AddInt32(&wins, 1)
				return
			}
			// Not a winner: record the return for post-hoc assertion. A correct
			// implementation always rejects losers (err != nil); a nil here would be
			// a silent double-advance.
			mu.Lock()
			losers = append(losers, err)
			mu.Unlock()
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("exactly one concurrent Bump must win, got %d", wins)
	}
	if len(losers) != n-1 {
		t.Fatalf("expected %d losing calls, got %d", n-1, len(losers))
	}
	for i, err := range losers {
		if err == nil {
			t.Fatalf("loser %d returned nil error (must be a rejection, not a double-advance)", i)
		}
		if !errors.Is(err, ErrConcurrent) && !errors.Is(err, ErrReplay) {
			t.Fatalf("loser %d must be ErrConcurrent (CAS lost) or ErrReplay (read after commit), got %v", i, err)
		}
	}
}
