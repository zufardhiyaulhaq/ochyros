// internal/agent/backoff_test.go
package agent

import (
	"testing"
	"time"
)

func TestBackoffBoundsAndJitter(t *testing.T) {
	b := &backoff{base: time.Second, max: 60 * time.Second}
	seen := map[time.Duration]bool{}
	for i := 0; i < 8; i++ {
		d := b.next()
		if d < 0 || d > 60*time.Second {
			t.Fatalf("attempt %d out of bounds: %v", i, d)
		}
		seen[d] = true
	}
	if len(seen) < 2 {
		t.Fatal("expected jitter to produce varied delays")
	}
}
