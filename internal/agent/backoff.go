// internal/agent/backoff.go
package agent

import (
	"math"
	"math/rand/v2"
	"time"
)

type backoff struct {
	base, max time.Duration
	attempt   int
}

// next returns an exponentially growing, fully-jittered delay capped at max.
func (b *backoff) next() time.Duration {
	exp := float64(b.base) * math.Pow(2, float64(b.attempt))
	if exp > float64(b.max) {
		exp = float64(b.max)
	}
	b.attempt++
	return time.Duration(rand.Float64() * exp) // full jitter: [0, exp)
}

func (b *backoff) reset() { b.attempt = 0 }
