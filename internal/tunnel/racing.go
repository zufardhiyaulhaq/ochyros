// internal/tunnel/racing.go
package tunnel

import (
	"context"
	"crypto/tls"
	"fmt"
)

type dialResult struct {
	t    Tunnel
	name string
	err  error
}

// DialRace dials QUIC and TCP concurrently and returns whichever handshakes
// first. If TCP wins, onFallback fires (a signal that UDP/443 may be blocked).
// The loser is closed. (Background QUIC-upgrade-after-TCP is a later refinement.)
func DialRace(ctx context.Context, addr string, tc *tls.Config, quic, tcp Transport, onFallback func()) (Tunnel, string, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan dialResult, 2)
	go func() {
		t, err := quic.Dial(ctx, addr, tc)
		results <- dialResult{t, quic.Name(), err}
	}()
	go func() {
		t, err := tcp.Dial(ctx, addr, tc)
		results <- dialResult{t, tcp.Name(), err}
	}()

	var firstErr error
	for i := 0; i < 2; i++ {
		r := <-results
		if r.err != nil {
			firstErr = r.err
			continue
		}
		// Winner. Drain/close the other result when it arrives.
		go func() {
			if i == 0 {
				if other := <-results; other.t != nil {
					other.t.Close()
				}
			}
		}()
		if r.name == tcp.Name() && onFallback != nil {
			onFallback()
		}
		return r.t, r.name, nil
	}
	return nil, "", fmt.Errorf("tunnel: both transports failed: %w", firstErr)
}
