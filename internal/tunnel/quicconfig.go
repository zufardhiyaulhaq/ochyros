// internal/tunnel/quicconfig.go
package tunnel

import (
	"time"

	"github.com/quic-go/quic-go"
)

// quicConfig sets built-in keepalive + idle timeout. Do not hand-roll pings.
func quicConfig() *quic.Config {
	return &quic.Config{
		KeepAlivePeriod: 30 * time.Second,
		MaxIdleTimeout:  90 * time.Second,
	}
}
