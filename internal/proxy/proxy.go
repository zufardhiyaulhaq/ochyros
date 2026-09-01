// internal/proxy/proxy.go
package proxy

import (
	"context"
	"io"
	"net"

	"github.com/oklog/ulid/v2"
	"github.com/zufardhiyaulhaq/ochyros/internal/tunnel"
	"github.com/zufardhiyaulhaq/ochyros/internal/wire"
)

type Config struct {
	UpstreamTarget string // the host:port the agent should dial (M1: fixed)
}

// HandleClient opens a stream backwards on the tunnel, writes the preamble, then
// pipes bytes both ways. The proxy never inspects payload.
func HandleClient(ctx context.Context, client net.Conn, t tunnel.Tunnel, cfg Config) error {
	defer client.Close()
	stream, err := t.OpenStream(ctx)
	if err != nil {
		return err
	}
	defer stream.Close()
	if err := wire.WriteDialRequest(stream, wire.DialRequest{
		Protocol:  "tcp",
		Target:    cfg.UpstreamTarget,
		RequestID: ulid.Make().String(),
	}); err != nil {
		return err
	}
	go func() { io.Copy(stream, client); stream.Close() }()
	_, err = io.Copy(client, stream)
	return err
}
