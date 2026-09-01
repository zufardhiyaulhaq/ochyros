package agent

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"slices"

	"github.com/zufardhiyaulhaq/ochyros/internal/tunnel"
	"github.com/zufardhiyaulhaq/ochyros/internal/wire"
)

type Config struct {
	Allowlist []string // exact host:port targets the proxy may name (SSRF guard)
}

func allowed(target string, allow []string) bool {
	return slices.Contains(allow, target)
}

// Serve accepts streams on the tunnel until it errors, handling each concurrently.
func Serve(ctx context.Context, t tunnel.Tunnel, cfg Config) error {
	for {
		stream, err := t.AcceptStream(ctx)
		if err != nil {
			return err
		}
		go handle(stream, cfg)
	}
}

func handle(stream net.Conn, cfg Config) {
	defer stream.Close()
	br := bufio.NewReader(stream)
	req, err := wire.ReadDialRequest(br)
	if err != nil {
		slog.Warn("agent: bad preamble", "err", err)
		return
	}
	if !allowed(req.Target, cfg.Allowlist) {
		slog.Warn("agent: target not allowed", "target", req.Target, "request_id", req.RequestID)
		return
	}
	up, err := net.Dial("tcp", req.Target)
	if err != nil {
		slog.Warn("agent: upstream dial failed", "target", req.Target, "err", err)
		return
	}
	defer up.Close()
	// stream → upstream uses the buffered reader (it may hold bytes already read).
	go func() { io.Copy(up, br); up.Close() }()
	io.Copy(stream, up)
}
