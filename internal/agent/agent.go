package agent

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"slices"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/tunnel"
	"github.com/zufardhiyaulhaq/ochyros/internal/wire"
)

// SSHHandler serves the SSH wire protocol on a relayed stream. *sshsrv.Server satisfies it.
type SSHHandler interface {
	Serve(stream net.Conn, sessionID string) error
}

// SessionHandler serves the native session protocol on a relayed stream.
type SessionHandler interface {
	Serve(stream net.Conn, sessionID string) error
}

type Config struct {
	Allowlist []string       // exact host:port targets the proxy may name (SSRF guard)
	SSH       SSHHandler     // optional; when set, Protocol=="ssh" streams go here
	Session   SessionHandler // optional; when set, Protocol=="session" streams go here
}

// prefixConn presents br's buffered-then-stream bytes for reads while delegating
// writes/close/addrs/deadlines to the underlying stream.
type prefixConn struct {
	r io.Reader
	net.Conn
}

func (c prefixConn) Read(p []byte) (int, error) { return c.r.Read(p) }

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
	// Bound the time to read the routing preamble, then clear the deadline so the
	// relay/SSH session (which keeps using the underlying stream) is not time-bounded.
	_ = stream.SetReadDeadline(time.Now().Add(10 * time.Second))
	req, err := wire.ReadDialRequest(br)
	if err != nil {
		slog.Warn("agent: bad preamble", "err", err)
		return
	}
	_ = stream.SetReadDeadline(time.Time{})
	if req.Protocol == "ssh" {
		if cfg.SSH == nil {
			slog.Warn("agent: ssh stream but no SSH handler configured")
			return
		}
		// br may hold session bytes already read past the preamble; present them
		// first, then the raw stream, while delegating writes/close to stream.
		sc := prefixConn{r: io.MultiReader(br, stream), Conn: stream}
		if err := cfg.SSH.Serve(sc, req.RequestID); err != nil {
			slog.Warn("agent: ssh session ended", "err", err, "request_id", req.RequestID)
		}
		return
	}
	if req.Protocol == "session" {
		if cfg.Session == nil {
			slog.Warn("agent: session stream but no Session handler configured")
			return
		}
		// br may hold session bytes already read past the preamble; present them
		// first, then the raw stream, while delegating writes/close to stream.
		sc := prefixConn{r: io.MultiReader(br, stream), Conn: stream}
		if err := cfg.Session.Serve(sc, req.RequestID); err != nil {
			slog.Warn("agent: native session ended", "err", err, "request_id", req.RequestID)
		}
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
