// internal/sshsrv/server.go
package sshsrv

import (
	"bytes"
	"fmt"
	"log/slog"
	"net"

	"golang.org/x/crypto/ssh"

	"github.com/zufardhiyaulhaq/ochyros/internal/hostid"
	"github.com/zufardhiyaulhaq/ochyros/internal/telemetry"
)

type Config struct {
	UserCA     ssh.PublicKey      // SSH User CA public key (validates client certs)
	HostSigner ssh.Signer         // the agent's SSH host cert signer
	AllowEnv   []string           // env vars a client may set
	NodeID     string             // this agent's host id (audit)
	Metrics    *telemetry.Metrics // optional; when nil, no ssh-session metrics are recorded
	Launcher   hostid.Launcher    // optional; non-nil ⇒ sessions run under the PAM helper
}

type Server struct{ cfg Config }

func New(cfg Config) *Server { return &Server{cfg: cfg} }

func (s *Server) serverConfig() *ssh.ServerConfig {
	checker := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			return bytes.Equal(auth.Marshal(), s.cfg.UserCA.Marshal())
		},
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			cert, ok := key.(*ssh.Certificate)
			if !ok || cert.CertType != ssh.UserCert {
				slog.Warn("audit auth", "result", "denied", "reason", "not a user certificate", "login", conn.User())
				return nil, fmt.Errorf("only SSH user certificates are accepted")
			}
			// checker.Authenticate enforces IsUserAuthority (the cert is signed by the TRUSTED
			// User CA) AND CheckCert (principals/validity/signature). CheckCert alone does NOT
			// check the authority in x/crypto/ssh v0.55.0 — using it alone is an auth bypass.
			if _, err := checker.Authenticate(conn, key); err != nil {
				slog.Warn("audit auth", "result", "denied", "reason", err.Error(), "login", conn.User())
				return nil, err
			}
			slog.Info("audit auth", "result", "ok", "login", conn.User(), "ochyros_user", cert.KeyId)
			return &ssh.Permissions{Extensions: map[string]string{"ochyros-user": cert.KeyId}}, nil
		},
	}
	cfg.AddHostKey(s.cfg.HostSigner)
	return cfg
}

// Serve runs the SSH server on one relayed tunnel stream. sessionID threads audit events.
func (s *Server) Serve(stream net.Conn, sessionID string) error {
	conn, chans, reqs, err := ssh.NewServerConn(stream, s.serverConfig())
	if err != nil {
		return err
	}
	defer conn.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "only session channels are supported")
			continue
		}
		go s.serveSession(conn, nc, sessionID)
	}
	return nil
}
