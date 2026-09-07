// internal/sshsrv/session.go
package sshsrv

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/zufardhiyaulhaq/ochyros/internal/hostid"
)

type ptyReqMsg struct {
	Term                 string
	Cols, Rows, Wpx, Hpx uint32
	Modes                string
}
type winChMsg struct{ Cols, Rows, Wpx, Hpx uint32 }
type execMsg struct{ Command string }
type envMsg struct{ Key, Value string }
type exitMsg struct{ Status uint32 }

func sendExit(ch ssh.Channel, code int) {
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(exitMsg{Status: uint32(code)}))
}

func (s *Server) serveSession(conn *ssh.ServerConn, nc ssh.NewChannel, sessionID string) {
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	defer ch.Close()

	login := conn.User()
	u, err := hostid.Resolve(login)
	if err != nil {
		if s.cfg.Metrics != nil {
			s.cfg.Metrics.SSHSessions.WithLabelValues("denied").Inc()
		}
		io.WriteString(ch.Stderr(), "access denied: "+err.Error()+"\r\n")
		slog.Warn("audit session", "result", "denied", "login", login, "reason", err.Error())
		sendExit(ch, 1)
		return
	}

	spec := hostid.SessionSpec{SessionID: sessionID, Env: map[string]string{}}
	var (
		setsize  func(cols, rows uint16) error
		started  bool
		launched bool
		t0       time.Time
		done     = make(chan int, 1)
	)

	start := func() {
		if os.Geteuid() != 0 {
			slog.Warn("sshsrv: agent not root; running as current user (dev mode)", "requested_login", u.Login)
		}
		slog.Info("audit session.start", "session_id", sessionID, "login", u.Login, "uid", u.Uid, "node", s.cfg.NodeID, "pty", spec.PTY, "pam", s.cfg.Launcher != nil, u.HostIdentityAttr())
		ptmx, wait, ss, err := hostid.Start(u, spec, s.cfg.AllowEnv, s.cfg.Launcher, nil)
		if err != nil {
			var de *hostid.DenyError
			if errors.As(err, &de) {
				if s.cfg.Metrics != nil {
					s.cfg.Metrics.SSHSessions.WithLabelValues("denied").Inc()
				}
				slog.Warn("audit session.denied", "session_id", sessionID, "login", u.Login, "node", s.cfg.NodeID, "stage", de.Stage, "reason", de.Reason, "pam_code", de.Code, u.HostIdentityAttr())
				io.WriteString(ch.Stderr(), "access denied: "+de.Reason+"\r\n")
			} else {
				if s.cfg.Metrics != nil {
					s.cfg.Metrics.SSHSessions.WithLabelValues("error").Inc()
				}
				io.WriteString(ch.Stderr(), "failed to start session: "+err.Error()+"\r\n")
			}
			done <- 1
			return
		}
		setsize = ss
		started = true
		if s.cfg.Metrics != nil {
			s.cfg.Metrics.SSHSessionsActive.Inc()
			t0 = time.Now()
		}
		go func() { _, _ = io.Copy(ptmx, ch) }() // stdin
		go func() { _, _ = io.Copy(ch, ptmx) }() // stdout (M6: MultiWriter w/ recorder)
		go func() { code, _ := wait(); ptmx.Close(); done <- code }()
	}

	for {
		select {
		case req, ok := <-reqs:
			if !ok {
				reqs = nil
				continue
			}
			switch req.Type {
			case "pty-req":
				var p ptyReqMsg
				if ssh.Unmarshal(req.Payload, &p) == nil {
					spec.PTY = true
					spec.Term = p.Term
					spec.Cols = uint16(p.Cols)
					spec.Rows = uint16(p.Rows)
				}
				req.Reply(true, nil)
			case "env":
				var e envMsg
				if ssh.Unmarshal(req.Payload, &e) == nil {
					spec.Env[e.Key] = e.Value // allowlist enforced in hostid.Start
				}
				req.Reply(true, nil)
			case "shell":
				if launched {
					req.Reply(false, nil)
					continue
				}
				launched = true
				req.Reply(true, nil)
				start()
			case "exec":
				if launched {
					req.Reply(false, nil)
					continue
				}
				var e execMsg
				_ = ssh.Unmarshal(req.Payload, &e)
				spec.Command = []string{e.Command}
				slog.Info("audit exec", "session_id", sessionID, "login", login, "command", e.Command)
				launched = true
				req.Reply(true, nil)
				start()
			case "window-change":
				var w winChMsg
				if ssh.Unmarshal(req.Payload, &w) == nil {
					if started && setsize != nil {
						_ = setsize(uint16(w.Cols), uint16(w.Rows))
					} else {
						spec.Cols = uint16(w.Cols)
						spec.Rows = uint16(w.Rows)
					}
				}
				req.Reply(false, nil)
			default:
				// "signal" and others: interactive Ctrl-C reaches the shell via the PTY
				// line discipline, so out-of-band signal forwarding is deferred (M3+).
				req.Reply(false, nil)
			}
		case code := <-done:
			if started && s.cfg.Metrics != nil {
				s.cfg.Metrics.SSHSessionsActive.Dec()
				s.cfg.Metrics.SSHSessionDuration.Observe(time.Since(t0).Seconds())
				s.cfg.Metrics.SSHSessions.WithLabelValues("ok").Inc()
			}
			sendExit(ch, code)
			slog.Info("audit session.end", "session_id", sessionID, "exit_status", code)
			return
		}
	}
}
