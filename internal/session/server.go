package session

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/hostid"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"github.com/zufardhiyaulhaq/ochyros/internal/telemetry"
)

// Serve terminates the client mTLS on stream (serverTLS presents the agent host cert and
// RequireAndVerifyClientCert vs the User CA root — this termination is the possession
// proof), reads control{Start}, runs the session via hostid, and pumps frames. m may be nil.
func Serve(stream net.Conn, serverTLS *tls.Config, allowEnv []string, launcher hostid.Launcher, m *telemetry.Metrics, sessionID string) error {
	tc := tls.Server(stream, serverTLS)
	if err := tc.Handshake(); err != nil {
		return err
	}
	defer tc.Close()
	sid, ok := clientUserID(tc.ConnectionState())
	if !ok {
		slog.Warn("audit session", "protocol", "native", "result", "denied", "reason", "client certificate is not a user identity")
		return fmt.Errorf("session: client certificate is not a user identity")
	}
	userID := sid.String()

	f, err := ReadFrame(tc)
	if err != nil {
		return err
	}
	if f.Tag != TagControl {
		return fmt.Errorf("session: first frame must be control, got tag %d", f.Tag)
	}
	ctrl, err := parseControl(f.Payload)
	if err != nil {
		return err
	}
	if ctrl.Type != "start" || ctrl.Start == nil {
		return fmt.Errorf("session: first control must be start")
	}
	st := ctrl.Start
	fw := newFrameWriter(tc)

	u, err := hostid.Resolve(st.Login)
	if err != nil {
		nativeInc(m, "denied")
		slog.Warn("audit session", "protocol", "native", "result", "denied", "login", st.Login, "reason", err.Error(), "user", userID)
		_ = writeControl(fw, Control{Type: "exit", Exit: &ExitMsg{Status: 1}})
		return nil
	}
	slog.Info("audit session.start", "protocol", "native", "session_id", sessionID, "login", u.Login, "uid", u.Uid, "user", userID, "pty", st.PTY, "pam", launcher != nil, u.HostIdentityAttr())

	spec := hostid.SessionSpec{Command: st.Command, PTY: st.PTY, Term: st.Term, Cols: st.Cols, Rows: st.Rows, SessionID: sessionID, Rhost: userID, Env: st.Env}
	ptmx, wait, setsize, err := hostid.Start(u, spec, allowEnv, launcher, nil)
	if err != nil {
		var de *hostid.DenyError
		if errors.As(err, &de) {
			nativeInc(m, "denied")
			slog.Warn("audit session.denied", "protocol", "native", "session_id", sessionID, "login", u.Login, "stage", de.Stage, "reason", de.Reason, "pam_code", de.Code, u.HostIdentityAttr())
		} else {
			nativeInc(m, "error")
			slog.Warn("audit session.error", "protocol", "native", "session_id", sessionID, "login", u.Login, "reason", err.Error())
		}
		_ = writeControl(fw, Control{Type: "exit", Exit: &ExitMsg{Status: 1}})
		return nil
	}
	if m != nil {
		m.NativeSessionsActive.Inc()
	}
	t0 := time.Now()

	// stdout: PTY → tag-2 frames; pumpDone closes when the pump has drained ptmx to EOF,
	// so all stdout frames are written before we send the exit frame.
	pumpDone := make(chan struct{})
	go func() {
		defer close(pumpDone)
		buf := make([]byte, 32*1024)
		for {
			n, err := ptmx.Read(buf)
			if n > 0 {
				_ = fw.write(TagStdout, buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()

	// read loop: tag-1 stdin → PTY; control resize; closed when the client disconnects
	clientGone := make(chan struct{})
	go func() {
		defer close(clientGone)
		for {
			fr, err := ReadFrame(tc)
			if err != nil {
				return
			}
			switch fr.Tag {
			case TagStdin:
				_, _ = ptmx.Write(fr.Payload)
			case TagControl:
				if c, err := parseControl(fr.Payload); err == nil && c.Type == "resize" && c.Resize != nil {
					_ = setsize(c.Resize.Cols, c.Resize.Rows)
				}
			}
		}
	}()

	done := make(chan int, 1)
	go func() { code, _ := wait(); done <- code }()

	var code int
	select {
	case code = <-done:
	case <-clientGone:
		ptmx.Close() // SIGHUP the child so it exits, then reap it
		code = <-done
		goto flush
	}
	ptmx.Close() // make the pump see EOF and drain remaining stdout
flush:
	<-pumpDone // all stdout frames are written before the exit frame
	_ = writeControl(fw, Control{Type: "exit", Exit: &ExitMsg{Status: code}})
	if m != nil {
		m.NativeSessionsActive.Dec()
		m.NativeSessionDuration.Observe(time.Since(t0).Seconds())
		m.NativeSessions.WithLabelValues("ok").Inc()
	}
	slog.Info("audit session.end", "protocol", "native", "session_id", sessionID, "exit_status", code, "duration_ms", time.Since(t0).Milliseconds())
	return nil
}

// clientUserID returns the verified client's SPIFFE id and true ONLY if it is a user
// identity (Kind=="user"). A host cert (which also chains to the shared root) is rejected —
// only human user certs may open a session (possession model, D-04).
func clientUserID(cs tls.ConnectionState) (identity.SpiffeID, bool) {
	if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
		return identity.SpiffeID{}, false
	}
	leaf := cs.VerifiedChains[0][0]
	if len(leaf.URIs) != 1 {
		return identity.SpiffeID{}, false
	}
	sid, err := identity.ParseSpiffeID(leaf.URIs[0])
	if err != nil || sid.Kind != "user" {
		return identity.SpiffeID{}, false
	}
	return sid, true
}

func nativeInc(m *telemetry.Metrics, result string) {
	if m != nil {
		m.NativeSessions.WithLabelValues(result).Inc()
	}
}
