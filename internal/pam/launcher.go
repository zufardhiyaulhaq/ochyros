// internal/pam/launcher.go
package pam

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"

	"github.com/creack/pty"
	"github.com/zufardhiyaulhaq/ochyros/internal/hostid"
)

const HelperVerb = "__session-helper" // the hidden re-exec verb; cmd/ochyros registers a cobra command with this name

// Config configures the PAM launcher (constructed once, reused per session).
type Config struct {
	Service string // /etc/pam.d/<service>; default "ochyros"
}

// Launcher implements hostid.Launcher by re-execing this binary as a PAM session helper.
type Launcher struct {
	cfg    Config
	newCmd func(extra []*os.File) *exec.Cmd // overridable in tests
}

// NewLauncher returns a Launcher that re-execs /proc/self/exe (os.Executable) __session-helper.
func NewLauncher(cfg Config) *Launcher {
	if cfg.Service == "" {
		cfg.Service = "ochyros"
	}
	l := &Launcher{cfg: cfg}
	l.newCmd = func(extra []*os.File) *exec.Cmd {
		exe, err := os.Executable()
		if err != nil {
			exe = os.Args[0]
		}
		c := exec.Command(exe, HelperVerb)
		c.ExtraFiles = extra // → child fds 3,4,5
		c.Stderr = os.Stderr // helper's internal errors surface in the agent log
		return c
	}
	return l
}

// Launch opens a PTY, re-execs the helper (slave=fd3, params-read=fd4, status-write=fd5),
// writes the session params, and reads the first status. "opened" ⇒ return the master +
// wait/resize; "denied" ⇒ *hostid.DenyError; anything else ⇒ a generic error.
func (l *Launcher) Launch(u *hostid.User, s hostid.SessionSpec, allowEnv []string, _ io.Writer) (*os.File, func() (int, error), func(cols, rows uint16) error, error) {
	ptmx, tty, err := pty.Open()
	if err != nil {
		return nil, nil, nil, err
	}
	paramsR, paramsW, err := os.Pipe()
	if err != nil {
		ptmx.Close()
		tty.Close()
		return nil, nil, nil, err
	}
	statusR, statusW, err := os.Pipe()
	if err != nil {
		ptmx.Close()
		tty.Close()
		paramsR.Close()
		paramsW.Close()
		return nil, nil, nil, err
	}
	p := sessionParams{
		Login: u.Login, Uid: u.Uid, Gid: u.Gid, Groups: u.Groups, Home: u.Home, Shell: u.Shell,
		Command: s.Command, Term: s.Term, Cols: s.Cols, Rows: s.Rows,
		Env: hostid.BuildEnv(u, s, allowEnv), Service: l.cfg.Service, Tty: tty.Name(), Rhost: s.Rhost,
	}
	cmd := l.newCmd([]*os.File{tty, paramsR, statusW})
	if err := cmd.Start(); err != nil {
		ptmx.Close()
		tty.Close()
		paramsR.Close()
		paramsW.Close()
		statusR.Close()
		statusW.Close()
		return nil, nil, nil, err
	}
	// parent drops the child-side fds
	tty.Close()
	paramsR.Close()
	statusW.Close()

	if err := writeParams(paramsW, p); err != nil {
		paramsW.Close()
		ptmx.Close()
		statusR.Close()
		_ = cmd.Wait()
		return nil, nil, nil, fmt.Errorf("pam: write params: %w", err)
	}
	paramsW.Close()

	br := bufio.NewReader(statusR)
	m, err := readStatus(br)
	if err != nil {
		ptmx.Close()
		statusR.Close()
		_ = cmd.Wait()
		return nil, nil, nil, fmt.Errorf("pam: read status: %w", err)
	}
	switch m.Phase {
	case phaseOpened:
		wait := func() (int, error) {
			em, rerr := readStatus(br)
			_ = cmd.Wait()
			statusR.Close()
			if rerr != nil {
				return -1, rerr
			}
			if em.Phase != phaseExited {
				return -1, fmt.Errorf("pam: unexpected final helper phase %q", em.Phase)
			}
			return em.Status, nil
		}
		resize := func(cols, rows uint16) error { return pty.Setsize(ptmx, &pty.Winsize{Cols: cols, Rows: rows}) }
		return ptmx, wait, resize, nil
	case phaseDenied:
		ptmx.Close()
		_ = cmd.Wait()
		statusR.Close()
		return nil, nil, nil, &hostid.DenyError{Stage: m.Stage, Reason: m.Reason, Code: m.Code}
	default:
		ptmx.Close()
		_ = cmd.Wait()
		statusR.Close()
		return nil, nil, nil, fmt.Errorf("pam: unexpected helper phase %q", m.Phase)
	}
}
