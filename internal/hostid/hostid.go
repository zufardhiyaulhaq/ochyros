package hostid

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"

	"github.com/creack/pty"
)

type User struct {
	Login       string
	Uid, Gid    uint32
	Home, Shell string
	Groups      []uint32
	Source      string // files|sss|unknown (detected from /etc/passwd)
}

// Mode is the host-user provisioning mode (agent-level in M3c-1; per-role in M4).
type Mode string

const (
	ModeRequire   Mode = "require"   // user must already exist (default)
	ModeDirectory Mode = "directory" // resolve via NSS/SSSD (needs a cgo build)
)

// HostIdentityAttr returns the host_identity audit group for u.
func (u *User) HostIdentityAttr() slog.Attr {
	return slog.Group("host_identity",
		"login", u.Login, "uid", u.Uid, "gid", u.Gid, "groups", u.Groups,
		"home", u.Home, "shell", u.Shell, "source", u.Source, "created_by_ochyros", false)
}

type SessionSpec struct {
	Command    []string // empty ⇒ interactive login shell
	PTY        bool
	Term       string
	Cols, Rows uint16
	SessionID  string
	Rhost      string            // client identity for PAM_RHOST / audit (optional)
	Env        map[string]string // client-requested; allowlisted in Start
}

// Launcher launches a session process in place of hostid's default direct launch (e.g. the
// PAM helper). nil ⇒ Start uses the built-in pty path.
type Launcher interface {
	Launch(u *User, s SessionSpec, allowEnv []string, out io.Writer) (*os.File, func() (int, error), func(cols, rows uint16) error, error)
}

// DenyError is a policy denial from a Launcher (e.g. PAM pam_acct_mgmt / pam_open_session).
// Servers route it to an audit "session.denied" event; deny-wins (D-08) — no shell runs.
type DenyError struct {
	Stage  string // "acct_mgmt" | "open_session"
	Reason string
	Code   int // underlying PAM return code
}

func (e *DenyError) Error() string {
	return fmt.Sprintf("pam %s denied: %s (code %d)", e.Stage, e.Reason, e.Code)
}

// BuildEnv returns the child environment (base + allowlisted extras). Exported so the PAM
// launcher's parent builds it once and passes it to the helper.
func BuildEnv(u *User, s SessionSpec, allowEnv []string) []string { return buildEnv(u, s, allowEnv) }

// Resolve looks up an OS user via NSS (os/user). require mode: an absent user is an error.
func Resolve(login string) (*User, error) {
	u, err := user.Lookup(login)
	if err != nil {
		return nil, fmt.Errorf("hostid: user %q not found (require mode): %w", login, err)
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return nil, err
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return nil, err
	}
	var groups []uint32
	if gidStrs, err := u.GroupIds(); err == nil {
		for _, g := range gidStrs {
			if v, err := strconv.ParseUint(g, 10, 32); err == nil {
				groups = append(groups, uint32(v))
			}
		}
	}
	return &User{
		Login: u.Username, Uid: uint32(uid), Gid: uint32(gid),
		Home: u.HomeDir, Shell: defaultShell(), Groups: groups, Source: detectSource(u.Username),
	}, nil
}

func defaultShell() string {
	for _, s := range []string{"/bin/bash", "/bin/sh"} {
		if _, err := os.Stat(s); err == nil {
			return s
		}
	}
	return "/bin/sh"
}

// Start launches the session command as u, on a PTY, dropping privileges when the agent
// runs as root. out (optional) receives a copy of the PTY output — an io.Writer seam for
// M6 recording; pass nil in M3a. Returns the PTY master, a wait func (exit status), and a
// resize func.
func Start(u *User, s SessionSpec, allowEnv []string, launcher Launcher, out io.Writer) (*os.File, func() (int, error), func(cols, rows uint16) error, error) {
	if launcher != nil {
		return launcher.Launch(u, s, allowEnv, out)
	}
	var cmd *exec.Cmd
	if len(s.Command) == 0 {
		cmd = exec.Command(u.Shell, "-l")
	} else {
		cmd = exec.Command("/bin/sh", "-c", strings.Join(s.Command, " "))
	}
	cmd.Dir = u.Home
	cmd.Env = buildEnv(u, s, allowEnv)
	cmd.SysProcAttr = credentialAttr(u) // Credential only; pty.Start adds Setsid+Setctty

	f, err := pty.Start(cmd)
	if err != nil {
		return nil, nil, nil, err
	}
	if s.Cols > 0 || s.Rows > 0 {
		_ = pty.Setsize(f, &pty.Winsize{Rows: s.Rows, Cols: s.Cols})
	}
	wait := func() (int, error) { return exitCode(cmd.Wait()), nil }
	setsize := func(cols, rows uint16) error { return pty.Setsize(f, &pty.Winsize{Rows: rows, Cols: cols}) }
	_ = out // used by M6 (the caller tees; kept in the signature as the recording seam)
	return f, wait, setsize, nil
}

// credentialAttr drops to u when the agent runs as root and u is not root; otherwise nil
// (dev mode: run as the current user). pty.Start adds Setsid+Setctty.
func credentialAttr(u *User) *syscall.SysProcAttr {
	if os.Geteuid() == 0 && u.Uid != 0 {
		return &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: u.Uid, Gid: u.Gid, Groups: u.Groups}}
	}
	return nil
}

func buildEnv(u *User, s SessionSpec, allowEnv []string) []string {
	env := []string{
		"HOME=" + u.Home, "SHELL=" + u.Shell, "USER=" + u.Login, "LOGNAME=" + u.Login,
		"PATH=/usr/local/bin:/usr/bin:/bin",
	}
	if s.Term != "" {
		env = append(env, "TERM="+s.Term)
	}
	if s.SessionID != "" {
		env = append(env, "OCHYROS_SESSION_ID="+s.SessionID)
	}
	allow := map[string]bool{}
	for _, k := range allowEnv {
		allow[k] = true
	}
	for k, v := range s.Env {
		if allow[k] {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}
