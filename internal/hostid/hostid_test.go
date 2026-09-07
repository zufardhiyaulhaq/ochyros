package hostid

import (
	"errors"
	"io"
	"os"
	"os/user"
	"strings"
	"testing"
)

func TestResolveCurrentUser(t *testing.T) {
	cu, err := user.Current()
	if err != nil {
		t.Skip("no current user")
	}
	u, err := Resolve(cu.Username)
	if err != nil {
		t.Fatal(err)
	}
	if u.Login != cu.Username || u.Home == "" {
		t.Fatalf("bad resolve: %+v", u)
	}
}

func TestResolveAbsentErrors(t *testing.T) {
	if _, err := Resolve("nope_no_such_user_zzz"); err == nil {
		t.Fatal("absent user must error (require mode)")
	}
}

func TestStartExecEchoExitZero(t *testing.T) {
	cu, _ := user.Current()
	u, err := Resolve(cu.Username)
	if err != nil {
		t.Fatal(err)
	}
	ptmx, wait, _, err := Start(u, SessionSpec{Command: []string{"echo hi"}, PTY: true, Term: "xterm", Cols: 80, Rows: 24}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ptmx.Close()
	// drain the PTY master until it errors (EIO once the child exits + closes the slave)
	var out []byte
	buf := make([]byte, 4096)
	for {
		n, err := ptmx.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			break
		}
	}
	code, _ := wait()
	if code != 0 {
		t.Fatalf("exit=%d", code)
	}
	if !strings.Contains(string(out), "hi") {
		t.Fatalf("output=%q", out)
	}
}

func TestStartNilLauncherStillRuns(t *testing.T) {
	cu, _ := user.Current()
	u, err := Resolve(cu.Username)
	if err != nil {
		t.Fatal(err)
	}
	// nil launcher ⇒ the direct pty path; a trivial command exits 0
	ptmx, wait, _, err := Start(u, SessionSpec{Command: []string{"true"}, PTY: true}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ptmx.Close()
	buf := make([]byte, 256)
	for {
		if _, e := ptmx.Read(buf); e != nil {
			break
		}
	}
	if code, _ := wait(); code != 0 {
		t.Fatalf("exit=%d", code)
	}
}

type fakeLauncher struct {
	gotEnv   []string
	gotRhost string
	ret      error
}

func (f *fakeLauncher) Launch(u *User, s SessionSpec, allowEnv []string, out io.Writer) (*os.File, func() (int, error), func(cols, rows uint16) error, error) {
	f.gotEnv = BuildEnv(u, s, allowEnv)
	f.gotRhost = s.Rhost
	if f.ret != nil {
		return nil, nil, nil, f.ret
	}
	return nil, func() (int, error) { return 3, nil }, func(uint16, uint16) error { return nil }, nil
}

func TestStartDelegatesToLauncher(t *testing.T) {
	fl := &fakeLauncher{}
	u := &User{Login: "alice", Home: "/home/alice", Shell: "/bin/sh"}
	_, wait, _, err := Start(u, SessionSpec{Rhost: "spiffe://x/user/alice"}, []string{"LANG"}, fl, nil)
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := wait(); code != 3 {
		t.Fatalf("delegated wait=%d, want 3", code)
	}
	if fl.gotRhost != "spiffe://x/user/alice" {
		t.Fatalf("launcher saw rhost %q", fl.gotRhost)
	}
	var hasUser bool
	for _, kv := range fl.gotEnv {
		if kv == "USER=alice" {
			hasUser = true
		}
	}
	if !hasUser {
		t.Fatalf("BuildEnv missing USER=alice: %v", fl.gotEnv)
	}
}

func TestDenyError(t *testing.T) {
	e := &DenyError{Stage: "acct_mgmt", Reason: "account expired", Code: 13}
	var err error = e
	var de *DenyError
	if !errors.As(err, &de) || de.Stage != "acct_mgmt" {
		t.Fatalf("errors.As failed: %v", err)
	}
	if e.Error() == "" {
		t.Fatal("Error() empty")
	}
}
