package hostid

import (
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
	ptmx, wait, _, err := Start(u, SessionSpec{Command: []string{"echo hi"}, PTY: true, Term: "xterm", Cols: 80, Rows: 24}, nil, nil)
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
