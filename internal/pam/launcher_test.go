// internal/pam/launcher_test.go
package pam

import (
	"bufio"
	"errors"
	"io"
	"os"
	"os/exec"
	"testing"

	"github.com/zufardhiyaulhaq/ochyros/internal/hostid"
)

// fakeHelper points the launcher at this test binary re-running TestHelperProcess.
func fakeHelper(scenario string) func(extra []*os.File) *exec.Cmd {
	return func(extra []*os.File) *exec.Cmd {
		c := exec.Command(os.Args[0], "-test.run=TestHelperProcess")
		c.Env = append(os.Environ(), "GO_WANT_HELPER=1", "HELPER_SCENARIO="+scenario)
		c.ExtraFiles = extra
		return c
	}
}

// TestHelperProcess is not a real test: it is the fake helper child. fds: 3=slave,4=params,5=status.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER") != "1" {
		return
	}
	params := os.NewFile(4, "params")
	status := os.NewFile(5, "status")
	_, _ = io.Copy(io.Discard, params) // drain the params object
	switch os.Getenv("HELPER_SCENARIO") {
	case "opened_exit7":
		_ = writeStatus(status, statusMsg{Phase: phaseOpened})
		_ = writeStatus(status, statusMsg{Phase: phaseExited, Status: 7})
	case "denied":
		_ = writeStatus(status, statusMsg{Phase: phaseDenied, Stage: "acct_mgmt", Reason: "account expired", Code: 13})
	}
	os.Exit(0)
}

func asDeny(err error, t **hostid.DenyError) bool { return errors.As(err, t) }

func newTestLauncher(scenario string) *Launcher {
	l := NewLauncher(Config{Service: "ochyros"})
	l.newCmd = fakeHelper(scenario)
	return l
}

func TestLaunchOpenedThenExit(t *testing.T) {
	l := newTestLauncher("opened_exit7")
	u := &hostid.User{Login: "alice", Home: "/tmp", Shell: "/bin/sh"}
	ptmx, wait, resize, err := l.Launch(u, hostid.SessionSpec{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ptmx.Close()
	if err := resize(80, 24); err != nil {
		t.Fatalf("resize: %v", err)
	}
	code, err := wait()
	if err != nil || code != 7 {
		t.Fatalf("wait=(%d,%v), want (7,nil)", code, err)
	}
}

func TestLaunchDeniedReturnsDenyError(t *testing.T) {
	l := newTestLauncher("denied")
	u := &hostid.User{Login: "alice", Home: "/tmp", Shell: "/bin/sh"}
	_, _, _, err := l.Launch(u, hostid.SessionSpec{}, nil, nil)
	var de *hostid.DenyError
	if err == nil || !asDeny(err, &de) || de.Stage != "acct_mgmt" || de.Code != 13 {
		t.Fatalf("want DenyError{acct_mgmt,13}, got %v", err)
	}
}

func TestStatusRoundTrip(t *testing.T) {
	pr, pw := io.Pipe()
	go func() { _ = writeStatus(pw, statusMsg{Phase: phaseExited, Status: 5}); pw.Close() }()
	m, err := readStatus(bufio.NewReader(pr))
	if err != nil || m.Phase != phaseExited || m.Status != 5 {
		t.Fatalf("roundtrip: %+v %v", m, err)
	}
}
