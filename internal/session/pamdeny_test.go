package session

import (
	"bytes"
	"crypto/tls"
	"io"
	"log/slog"
	"os"
	"os/user"
	"strings"
	"testing"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/hostid"
)

type denyLauncher struct{ de *hostid.DenyError }

func (d denyLauncher) Launch(u *hostid.User, s hostid.SessionSpec, allowEnv []string, out io.Writer) (*os.File, func() (int, error), func(cols, rows uint16) error, error) {
	return nil, nil, nil, d.de
}

func TestServePAMDenyAudits(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(old)

	serverTLS, clientTLS, _ := mtlsPair(t, "node-7")
	a, b := socketPair(t)
	dl := denyLauncher{de: &hostid.DenyError{Stage: "acct_mgmt", Reason: "expired", Code: 13}}
	go Serve(a, serverTLS, nil, dl, nil, "sess-deny")
	tc := tls.Client(b, clientTLS)
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	fw := newFrameWriter(tc)
	cu, _ := user.Current() // resolves; the deny happens at Launch, not Resolve
	writeControl(fw, Control{Type: "start", Start: &StartMsg{Login: cu.Username, Command: []string{"echo hi"}, PTY: true}})

	exit, sawStdout := -1, false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		f, err := ReadFrame(tc)
		if err != nil {
			break
		}
		switch f.Tag {
		case TagStdout:
			sawStdout = true
		case TagControl:
			if c, _ := parseControl(f.Payload); c.Type == "exit" && c.Exit != nil {
				exit = c.Exit.Status
			}
		}
		if exit >= 0 {
			break
		}
	}
	if exit != 1 {
		t.Fatalf("deny must exit 1, got %d", exit)
	}
	if sawStdout {
		t.Fatal("no shell output on deny")
	}
	if !strings.Contains(buf.String(), "session.denied") || !strings.Contains(buf.String(), "acct_mgmt") {
		t.Fatalf("missing session.denied audit: %s", buf.String())
	}
}
