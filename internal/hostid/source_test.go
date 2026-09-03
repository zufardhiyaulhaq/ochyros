package hostid

import (
	"log/slog"
	"os/user"
	"strings"
	"testing"
)

func TestDetectSourceReaderFilesVsDirectory(t *testing.T) {
	passwd := "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"
	if src, ok := detectSourceReader(strings.NewReader(passwd), "alice"); src != "files" || !ok {
		t.Fatalf("present login: got %q %v", src, ok)
	}
	if src, ok := detectSourceReader(strings.NewReader(passwd), "sssduser"); src != "sss" || ok {
		t.Fatalf("absent login: got %q %v", src, ok)
	}
	// a login that is a prefix of another must not match ("al" vs "alice")
	if src, _ := detectSourceReader(strings.NewReader(passwd), "al"); src != "sss" {
		t.Fatalf("prefix login must not match: got %q", src)
	}
}

func TestResolveSetsSource(t *testing.T) {
	cu, err := user.Current()
	if err != nil {
		t.Skip("no current user")
	}
	u, err := Resolve(cu.Username)
	if err != nil {
		t.Fatal(err)
	}
	// On Linux CI/dev hosts the current user is in /etc/passwd ("files"). On macOS,
	// regular users are served by Open Directory rather than /etc/passwd, so detectSource
	// legitimately returns "sss"; "unknown" if /etc/passwd is unreadable. Assert Resolve
	// wired Source to whatever detectSource independently reports for this user.
	if u.Source != detectSource(cu.Username) {
		t.Fatalf("current user source = %q, want %q (detectSource)", u.Source, detectSource(cu.Username))
	}
	if u.Source != "files" && u.Source != "sss" && u.Source != "unknown" {
		t.Fatalf("current user source = %q, want files|sss|unknown", u.Source)
	}
}

func TestHostIdentityAttr(t *testing.T) {
	u := &User{Login: "alice", Uid: 1000, Gid: 1000, Home: "/home/alice", Shell: "/bin/bash", Source: "sss"}
	a := u.HostIdentityAttr()
	if a.Key != "host_identity" || a.Value.Kind() != slog.KindGroup {
		t.Fatalf("attr = %s (%s)", a.Key, a.Value.Kind())
	}
	got := map[string]string{}
	for _, kv := range a.Value.Group() {
		got[kv.Key] = kv.Value.String()
	}
	if got["login"] != "alice" || got["source"] != "sss" || got["created_by_ochyros"] != "false" {
		t.Fatalf("group = %v", got)
	}
}

func TestCGOEnabledIsBool(t *testing.T) {
	// CGOEnabled tracks the build cgo setting via the automatic cgo/!cgo constraint
	// (driven by CGO_ENABLED, NOT a -tags nocgo flag). This reference keeps cgo_cgo.go
	// compiling under the default build; cgo_nocgo.go is compiled under `CGO_ENABLED=0 go test`.
	_ = CGOEnabled
}
