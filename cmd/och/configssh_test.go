package main

import "testing"

func TestSSHConfigBlock(t *testing.T) {
	b := sshConfigBlock("127.0.0.1:8022", "acme", "/home/alice/.ochyros")
	for _, want := range []string{
		"# BEGIN ochyros", "# END ochyros",
		"Host *.acme",
		"ProxyCommand och proxy ssh --node %h --proxy 127.0.0.1:8022",
		"IdentityFile /home/alice/.ochyros/id_ed25519",
		"CertificateFile /home/alice/.ochyros/id_ed25519-cert.pub",
	} {
		if !contains(b, want) {
			t.Fatalf("config block missing %q\n%s", want, b)
		}
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
