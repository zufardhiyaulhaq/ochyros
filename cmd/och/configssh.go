package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
)

func sshConfigBlock(proxyAddr, domain, keysDir string) string {
	return fmt.Sprintf(`# BEGIN ochyros
Host *.%s
  ProxyCommand och proxy ssh --node %%h --proxy %s
  IdentityFile %s/id_ed25519
  CertificateFile %s/id_ed25519-cert.pub
  PubkeyAuthentication yes
# END ochyros
`, domain, proxyAddr, keysDir, keysDir)
}

func newConfigCmd() *cobra.Command {
	c := &cobra.Command{Use: "config", Short: "Generate client config"}
	var proxyAddr, domain, keysDir, out, knownHosts string
	ssh := &cobra.Command{Use: "ssh", Short: "Emit an OpenSSH config + known_hosts CA line", RunE: func(cmd *cobra.Command, _ []string) error {
		block := sshConfigBlock(proxyAddr, domain, keysDir)
		if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
			return err
		}
		if err := appendManaged(out, block); err != nil {
			return err
		}
		// known_hosts @cert-authority line trusts any agent host cert
		caPub, err := os.ReadFile(filepath.Join(keysDir, "ssh_host_ca.pub"))
		if err != nil {
			return fmt.Errorf("read ssh_host_ca.pub (run `och login` first): %w", err)
		}
		line := fmt.Sprintf("@cert-authority *.%s %s", domain, string(caPub))
		if err := os.MkdirAll(filepath.Dir(knownHosts), 0o700); err != nil {
			return err
		}
		if err := appendManaged(knownHosts, "# BEGIN ochyros\n"+line+"# END ochyros\n"); err != nil {
			return err
		}
		fmt.Printf("wrote %s and %s\n", out, knownHosts)
		return nil
	}}
	home, _ := os.UserHomeDir()
	ssh.Flags().StringVar(&proxyAddr, "proxy", "127.0.0.1:8022", "proxy ssh client listener")
	ssh.Flags().StringVar(&domain, "domain", "acme", "host domain suffix")
	ssh.Flags().StringVar(&keysDir, "keys-dir", filepath.Join(home, ".ochyros"), "where och login wrote the SSH key/cert")
	ssh.Flags().StringVar(&out, "out", filepath.Join(home, ".ssh", "config"), "OpenSSH config file")
	ssh.Flags().StringVar(&knownHosts, "known-hosts", filepath.Join(home, ".ssh", "known_hosts"), "OpenSSH known_hosts file")
	c.AddCommand(ssh)
	return c
}

// appendManaged replaces an existing "# BEGIN ochyros" … "# END ochyros" block in path
// (or appends one), leaving other content intact — idempotent.
func appendManaged(path, block string) error {
	existing, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	out := stripManaged(string(existing)) + block
	return os.WriteFile(path, []byte(out), 0o600)
}

func stripManaged(s string) string {
	const begin, end = "# BEGIN ochyros", "# END ochyros"
	i := strings.Index(s, begin)
	if i < 0 {
		return s
	}
	j := strings.Index(s, end)
	if j < 0 || j < i {
		return s
	}
	rest := j + len(end)
	if rest < len(s) && s[rest] == '\n' {
		rest++
	}
	return s[:i] + s[rest:]
}
