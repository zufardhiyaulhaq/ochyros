package main

import (
	"os"
	"os/signal"
	"os/user"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/zufardhiyaulhaq/ochyros/internal/session"
)

// xterm implements session.TerminalControl over golang.org/x/term on os.Stdin.
type xterm struct{ fd int }

func (x xterm) MakeRaw() (func(), error) {
	if !term.IsTerminal(x.fd) {
		return func() {}, nil // not a tty (piped) — nothing to restore
	}
	st, err := term.MakeRaw(x.fd)
	if err != nil {
		return func() {}, err
	}
	return func() { _ = term.Restore(x.fd, st) }, nil
}

func (x xterm) Size() (uint16, uint16, error) {
	w, h, err := term.GetSize(x.fd)
	if err != nil {
		return 80, 24, err
	}
	return uint16(w), uint16(h), nil
}

func (x xterm) OnResize(cb func(cols, rows uint16)) func() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGWINCH)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-ch:
				if w, h, err := term.GetSize(x.fd); err == nil {
					cb(uint16(w), uint16(h))
				}
			case <-done:
				return
			}
		}
	}()
	return func() { signal.Stop(ch); close(done) }
}

func splitTarget(s string) (login, node string) {
	if i := strings.IndexByte(s, '@'); i >= 0 {
		return s[:i], s[i+1:]
	}
	if u, err := user.Current(); err == nil {
		return u.Username, s
	}
	return "", s
}

func newSSHCmd() *cobra.Command {
	var proxyAddr, identityDir string
	cmd := &cobra.Command{
		Use:   "ssh [user@]node [command...]",
		Short: "Open a shell (or run a command) on a node via the native protocol",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			login, node := splitTarget(args[0])
			status, err := session.RunSession(cmd.Context(), session.ClientConfig{
				ProxyAddr: proxyAddr, Node: node, Login: login, Command: args[1:],
				IdentityDir: identityDir, Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr,
			}, xterm{fd: int(os.Stdin.Fd())})
			if err != nil {
				return err
			}
			os.Exit(status)
			return nil
		},
	}
	cmd.Flags().StringVar(&proxyAddr, "proxy", "127.0.0.1:8022", "proxy client listener")
	cmd.Flags().StringVar(&identityDir, "identity-dir", "./user-identity", "where `och login` wrote the identity")
	return cmd
}
