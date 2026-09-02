package session

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"os"

	"github.com/oklog/ulid/v2"
	"github.com/zufardhiyaulhaq/ochyros/internal/enroll"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"github.com/zufardhiyaulhaq/ochyros/internal/wire"
)

type TerminalControl interface {
	MakeRaw() (restore func(), err error)
	Size() (cols, rows uint16, err error)
	OnResize(cb func(cols, rows uint16)) (stop func())
}

type ClientConfig struct {
	ProxyAddr, Node, Login string
	Command                []string
	IdentityDir            string
	Stdin                  io.Reader
	Stdout, Stderr         io.Writer
}

// RunSession dials the proxy, establishes the e2e mTLS session to the agent (verifying its
// host cert chains to the CA AND its SPIFFE id == Node), runs the native protocol, and
// returns the remote exit status. The terminal is restored on every return path.
func RunSession(ctx context.Context, cfg ClientConfig, term TerminalControl) (int, error) {
	id, err := enroll.LoadIdentity(cfg.IdentityDir)
	if err != nil {
		return 1, err
	}
	td, err := trustDomainOf(id)
	if err != nil {
		return 1, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(id.CABundlePEM) {
		return 1, fmt.Errorf("session: no CA bundle in identity")
	}
	clientTLS := &tls.Config{
		MinVersion:            tls.VersionTLS13,
		Certificates:          []tls.Certificate{id.TLS},
		InsecureSkipVerify:    true, // verifyAgent below is the real check
		VerifyPeerCertificate: verifyAgent(roots, td, cfg.Node),
		CurvePreferences:      []tls.CurveID{tls.X25519MLKEM768},
	}

	conn, err := net.Dial("tcp", cfg.ProxyAddr)
	if err != nil {
		return 1, err
	}
	defer conn.Close()
	if err := wire.WriteClientHello(conn, wire.ClientHello{Protocol: "session", Node: cfg.Node, RequestID: ulid.Make().String()}); err != nil {
		return 1, err
	}
	tc := tls.Client(conn, clientTLS)
	if err := tc.HandshakeContext(ctx); err != nil {
		return 1, err
	}
	defer tc.Close()
	fw := newFrameWriter(tc)

	interactive := len(cfg.Command) == 0
	cols, rows := uint16(80), uint16(24)
	if interactive {
		if r, err := term.MakeRaw(); err == nil {
			defer r()
		}
		if c, rw, err := term.Size(); err == nil {
			cols, rows = c, rw
		}
	}

	if err := writeControl(fw, Control{Type: "start", Start: &StartMsg{
		Login: cfg.Login, Command: cfg.Command, PTY: true,
		Term: os.Getenv("TERM"), Cols: cols, Rows: rows,
	}}); err != nil {
		return 1, err
	}
	if interactive {
		stop := term.OnResize(func(c, r uint16) {
			_ = writeControl(fw, Control{Type: "resize", Resize: &ResizeMsg{Cols: c, Rows: r}})
		})
		defer stop()
	}

	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := cfg.Stdin.Read(buf)
			if n > 0 {
				_ = fw.write(TagStdin, buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()

	for {
		f, err := ReadFrame(tc)
		if err != nil {
			return 1, err
		}
		switch f.Tag {
		case TagStdout:
			_, _ = cfg.Stdout.Write(f.Payload)
		case TagStderr:
			_, _ = cfg.Stderr.Write(f.Payload)
		case TagControl:
			c, err := parseControl(f.Payload)
			if err != nil {
				continue
			}
			if c.Type == "exit" && c.Exit != nil {
				return c.Exit.Status, nil
			}
		}
	}
}

func trustDomainOf(id *enroll.Identity) (string, error) {
	if len(id.TLS.Certificate) == 0 {
		return "", fmt.Errorf("session: identity has no certificate")
	}
	leaf, err := x509.ParseCertificate(id.TLS.Certificate[0])
	if err != nil {
		return "", err
	}
	if len(leaf.URIs) != 1 {
		return "", fmt.Errorf("session: user cert has no SPIFFE SAN")
	}
	sid, err := identity.ParseSpiffeID(leaf.URIs[0])
	if err != nil {
		return "", err
	}
	return sid.TrustDomain, nil
}
