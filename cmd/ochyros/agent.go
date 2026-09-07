package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net"
	"os"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/cobra"
	"github.com/zufardhiyaulhaq/ochyros/internal/agent"
	"github.com/zufardhiyaulhaq/ochyros/internal/enroll"
	"github.com/zufardhiyaulhaq/ochyros/internal/hostid"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"github.com/zufardhiyaulhaq/ochyros/internal/pam"
	"github.com/zufardhiyaulhaq/ochyros/internal/session"
	"github.com/zufardhiyaulhaq/ochyros/internal/sshsrv"
	"github.com/zufardhiyaulhaq/ochyros/internal/telemetry"
	"github.com/zufardhiyaulhaq/ochyros/internal/tunnel"
)

// sessionAdapter satisfies agent.SessionHandler by terminating the client mTLS
// and running the native session protocol via internal/session.Serve.
type sessionAdapter struct {
	tls      *tls.Config
	allowEnv []string
	m        *telemetry.Metrics
	launcher hostid.Launcher
}

func (a sessionAdapter) Serve(stream net.Conn, sessionID string) error {
	return session.Serve(stream, a.tls, a.allowEnv, a.launcher, a.m, sessionID)
}

func newAgentCmd() *cobra.Command {
	var (
		proxyAddr   string
		allow       []string
		identityDir string
		transport   string
		debugAddr   string
		provMode    string
		pamEnabled  bool
		pamService  string
	)
	cmd := &cobra.Command{
		Use:   "agent",
		Short: "Run the agent",
		RunE: func(cmd *cobra.Command, _ []string) error {
			telemetry.SetupLogging()

			mode, err := validateMode(provMode)
			if err != nil {
				return err
			}
			slog.Info("host user resolution", "cgo", hostid.CGOEnabled, "mode", mode)
			if directoryNeedsCGO(mode, hostid.CGOEnabled) {
				slog.Warn("provisioning-mode=directory but this is a static (nocgo) build; SSSD/AD users will not resolve — rebuild with cgo or use require mode")
			}

			if err := validatePAM(pamEnabled, hostid.CGOEnabled); err != nil {
				return err
			}
			if pamEnabled && os.Geteuid() != 0 {
				slog.Warn("--pam set but agent is not root; PAM open/close will fail per session (deny-wins)")
			}
			slog.Info("pam", "enabled", pamEnabled, "service", pamService, "cgo", hostid.CGOEnabled)
			var launcher hostid.Launcher
			if pamEnabled {
				launcher = pam.NewLauncher(pam.Config{Service: pamService})
			}

			id, err := enroll.EnsureIdentity(cmd.Context(), enroll.Config{IdentityDir: identityDir})
			if err != nil {
				return fmt.Errorf("agent: ensure identity: %w", err)
			}

			hostSigner, err := enroll.SSHHostSigner(id)
			if err != nil {
				return fmt.Errorf("agent: ssh host signer: %w", err)
			}
			userCA, err := enroll.SSHUserCA(id)
			if err != nil {
				return fmt.Errorf("agent: ssh user CA: %w", err)
			}
			// this agent's host id from its cert SPIFFE SAN
			leaf, err := x509.ParseCertificate(id.TLS.Certificate[0])
			if err != nil {
				return fmt.Errorf("agent: parse identity leaf: %w", err)
			}
			if len(leaf.URIs) == 0 {
				return fmt.Errorf("agent: identity cert has no SPIFFE SAN")
			}
			sid, err := identity.ParseSpiffeID(leaf.URIs[0])
			if err != nil {
				return fmt.Errorf("agent: parse spiffe id: %w", err)
			}
			reg := prometheus.NewRegistry()
			m := telemetry.NewMetrics(reg)

			sshSrv := sshsrv.New(sshsrv.Config{
				UserCA:     userCA,
				HostSigner: hostSigner,
				AllowEnv:   []string{"LANG", "LC_ALL", "TERM"},
				NodeID:     sid.ID,
				Metrics:    m,
				Launcher:   launcher,
			})

			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(id.CABundlePEM)
			tunnelTLS := &tls.Config{
				MinVersion:       tls.VersionTLS13,
				Certificates:     []tls.Certificate{id.TLS},
				RootCAs:          pool,
				ServerName:       "localhost",
				NextProtos:       []string{"och"},
				CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			}

			// Native session server terminates the client mTLS: it presents this
			// agent's host cert and RequireAndVerifyClientCert vs the User CA root.
			sessionTLS := &tls.Config{
				MinVersion:       tls.VersionTLS13,
				Certificates:     []tls.Certificate{id.TLS},
				ClientAuth:       tls.RequireAndVerifyClientCert,
				ClientCAs:        pool,
				CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			}

			var tr tunnel.Transport
			switch transport {
			case "quic":
				tr = tunnel.NewQUIC()
			case "yamux":
				tr = tunnel.NewYamux()
			default:
				return fmt.Errorf("agent: unknown --transport %q (want quic or yamux)", transport)
			}

			srv := telemetry.DebugServer(debugAddr, reg)
			go srv.ListenAndServe()

			return agent.RunSupervised(cmd.Context(), agent.Options{
				Transport: tr,
				ProxyAddr: proxyAddr,
				Allowlist: allow,
				TLS:       tunnelTLS,
				SSH:       sshSrv,
				Session:   sessionAdapter{tls: sessionTLS, allowEnv: []string{"LANG", "LC_ALL", "TERM"}, m: m, launcher: launcher},
				Metrics:   m,
			})
		},
	}
	cmd.Flags().StringVar(&proxyAddr, "proxy", "127.0.0.1:8443", "address of the proxy's tunnel listener")
	cmd.Flags().StringSliceVar(&allow, "allow", nil, "allowed upstream targets (host:port), repeatable")
	cmd.Flags().StringVar(&identityDir, "identity-dir", "./identity", "persisted host identity dir (see join)")
	cmd.Flags().StringVar(&transport, "transport", "quic", "tunnel transport: quic or yamux")
	cmd.Flags().StringVar(&debugAddr, "debug-addr", "127.0.0.1:8081", "address for /healthz and /metrics")
	cmd.Flags().StringVar(&provMode, "provisioning-mode", "require", "host user provisioning: require|directory")
	cmd.Flags().BoolVar(&pamEnabled, "pam", false, "run sessions under a PAM transaction (account + session; requires a cgo build and root)")
	cmd.Flags().StringVar(&pamService, "pam-service", "ochyros", "PAM service name (/etc/pam.d/<name>)")
	return cmd
}

func validatePAM(enabled, cgo bool) error {
	if enabled && !cgo {
		return fmt.Errorf("agent: --pam requires a cgo build (this binary is static/nocgo)")
	}
	return nil
}

func validateMode(s string) (hostid.Mode, error) {
	m := hostid.Mode(s)
	if m != hostid.ModeRequire && m != hostid.ModeDirectory {
		return "", fmt.Errorf("agent: invalid --provisioning-mode %q (require|directory)", s)
	}
	return m, nil
}

// directoryNeedsCGO reports whether the given mode requires cgo that this build lacks.
func directoryNeedsCGO(mode hostid.Mode, cgo bool) bool {
	return mode == hostid.ModeDirectory && !cgo
}
