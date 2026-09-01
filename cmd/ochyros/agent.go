package main

import (
	"fmt"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/cobra"
	"github.com/zufardhiyaulhaq/ochyros/internal/agent"
	"github.com/zufardhiyaulhaq/ochyros/internal/telemetry"
	"github.com/zufardhiyaulhaq/ochyros/internal/tlsutil"
	"github.com/zufardhiyaulhaq/ochyros/internal/tunnel"
)

func newAgentCmd() *cobra.Command {
	var (
		proxyAddr string
		allow     []string
		certDir   string
		transport string
		debugAddr string
	)
	cmd := &cobra.Command{
		Use:   "agent",
		Short: "Run the agent",
		RunE: func(cmd *cobra.Command, _ []string) error {
			telemetry.SetupLogging()

			clientTLS, err := tlsutil.LoadClientTLS(certDir)
			if err != nil {
				return fmt.Errorf("agent: load client TLS: %w", err)
			}
			// The dev leaves use CN "proxy"; set ServerName so verification works.
			clientTLS.ServerName = "proxy"

			var tr tunnel.Transport
			switch transport {
			case "quic":
				tr = tunnel.NewQUIC()
			case "yamux":
				tr = tunnel.NewYamux()
			default:
				return fmt.Errorf("agent: unknown --transport %q (want quic or yamux)", transport)
			}

			reg := prometheus.NewRegistry()
			m := telemetry.NewMetrics(reg)

			srv := telemetry.DebugServer(debugAddr, reg)
			go srv.ListenAndServe()

			return agent.RunSupervised(cmd.Context(), agent.Options{
				Transport: tr,
				ProxyAddr: proxyAddr,
				Allowlist: allow,
				TLS:       clientTLS,
				Metrics:   m,
			})
		},
	}
	cmd.Flags().StringVar(&proxyAddr, "proxy", "127.0.0.1:8443", "address of the proxy's tunnel listener")
	cmd.Flags().StringSliceVar(&allow, "allow", nil, "allowed upstream targets (host:port), repeatable")
	cmd.Flags().StringVar(&certDir, "cert-dir", "./dev-certs", "directory with the dev PKI (see gen-dev-certs)")
	cmd.Flags().StringVar(&transport, "transport", "quic", "tunnel transport: quic or yamux")
	cmd.Flags().StringVar(&debugAddr, "debug-addr", "127.0.0.1:8081", "address for /healthz and /metrics")
	return cmd
}
