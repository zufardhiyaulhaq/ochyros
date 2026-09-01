package main

import (
	"fmt"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/cobra"
	"github.com/zufardhiyaulhaq/ochyros/internal/proxy"
	"github.com/zufardhiyaulhaq/ochyros/internal/telemetry"
	"github.com/zufardhiyaulhaq/ochyros/internal/tlsutil"
	"github.com/zufardhiyaulhaq/ochyros/internal/tunnel"
)

func newProxyCmd() *cobra.Command {
	var (
		tunnelAddr string
		clientAddr string
		upstream   string
		certDir    string
		transport  string
		debugAddr  string
	)
	cmd := &cobra.Command{
		Use:   "proxy",
		Short: "Run the proxy",
		RunE: func(cmd *cobra.Command, _ []string) error {
			telemetry.SetupLogging()

			serverTLS, err := tlsutil.LoadServerTLS(certDir)
			if err != nil {
				return fmt.Errorf("proxy: load server TLS: %w", err)
			}

			var tr tunnel.Transport
			switch transport {
			case "quic":
				tr = tunnel.NewQUIC()
			case "yamux":
				tr = tunnel.NewYamux()
			default:
				return fmt.Errorf("proxy: unknown --transport %q (want quic or yamux)", transport)
			}

			reg := prometheus.NewRegistry()
			m := telemetry.NewMetrics(reg)

			srv := telemetry.DebugServer(debugAddr, reg)
			go srv.ListenAndServe()

			p, err := proxy.Start(cmd.Context(), proxy.Options{
				Transport:      tr,
				TunnelAddr:     tunnelAddr,
				ClientAddr:     clientAddr,
				UpstreamTarget: upstream,
				TLS:            serverTLS,
				Metrics:        m,
			})
			if err != nil {
				return fmt.Errorf("proxy: start: %w", err)
			}

			<-cmd.Context().Done()
			return p.Close()
		},
	}
	cmd.Flags().StringVar(&tunnelAddr, "tunnel-addr", "0.0.0.0:8443", "address the agent tunnel listens on")
	cmd.Flags().StringVar(&clientAddr, "client-addr", "127.0.0.1:7000", "address client connections arrive on")
	cmd.Flags().StringVar(&upstream, "upstream", "127.0.0.1:9000", "upstream target the agent dials")
	cmd.Flags().StringVar(&certDir, "cert-dir", "./dev-certs", "directory with the dev PKI (see gen-dev-certs)")
	cmd.Flags().StringVar(&transport, "transport", "quic", "tunnel transport: quic or yamux")
	cmd.Flags().StringVar(&debugAddr, "debug-addr", "127.0.0.1:8080", "address for /healthz and /metrics")
	return cmd
}
