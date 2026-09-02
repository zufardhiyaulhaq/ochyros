package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/cobra"
	"github.com/zufardhiyaulhaq/ochyros/internal/proxy"
	"github.com/zufardhiyaulhaq/ochyros/internal/telemetry"
	"github.com/zufardhiyaulhaq/ochyros/internal/tunnel"
)

func newProxyCmd() *cobra.Command {
	var (
		tunnelAddr     string
		clientAddr     string
		upstream       string
		serverCertPath string
		serverKeyPath  string
		caCertPath     string
		transport      string
		debugAddr      string
	)
	cmd := &cobra.Command{
		Use:   "proxy",
		Short: "Run the proxy",
		RunE: func(cmd *cobra.Command, _ []string) error {
			telemetry.SetupLogging()

			serverCert, err := tls.LoadX509KeyPair(serverCertPath, serverKeyPath)
			if err != nil {
				return fmt.Errorf("proxy: load server cert: %w", err)
			}
			caPEM, err := os.ReadFile(caCertPath)
			if err != nil {
				return fmt.Errorf("proxy: read ca cert: %w", err)
			}
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(caPEM)
			// Tunnel listener requires host-cert mTLS: agents must present a
			// cert chaining to the Host CA (M3a SSH-compat).
			tunnelTLS := &tls.Config{
				MinVersion:       tls.VersionTLS13,
				Certificates:     []tls.Certificate{serverCert},
				ClientAuth:       tls.RequireAndVerifyClientCert,
				ClientCAs:        pool,
				NextProtos:       []string{"och"},
				CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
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
				TLS:            tunnelTLS,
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
	cmd.Flags().StringVar(&clientAddr, "client-listen", "127.0.0.1:8022", "address client connections arrive on")
	cmd.Flags().StringVar(&upstream, "upstream", "127.0.0.1:9000", "upstream target the agent dials")
	cmd.Flags().StringVar(&serverCertPath, "server-cert", "./bootstrap/server.crt", "proxy server certificate (PEM)")
	cmd.Flags().StringVar(&serverKeyPath, "server-key", "./bootstrap/server.key", "proxy server private key (PEM)")
	cmd.Flags().StringVar(&caCertPath, "ca-cert", "./bootstrap/ca.crt", "host CA trust bundle (PEM)")
	cmd.Flags().StringVar(&transport, "transport", "quic", "tunnel transport: quic or yamux")
	cmd.Flags().StringVar(&debugAddr, "debug-addr", "127.0.0.1:8080", "address for /healthz and /metrics")
	return cmd
}
