package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"google.golang.org/grpc"

	"github.com/zufardhiyaulhaq/ochyros/internal/auth"
	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
	"github.com/zufardhiyaulhaq/ochyros/internal/join"
	"github.com/zufardhiyaulhaq/ochyros/internal/login"
)

func newAuthCmd() *cobra.Command {
	var listen, joinListen, webListen, dataDir, caDir, outDir, trustDomain string
	cmd := &cobra.Command{
		Use:   "auth",
		Short: "Run the control plane (CA + backend + watch stream)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			caObj, err := auth.RunBootstrap(auth.Bootstrap{CADir: caDir, OutDir: outDir, TrustDomain: trustDomain})
			if err != nil {
				return err
			}
			be, err := backend.OpenSQLite(dataDir)
			if err != nil {
				return err
			}
			defer be.Close()
			serverCert, err := os.ReadFile(filepath.Join(outDir, "server.crt"))
			if err != nil {
				return err
			}
			serverKey, err := os.ReadFile(filepath.Join(outDir, "server.key"))
			if err != nil {
				return err
			}
			tlsCfg, err := auth.ServerTLS(caObj, serverCert, serverKey)
			if err != nil {
				return err
			}
			joinTLS, err := join.ServerTLS(caObj, serverCert, serverKey)
			if err != nil {
				return err
			}
			mtlsSrv := auth.New(be, caObj, tlsCfg)
			joinSrv := join.New(be, caObj, joinTLS)

			mtlsLis, err := net.Listen("tcp", listen)
			if err != nil {
				return err
			}
			joinLis, err := net.Listen("tcp", joinListen)
			if err != nil {
				mtlsLis.Close()
				return err
			}

			var httpSrv *http.Server
			var webLis net.Listener
			if webListen != "" {
				loginSrv := login.NewServer(cmd.Context(), be, caObj)
				httpSrv = &http.Server{Handler: loginSrv.Handler()}
				webLis, err = net.Listen("tcp", webListen)
				if err != nil {
					mtlsLis.Close()
					joinLis.Close()
					return err
				}
			}

			go func() {
				<-cmd.Context().Done()
				mtlsSrv.GracefulStop()
				joinSrv.GracefulStop()
				if httpSrv != nil {
					_ = httpSrv.Shutdown(context.Background())
				}
			}()
			errc := make(chan error, 3)
			go func() { errc <- serveGRPC(mtlsSrv, mtlsLis) }()
			go func() { errc <- serveGRPC(joinSrv, joinLis) }()
			if httpSrv != nil {
				go func() { errc <- serveHTTP(httpSrv, webLis) }()
			}
			if err := <-errc; err != nil {
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&listen, "listen", "127.0.0.1:8444", "gRPC listen addr")
	cmd.Flags().StringVar(&joinListen, "join-listen", "127.0.0.1:8443", "one-way-TLS join listener")
	cmd.Flags().StringVar(&webListen, "web-listen", "127.0.0.1:8080", "plain-HTTP login listener (empty to disable)")
	cmd.Flags().StringVar(&dataDir, "data", "ochyros.db", "sqlite database file path")
	cmd.Flags().StringVar(&caDir, "ca-dir", "./ca", "CA key/cert directory")
	cmd.Flags().StringVar(&outDir, "bootstrap-out", "./bootstrap", "where the admin credential is written")
	cmd.Flags().StringVar(&trustDomain, "trust-domain", "", "DNS-format trust domain (required, immutable)")
	cmd.MarkFlagRequired("trust-domain")
	return cmd
}

// serveGRPC runs s.Serve(lis), treating grpc.ErrServerStopped (returned after
// a graceful stop) as a clean shutdown rather than an error.
func serveGRPC(s *grpc.Server, lis net.Listener) error {
	if err := s.Serve(lis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
		return err
	}
	return nil
}

// serveHTTP runs s.Serve(lis), treating http.ErrServerClosed (returned after a
// graceful Shutdown) as a clean stop rather than an error.
func serveHTTP(s *http.Server, lis net.Listener) error {
	if err := s.Serve(lis); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
