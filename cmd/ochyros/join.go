// cmd/ochyros/join.go
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"

	"github.com/spf13/cobra"
	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/zufardhiyaulhaq/ochyros/internal/enroll"
	"github.com/zufardhiyaulhaq/ochyros/internal/token"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func newJoinCmd() *cobra.Command {
	var cfg enroll.Config
	var authAddr string
	cmd := &cobra.Command{
		Use:   "join",
		Short: "Enroll this agent (obtain a host identity) and prove it over mTLS",
		RunE: func(cmd *cobra.Command, _ []string) error {
			id, err := enroll.EnsureIdentity(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			fmt.Printf("enrolled: identity written to %s\n", cfg.IdentityDir)

			// Prove the new identity works on the mTLS listener.
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(id.CABundlePEM)
			tc := &tls.Config{
				MinVersion:       tls.VersionTLS13,
				Certificates:     []tls.Certificate{id.TLS},
				RootCAs:          pool,
				ServerName:       "localhost",
				CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			}
			conn, err := grpc.NewClient(authAddr, grpc.WithTransportCredentials(credentials.NewTLS(tc)))
			if err != nil {
				return err
			}
			defer conn.Close()
			if _, err := apiv1.NewResourceServiceClient(conn).List(cmd.Context(), &apiv1.ListRequest{Kind: token.Kind}); err != nil {
				return fmt.Errorf("mTLS proof call failed: %w", err)
			}
			fmt.Println("mTLS proof: authenticated ResourceService call succeeded")
			return nil
		},
	}
	cmd.Flags().StringVar(&cfg.Address, "join-address", "127.0.0.1:8443", "join listener")
	cmd.Flags().StringArrayVar(&cfg.CAPins, "ca-pin", nil, "pinned CA (sha256:...); repeatable")
	cmd.Flags().StringVar(&cfg.Token, "token", "", "join token (id.secret)")
	cmd.Flags().StringVar(&cfg.HostID, "host-id", "", "stable host id for this agent")
	cmd.Flags().StringVar(&cfg.IdentityDir, "identity-dir", "./identity", "where to persist the host identity")
	cmd.Flags().StringVar(&authAddr, "auth-address", "127.0.0.1:8444", "mTLS listener for the proof call")
	cmd.MarkFlagRequired("token")
	cmd.MarkFlagRequired("host-id")
	cmd.MarkFlagRequired("ca-pin")
	return cmd
}
