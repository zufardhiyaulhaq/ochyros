package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"time"

	"github.com/spf13/cobra"
	"github.com/zufardhiyaulhaq/ochyros/internal/login"
)

func newLoginCmd() *cobra.Command {
	var cfg login.LoginConfig
	var noBrowser bool
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Authenticate via SSO and obtain a user certificate",
		RunE: func(cmd *cobra.Command, _ []string) error {
			open := openBrowser
			if noBrowser {
				open = func(u string) error {
					fmt.Printf("Open this URL to log in:\n\n  %s\n\n", u)
					return nil
				}
			}
			id, err := login.RunLogin(cmd.Context(), cfg, open)
			if err != nil {
				return err
			}
			block, _ := pem.Decode(id.CertPEM)
			leaf, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return err
			}
			fmt.Printf("logged in as %s (expires %s)\n", leaf.URIs[0], leaf.NotAfter.Format(time.RFC3339))
			return nil
		},
	}
	cmd.Flags().StringVar(&cfg.WebAddress, "web-address", "http://127.0.0.1:8080", "control-plane login server")
	cmd.Flags().StringVar(&cfg.Connector, "connector", "default", "oidc connector name")
	cmd.Flags().StringVar(&cfg.IdentityDir, "identity-dir", "./user-identity", "where to persist the user identity")
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "print the URL instead of opening a browser")
	return cmd
}
