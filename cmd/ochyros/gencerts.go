package main

import (
	"github.com/spf13/cobra"
	"github.com/zufardhiyaulhaq/ochyros/internal/tlsutil"
)

func newGenCertsCmd() *cobra.Command {
	var dir string
	cmd := &cobra.Command{
		Use:   "gen-dev-certs",
		Short: "Generate throwaway dev PKI (M1 only — not for production)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			pki, err := tlsutil.GenerateDevPKI()
			if err != nil {
				return err
			}
			return pki.Write(dir)
		},
	}
	cmd.Flags().StringVar(&dir, "out", "./dev-certs", "output directory")
	return cmd
}
