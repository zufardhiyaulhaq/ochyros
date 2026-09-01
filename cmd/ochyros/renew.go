package main

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/zufardhiyaulhaq/ochyros/internal/enroll"
)

func newRenewCmd() *cobra.Command {
	var cfg enroll.RenewConfig
	cmd := &cobra.Command{
		Use:   "renew",
		Short: "Renew this agent's host identity (generation+1)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			old, err := enroll.CurrentGeneration(cfg.IdentityDir)
			if err != nil {
				return err
			}
			next, err := enroll.RenewOnce(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			fmt.Printf("renewed: generation %d → %d\n", old, next)
			return nil
		},
	}
	cmd.Flags().StringVar(&cfg.IdentityDir, "identity-dir", "./identity", "persisted host identity dir")
	cmd.Flags().StringVar(&cfg.AuthAddress, "auth-address", "127.0.0.1:8444", "mTLS control-plane addr")
	return cmd
}
