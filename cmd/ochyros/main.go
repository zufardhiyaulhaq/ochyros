package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
)

func newRootCmd() *cobra.Command {
	root := &cobra.Command{Use: "ochyros", Short: "Ochyros access platform"}
	root.SilenceUsage = true
	root.SilenceErrors = true
	root.AddCommand(newProxyCmd(), newAgentCmd(), newGenCertsCmd(), newAuthCmd(), newJoinCmd(), newRenewCmd(), newSessionHelperCmd())
	return root
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := newRootCmd().ExecuteContext(ctx)
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
