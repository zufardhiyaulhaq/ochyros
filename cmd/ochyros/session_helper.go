package main

import (
	"github.com/spf13/cobra"

	"github.com/zufardhiyaulhaq/ochyros/internal/pam"
)

// newSessionHelperCmd is the hidden PAM session-helper child the agent re-execs per session.
// It is not for direct use; it reads its params/fds from the parent.
func newSessionHelperCmd() *cobra.Command {
	return &cobra.Command{
		Use:    pam.HelperVerb,
		Short:  "internal: PAM session helper child (not for direct use)",
		Hidden: true,
		RunE:   func(*cobra.Command, []string) error { return pam.HelperMain() },
	}
}
