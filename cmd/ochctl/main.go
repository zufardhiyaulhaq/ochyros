// cmd/ochctl/main.go
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/spf13/cobra"
	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
)

func main() {
	var addr, credDir, serverName string
	root := &cobra.Command{Use: "ochctl", Short: "Ochyros operator CLI"}
	root.PersistentFlags().StringVar(&addr, "addr", "127.0.0.1:8444", "auth gRPC addr")
	root.PersistentFlags().StringVar(&credDir, "creds", "./bootstrap", "credential dir (admin.crt/key, ca.crt)")
	root.PersistentFlags().StringVar(&serverName, "server-name", "localhost", "expected server cert name")
	root.SilenceUsage, root.SilenceErrors = true, true

	apply := &cobra.Command{Use: "apply <kind> <name> <spec>", Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, a []string) error {
			c, err := dial(addr, credDir, serverName)
			if err != nil {
				return err
			}
			defer c.Close()
			r, err := resourceClient(c).Apply(cmd.Context(), &apiv1.ApplyRequest{
				Resource: &apiv1.Resource{Kind: a[0], Name: a[1], Spec: []byte(a[2])}})
			if err != nil {
				return err
			}
			fmt.Printf("applied %s/%s revision=%d\n", r.Resource.Kind, r.Resource.Name, r.Resource.Revision)
			return nil
		}}
	get := &cobra.Command{Use: "get <kind> <name>", Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, a []string) error {
			c, err := dial(addr, credDir, serverName)
			if err != nil {
				return err
			}
			defer c.Close()
			r, err := resourceClient(c).Get(cmd.Context(), &apiv1.GetRequest{Kind: a[0], Name: a[1]})
			if err != nil {
				return err
			}
			fmt.Printf("%s/%s revision=%d spec=%s\n", r.Resource.Kind, r.Resource.Name, r.Resource.Revision, r.Resource.Spec)
			return nil
		}}
	list := &cobra.Command{Use: "list <kind>", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			c, err := dial(addr, credDir, serverName)
			if err != nil {
				return err
			}
			defer c.Close()
			r, err := resourceClient(c).List(cmd.Context(), &apiv1.ListRequest{Kind: a[0]})
			if err != nil {
				return err
			}
			for _, x := range r.Resources {
				fmt.Printf("%s/%s revision=%d\n", x.Kind, x.Name, x.Revision)
			}
			return nil
		}}
	var since int64
	watch := &cobra.Command{Use: "watch <kind>", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			c, err := dial(addr, credDir, serverName)
			if err != nil {
				return err
			}
			defer c.Close()
			var kinds []string
			if len(a) == 1 {
				kinds = []string{a[0]}
			}
			ws, err := watchClient(c).Watch(cmd.Context(), &apiv1.WatchRequest{Kinds: kinds, SinceRevision: since})
			if err != nil {
				return err
			}
			for {
				ev, err := ws.Recv()
				if err != nil {
					return err
				}
				fmt.Printf("rev=%d %s/%s deleted=%v spec=%s\n",
					ev.Change.Revision, ev.Change.Kind, ev.Change.Name, ev.Change.Deleted, ev.Change.Value)
			}
		}}
	watch.Flags().Int64Var(&since, "since", 0, "resume from this revision")
	root.AddCommand(apply, get, list, watch, newTokensCmd(&addr, &credDir, &serverName), newCAPinCmd(&credDir), newConnectorsCmd(&addr, &credDir, &serverName))
	if err := root.ExecuteContext(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
