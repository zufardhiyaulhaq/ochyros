package main

import (
	"io"
	"net"
	"os"

	"github.com/oklog/ulid/v2"
	"github.com/spf13/cobra"
	"github.com/zufardhiyaulhaq/ochyros/internal/wire"
)

func newProxyCmd() *cobra.Command {
	c := &cobra.Command{Use: "proxy", Short: "Client-side proxy shims (for ProxyCommand)"}
	var proxyAddr, node string
	ssh := &cobra.Command{Use: "ssh", Short: "Relay an SSH connection to a node through the proxy", RunE: func(cmd *cobra.Command, _ []string) error {
		conn, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			return err
		}
		defer conn.Close()
		if err := wire.WriteClientHello(conn, wire.ClientHello{Protocol: "ssh", Node: node, RequestID: ulid.Make().String()}); err != nil {
			return err
		}
		errc := make(chan error, 2)
		go func() { _, err := io.Copy(conn, os.Stdin); errc <- err }()
		go func() { _, err := io.Copy(os.Stdout, conn); errc <- err }()
		<-errc
		return nil
	}}
	ssh.Flags().StringVar(&proxyAddr, "proxy", "127.0.0.1:8022", "proxy ssh client listener")
	ssh.Flags().StringVar(&node, "node", "", "target node (agent host id)")
	ssh.MarkFlagRequired("node")
	c.AddCommand(ssh)
	return c
}
