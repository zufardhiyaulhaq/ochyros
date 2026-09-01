// cmd/ochctl/tokens.go
package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"
	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/zufardhiyaulhaq/ochyros/internal/token"
)

func caPinFromFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return "", fmt.Errorf("ca-pin: bad PEM in %s", path)
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func newTokensCmd(addr, credDir, serverName *string) *cobra.Command {
	tokens := &cobra.Command{Use: "tokens", Short: "Manage provisioning tokens"}

	var roles []string
	var ttl time.Duration
	var uses int
	var joinAddr string
	add := &cobra.Command{Use: "add", Short: "Create a join token", RunE: func(cmd *cobra.Command, _ []string) error {
		full, name, spec, err := token.Generate(roles, ttl, uses)
		if err != nil {
			return err
		}
		c, err := dial(*addr, *credDir, *serverName)
		if err != nil {
			return err
		}
		defer c.Close()
		if _, err := resourceClient(c).Apply(cmd.Context(), &apiv1.ApplyRequest{
			Resource: &apiv1.Resource{Kind: token.Kind, Name: name, Spec: spec}}); err != nil {
			return err
		}
		pin, err := caPinFromFile(filepath.Join(*credDir, "ca.crt"))
		if err != nil {
			return err
		}
		fmt.Printf("token %s created (roles=%v ttl=%s uses=%d)\n\n", name, roles, ttl, uses)
		fmt.Printf("Agent join config:\n  join-address: %s\n  ca-pin:       %s\n  token:        %s\n", joinAddr, pin, full)
		return nil
	}}
	add.Flags().StringSliceVar(&roles, "roles", []string{"host"}, "roles to grant")
	add.Flags().DurationVar(&ttl, "ttl", time.Hour, "token validity")
	add.Flags().IntVar(&uses, "uses", 1, "how many joins the token permits")
	add.Flags().StringVar(&joinAddr, "join-address", "127.0.0.1:8443", "join listener the agent should dial")

	ls := &cobra.Command{Use: "ls", Short: "List join tokens", RunE: func(cmd *cobra.Command, _ []string) error {
		c, err := dial(*addr, *credDir, *serverName)
		if err != nil {
			return err
		}
		defer c.Close()
		resp, err := resourceClient(c).List(cmd.Context(), &apiv1.ListRequest{Kind: token.Kind})
		if err != nil {
			return err
		}
		for _, r := range resp.Resources {
			var pt token.ProvisionToken
			_ = json.Unmarshal(r.Spec, &pt)
			fmt.Printf("%s\troles=%v\texpires=%s\tuses=%d\n", r.Name, pt.Roles, pt.ExpiresAt.Format(time.RFC3339), pt.UsesRemaining)
		}
		return nil
	}}

	tokens.AddCommand(add, ls)
	return tokens
}

func newCAPinCmd(credDir *string) *cobra.Command {
	return &cobra.Command{Use: "ca-pin", Short: "Print the control-plane CA pin", RunE: func(cmd *cobra.Command, _ []string) error {
		pin, err := caPinFromFile(filepath.Join(*credDir, "ca.crt"))
		if err != nil {
			return err
		}
		fmt.Println(pin)
		return nil
	}}
}
