// cmd/ochctl/connectors.go
package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/zufardhiyaulhaq/ochyros/internal/login"
)

// parseClaimRule parses "claim=value:role1,role2". value must not contain ':'.
func parseClaimRule(s string) (login.ClaimRule, error) {
	eq := strings.IndexByte(s, '=')
	colon := strings.IndexByte(s, ':')
	if eq <= 0 || colon <= eq+1 || colon == len(s)-1 {
		return login.ClaimRule{}, fmt.Errorf("claim rule must be claim=value:role1,role2: %q", s)
	}
	var roles []string
	for _, role := range strings.Split(s[colon+1:], ",") {
		if role != "" {
			roles = append(roles, role)
		}
	}
	if len(roles) == 0 {
		return login.ClaimRule{}, fmt.Errorf("claim rule must be claim=value:role1,role2: %q", s)
	}
	return login.ClaimRule{Claim: s[:eq], Value: s[eq+1 : colon], Roles: roles}, nil
}

func buildConnector(issuer, clientID, clientSecret, redirectURL string, scopes []string, usernameClaim string, claimRules []string) (login.Connector, error) {
	c := login.Connector{
		Issuer: issuer, ClientID: clientID, ClientSecret: clientSecret,
		RedirectURL: redirectURL, Scopes: scopes, UsernameClaim: usernameClaim,
	}
	for _, cr := range claimRules {
		r, err := parseClaimRule(cr)
		if err != nil {
			return login.Connector{}, err
		}
		c.ClaimsToRoles = append(c.ClaimsToRoles, r)
	}
	return c, nil
}

func newConnectorsCmd(addr, credDir, serverName *string) *cobra.Command {
	connectors := &cobra.Command{Use: "connectors", Short: "Manage OIDC connectors"}

	var name, issuer, clientID, clientSecret, redirectURL, usernameClaim string
	var scopes, claimRules []string
	add := &cobra.Command{Use: "add", Short: "Create or update an OIDC connector", RunE: func(cmd *cobra.Command, _ []string) error {
		conn, err := buildConnector(issuer, clientID, clientSecret, redirectURL, scopes, usernameClaim, claimRules)
		if err != nil {
			return err
		}
		spec, err := json.Marshal(conn)
		if err != nil {
			return err
		}
		c, err := dial(*addr, *credDir, *serverName)
		if err != nil {
			return err
		}
		defer c.Close()
		if _, err := resourceClient(c).Apply(cmd.Context(), &apiv1.ApplyRequest{
			Resource: &apiv1.Resource{Kind: login.Kind, Name: name, Spec: spec}}); err != nil {
			return err
		}
		fmt.Printf("connector %s applied (issuer=%s)\n", name, issuer)
		return nil
	}}
	add.Flags().StringVar(&name, "name", "default", "connector name")
	add.Flags().StringVar(&issuer, "issuer", "", "OIDC issuer URL")
	add.Flags().StringVar(&clientID, "client-id", "", "OAuth client id")
	add.Flags().StringVar(&clientSecret, "client-secret", "", "OAuth client secret")
	add.Flags().StringVar(&redirectURL, "redirect-url", "http://127.0.0.1:8080/login/callback", "control-plane callback URL")
	add.Flags().StringSliceVar(&scopes, "scopes", []string{"openid", "email", "profile", "groups"}, "OIDC scopes")
	add.Flags().StringVar(&usernameClaim, "username-claim", "email", "claim used as the username")
	add.Flags().StringArrayVar(&claimRules, "claim-to-role", nil, "claim=value:role1,role2 (repeatable)")
	_ = add.MarkFlagRequired("issuer")
	_ = add.MarkFlagRequired("client-id")

	ls := &cobra.Command{Use: "ls", Short: "List OIDC connectors", RunE: func(cmd *cobra.Command, _ []string) error {
		c, err := dial(*addr, *credDir, *serverName)
		if err != nil {
			return err
		}
		defer c.Close()
		resp, err := resourceClient(c).List(cmd.Context(), &apiv1.ListRequest{Kind: login.Kind})
		if err != nil {
			return err
		}
		for _, r := range resp.Resources {
			var conn login.Connector
			_ = json.Unmarshal(r.Spec, &conn)
			fmt.Printf("%s\tissuer=%s\tclient_id=%s\n", r.Name, conn.Issuer, conn.ClientID)
		}
		return nil
	}}

	connectors.AddCommand(add, ls)
	return connectors
}
