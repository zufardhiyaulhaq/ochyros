package main

import (
	"reflect"
	"testing"
)

func TestParseClaimRule(t *testing.T) {
	r, err := parseClaimRule("groups=eng-platform:developer,ops")
	if err != nil {
		t.Fatal(err)
	}
	if r.Claim != "groups" || r.Value != "eng-platform" || !reflect.DeepEqual(r.Roles, []string{"developer", "ops"}) {
		t.Fatalf("got %+v", r)
	}
}

func TestParseClaimRuleStripsEmptyRoles(t *testing.T) {
	r, err := parseClaimRule("groups=eng:x,,y")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r.Roles, []string{"x", "y"}) {
		t.Fatalf("empty role entries not stripped: got %+v", r.Roles)
	}
}

func TestParseClaimRuleBad(t *testing.T) {
	// The last two entries have only empty role fields once split on ",".
	for _, s := range []string{"", "novalue", "a=b", "a=:x", "=b:x", "a=b:", "a=b:,", "a=b:,,"} {
		if _, err := parseClaimRule(s); err == nil {
			t.Fatalf("expected error for %q", s)
		}
	}
}

func TestBuildConnector(t *testing.T) {
	c, err := buildConnector("https://idp", "cid", "sec", "http://127.0.0.1:8080/login/callback",
		[]string{"openid", "groups"}, "email", []string{"groups=eng:dev"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Issuer != "https://idp" || c.UsernameClaim != "email" || len(c.ClaimsToRoles) != 1 {
		t.Fatalf("got %+v", c)
	}
	if c.ClaimsToRoles[0].Roles[0] != "dev" {
		t.Fatalf("bad rule %+v", c.ClaimsToRoles[0])
	}
}
