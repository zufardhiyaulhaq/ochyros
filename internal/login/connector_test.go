package login

import (
	"reflect"
	"testing"
)

func TestClaimsToRolesListMatch(t *testing.T) {
	claims := map[string]any{"groups": []any{"eng-platform", "all"}}
	rules := []ClaimRule{{Claim: "groups", Value: "eng-platform", Roles: []string{"developer"}}}
	if got := ClaimsToRoles(claims, rules); !reflect.DeepEqual(got, []string{"developer"}) {
		t.Fatalf("got %v", got)
	}
}

func TestClaimsToRolesScalarMatch(t *testing.T) {
	claims := map[string]any{"email": "a@x.com"}
	rules := []ClaimRule{{Claim: "email", Value: "a@x.com", Roles: []string{"admin"}}}
	if got := ClaimsToRoles(claims, rules); !reflect.DeepEqual(got, []string{"admin"}) {
		t.Fatalf("got %v", got)
	}
}

func TestClaimsToRolesUnionDedupe(t *testing.T) {
	claims := map[string]any{"groups": []any{"a", "b"}}
	rules := []ClaimRule{
		{Claim: "groups", Value: "a", Roles: []string{"dev", "ops"}},
		{Claim: "groups", Value: "b", Roles: []string{"ops", "sre"}},
	}
	want := []string{"dev", "ops", "sre"}
	if got := ClaimsToRoles(claims, rules); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestClaimsToRolesNoMatchEmpty(t *testing.T) {
	claims := map[string]any{"groups": []any{"x"}}
	rules := []ClaimRule{{Claim: "groups", Value: "y", Roles: []string{"dev"}}}
	if got := ClaimsToRoles(claims, rules); len(got) != 0 {
		t.Fatalf("no match must be empty, got %v", got)
	}
}

func TestClaimsToRolesMissingClaimEmpty(t *testing.T) {
	rules := []ClaimRule{{Claim: "groups", Value: "y", Roles: []string{"dev"}}}
	if got := ClaimsToRoles(map[string]any{}, rules); len(got) != 0 {
		t.Fatalf("missing claim must be empty, got %v", got)
	}
}
