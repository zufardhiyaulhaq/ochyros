// internal/identity/spiffe_test.go
package identity

import (
	"net/url"
	"testing"
)

func TestSpiffeRoundTrip(t *testing.T) {
	s := SpiffeID{TrustDomain: "ochyros.acme.example", Kind: "user", ID: "alice"}
	if got := s.String(); got != "spiffe://ochyros.acme.example/user/alice" {
		t.Fatalf("String()=%q", got)
	}
	back, err := ParseSpiffeID(s.URI())
	if err != nil {
		t.Fatal(err)
	}
	if back != s {
		t.Fatalf("parse mismatch: %+v", back)
	}
}

func TestParseRejectsNonSpiffe(t *testing.T) {
	u, _ := url.Parse("https://ochyros.acme.example/user/alice")
	if _, err := ParseSpiffeID(u); err == nil {
		t.Fatal("expected error on non-spiffe scheme")
	}
}

func TestValidateTrustDomain(t *testing.T) {
	if err := ValidateTrustDomain("ochyros.acme.example"); err != nil {
		t.Fatalf("valid td rejected: %v", err)
	}
	for _, bad := range []string{"", "acme", "Acme.Example", "has space.example"} {
		if err := ValidateTrustDomain(bad); err == nil {
			t.Fatalf("bad td accepted: %q", bad)
		}
	}
}
