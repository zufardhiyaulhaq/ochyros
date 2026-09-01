// internal/identity/spiffe.go
package identity

import (
	"fmt"
	"net/url"
	"strings"
)

type SpiffeID struct {
	TrustDomain string
	Kind        string
	ID          string
}

func (s SpiffeID) URI() *url.URL {
	return &url.URL{Scheme: "spiffe", Host: s.TrustDomain, Path: "/" + s.Kind + "/" + s.ID}
}

func (s SpiffeID) String() string { return s.URI().String() }

func ParseSpiffeID(u *url.URL) (SpiffeID, error) {
	if u == nil || u.Scheme != "spiffe" {
		return SpiffeID{}, fmt.Errorf("identity: not a spiffe:// URI")
	}
	parts := strings.SplitN(strings.TrimPrefix(u.Path, "/"), "/", 2)
	if u.Host == "" || len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return SpiffeID{}, fmt.Errorf("identity: malformed spiffe id %q", u.String())
	}
	return SpiffeID{TrustDomain: u.Host, Kind: parts[0], ID: parts[1]}, nil
}

// ValidateTrustDomain enforces a DNS-format, unique, lowercase name (D-25a).
func ValidateTrustDomain(td string) error {
	if td == "" || td != strings.ToLower(td) || strings.ContainsAny(td, " \t/") {
		return fmt.Errorf("identity: trust domain must be lowercase DNS-format: %q", td)
	}
	if !strings.Contains(td, ".") {
		return fmt.Errorf("identity: trust domain must be a DNS name (contain a dot): %q", td)
	}
	return nil
}
