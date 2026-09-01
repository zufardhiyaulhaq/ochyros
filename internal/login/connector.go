package login

// Kind is the backend resource kind for an OIDC connector.
const Kind = "oidc_connector"

type ClaimRule struct {
	Claim string   `json:"claim"`
	Value string   `json:"value"`
	Roles []string `json:"roles"`
}

type Connector struct {
	Issuer        string      `json:"issuer"`
	ClientID      string      `json:"client_id"`
	ClientSecret  string      `json:"client_secret"`
	RedirectURL   string      `json:"redirect_url"`
	Scopes        []string    `json:"scopes"`
	UsernameClaim string      `json:"username_claim"`
	ClaimsToRoles []ClaimRule `json:"claims_to_roles"`
}

// ClaimsToRoles returns the union (deduped, first-seen order) of roles whose rule's
// Claim contains Value. A claim value may be a string or a list ([]string / []any);
// both are matched. An empty result means DENY — the caller must reject the login.
func ClaimsToRoles(claims map[string]any, rules []ClaimRule) []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range rules {
		if !claimContains(claims[r.Claim], r.Value) {
			continue
		}
		for _, role := range r.Roles {
			if !seen[role] {
				seen[role] = true
				out = append(out, role)
			}
		}
	}
	return out
}

func claimContains(claim any, value string) bool {
	switch v := claim.(type) {
	case string:
		return v == value
	case []string:
		for _, s := range v {
			if s == value {
				return true
			}
		}
	case []any:
		for _, e := range v {
			if s, ok := e.(string); ok && s == value {
				return true
			}
		}
	}
	return false
}
