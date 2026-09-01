// internal/login/server_test.go
package login

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/seal"
)

// driveLogin runs a full browser leg with a redirect-following client and returns
// the query the control plane finally redirected to the CLI's loopback callback.
func driveLogin(t *testing.T, lsURL string, sealPub *[32]byte, idPub ed25519.PublicKey) url.Values {
	t.Helper()
	captured := make(chan url.Values, 1)
	cb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case captured <- r.URL.Query():
		default:
		}
	}))
	t.Cleanup(cb.Close)
	start := lsURL + "/login/start?" + url.Values{
		"redirect":  {cb.URL + "/callback"},
		"seal_key":  {base64.RawURLEncoding.EncodeToString(sealPub[:])},
		"pubkey":    {base64.RawURLEncoding.EncodeToString(idPub)},
		"state":     {"cli-state-xyz"},
		"connector": {"default"},
	}.Encode()
	resp, err := http.Get(start) // default client follows all redirects to loopback
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	select {
	case q := <-captured:
		return q
	case <-time.After(5 * time.Second):
		t.Fatal("no loopback callback received")
		return nil
	}
}

func engConnector(issuer, redirectURL string) Connector {
	return Connector{
		Issuer: issuer, ClientID: "client-1", ClientSecret: "secret-1",
		RedirectURL: redirectURL, Scopes: []string{"openid", "email", "groups"},
		UsernameClaim: "email",
		ClaimsToRoles: []ClaimRule{{Claim: "groups", Value: "eng", Roles: []string{"developer"}}},
	}
}

func TestLoginServerIssuesSealedCert(t *testing.T) {
	idp := newMockIdP(t, map[string]any{"email": "alice@example.com", "groups": []any{"eng"}})
	caObj, be := testCA(t), testBackend(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ls := httptest.NewServer(NewServer(ctx, be, caObj).Handler())
	defer ls.Close()
	applyConnector(t, be, "default", engConnector(idp.server.URL, ls.URL+"/login/callback"))

	sealPub, sealPriv, _ := seal.GenerateKeys()
	idPub, _, _ := ed25519.GenerateKey(rand.Reader)
	q := driveLogin(t, ls.URL, sealPub, idPub)

	if q.Get("state") != "cli-state-xyz" {
		t.Fatalf("state mismatch: %q", q.Get("state"))
	}
	if e := q.Get("error"); e != "" {
		t.Fatalf("unexpected login error: %s", e)
	}
	sealedB, err := base64.RawURLEncoding.DecodeString(q.Get("sealed"))
	if err != nil {
		t.Fatal(err)
	}
	payload, ok := seal.Open(sealedB, sealPub, sealPriv)
	if !ok {
		t.Fatal("could not unseal payload")
	}
	var pl sealedPayload
	if err := json.Unmarshal(payload, &pl); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pl.CertPEM)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	want := "spiffe://example.test/user/alice@example.com"
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != want {
		t.Fatalf("bad SPIFFE SAN: %v", leaf.URIs)
	}
	if lp, ok := leaf.PublicKey.(ed25519.PublicKey); !ok || !lp.Equal(idPub) {
		t.Fatal("issued cert not bound to the CLI public key")
	}
	// chains to the CA root
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pl.CABundlePEM) {
		t.Fatal("no CA bundle")
	}
	inter := x509.NewCertPool()
	if b, _ := pem.Decode(pl.ChainPEM); b != nil {
		ic, _ := x509.ParseCertificate(b.Bytes)
		inter.AddCert(ic)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("issued cert does not chain to CA: %v", err)
	}
}

func TestLoginServerDeniesNoRole(t *testing.T) {
	idp := newMockIdP(t, map[string]any{"email": "bob@example.com", "groups": []any{"contractors"}})
	caObj, be := testCA(t), testBackend(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ls := httptest.NewServer(NewServer(ctx, be, caObj).Handler())
	defer ls.Close()
	applyConnector(t, be, "default", engConnector(idp.server.URL, ls.URL+"/login/callback"))

	sealPub, _, _ := seal.GenerateKeys()
	idPub, _, _ := ed25519.GenerateKey(rand.Reader)
	q := driveLogin(t, ls.URL, sealPub, idPub)
	if q.Get("error") != "access_denied" {
		t.Fatalf("want error=access_denied, got %q (sealed=%q)", q.Get("error"), q.Get("sealed"))
	}
	if q.Get("sealed") != "" {
		t.Fatal("denied login must not return a sealed cert")
	}
}

func TestStartRejectsNonLoopbackRedirect(t *testing.T) {
	caObj, be := testCA(t), testBackend(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ls := httptest.NewServer(NewServer(ctx, be, caObj).Handler())
	defer ls.Close()
	sealPub, _, _ := seal.GenerateKeys()
	idPub, _, _ := ed25519.GenerateKey(rand.Reader)
	start := ls.URL + "/login/start?" + url.Values{
		"redirect": {"http://evil.example.com/callback"},
		"seal_key": {base64.RawURLEncoding.EncodeToString(sealPub[:])},
		"pubkey":   {base64.RawURLEncoding.EncodeToString(idPub)},
		"state":    {"s"},
	}.Encode()
	// don't follow redirects; we expect a 400, not a 302
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(start)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("non-loopback redirect must be 400, got %d", resp.StatusCode)
	}
}

func TestCallbackUnknownStateRejected(t *testing.T) {
	caObj, be := testCA(t), testBackend(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ls := httptest.NewServer(NewServer(ctx, be, caObj).Handler())
	defer ls.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(ls.URL + "/login/callback?state=never-issued&code=x")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown state must be 400, got %d", resp.StatusCode)
	}
}
