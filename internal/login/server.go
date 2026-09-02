// internal/login/server.go
package login

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/crypto/ssh"
	"golang.org/x/oauth2"

	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"github.com/zufardhiyaulhaq/ochyros/internal/seal"
)

// usernameRe keeps the username a single safe SPIFFE path segment (permits email /
// preferred_username shapes; forbids '/', whitespace, control chars).
var usernameRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9._@+-]{0,253}[a-zA-Z0-9])?$`)

const sessionTTL = 3 * time.Minute

// sealedPayload is the JSON the control plane seals to the CLI's X25519 key.
type sealedPayload struct {
	CertPEM     []byte `json:"cert_pem"`
	ChainPEM    []byte `json:"chain_pem"`
	CABundlePEM []byte `json:"ca_bundle_pem"`
	SSHCert     []byte `json:"ssh_cert"`    // marshaled SSH user cert (authorized_keys line)
	SSHHostCA   []byte `json:"ssh_host_ca"` // SSH Host CA authorized key (for known_hosts)
}

type session struct {
	cliRedirect  string
	sealPub      *[32]byte
	cliPubKey    ed25519.PublicKey
	cliState     string
	connector    string
	pkceVerifier string
	nonce        string
	expires      time.Time
}

type sessionStore struct {
	mu sync.Mutex
	m  map[string]*session
}

func newSessionStore() *sessionStore { return &sessionStore{m: map[string]*session{}} }

func (s *sessionStore) put(state string, sess *session) {
	s.mu.Lock()
	s.m[state] = sess
	s.mu.Unlock()
}

// take removes and returns the session for state, but only if present and unexpired
// (single-use; a replayed or stale state fails closed).
func (s *sessionStore) take(state string) (*session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.m[state]
	if !ok {
		return nil, false
	}
	delete(s.m, state)
	if time.Now().After(sess.expires) {
		return nil, false
	}
	return sess, true
}

func (s *sessionStore) sweep(now time.Time) {
	s.mu.Lock()
	for k, v := range s.m {
		if now.After(v.expires) {
			delete(s.m, k)
		}
	}
	s.mu.Unlock()
}

// oidcConn is a connector's resolved provider + oauth2 config (cached per name).
type oidcConn struct {
	conn     Connector
	provider *oidc.Provider
	cfg      oauth2.Config
}

type Server struct {
	baseCtx  context.Context
	b        backend.Backend
	ca       *ca.CA
	td       string
	sessions *sessionStore

	mu    sync.Mutex
	cache map[string]*oidcConn
}

// NewServer builds the login HTTP server. It runs a background sweep of expired login
// sessions that stops when ctx is cancelled; ctx is also the long-lived context used
// for OIDC discovery and JWKS key fetches, so it must outlive served requests.
func NewServer(ctx context.Context, b backend.Backend, caObj *ca.CA) *Server {
	s := &Server{
		baseCtx: ctx, b: b, ca: caObj, td: caObj.TrustDomain(),
		sessions: newSessionStore(), cache: map[string]*oidcConn{},
	}
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				s.sessions.sweep(now)
			}
		}
	}()
	return s
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/login/start", s.startHandler)
	mux.HandleFunc("/login/callback", s.callbackHandler)
	return mux
}

// resolve loads a connector (cached), running OIDC discovery once per name. The cache
// is process-lifetime; changing a connector needs a control-plane restart in M2d.
func (s *Server) resolve(name string) (*oidcConn, error) {
	s.mu.Lock()
	oc, ok := s.cache[name]
	s.mu.Unlock()
	if ok {
		return oc, nil
	}
	r, err := s.b.Get(s.baseCtx, Kind, name)
	if err != nil {
		return nil, err
	}
	var c Connector
	if err := json.Unmarshal(r.Spec, &c); err != nil {
		return nil, err
	}
	provider, err := oidc.NewProvider(s.baseCtx, c.Issuer)
	if err != nil {
		return nil, err
	}
	oc = &oidcConn{conn: c, provider: provider, cfg: oauth2.Config{
		ClientID: c.ClientID, ClientSecret: c.ClientSecret,
		Endpoint: provider.Endpoint(), RedirectURL: c.RedirectURL, Scopes: c.Scopes,
	}}
	s.mu.Lock()
	s.cache[name] = oc
	s.mu.Unlock()
	return oc, nil
}

func (s *Server) startHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if !isLoopback(q.Get("redirect")) {
		http.Error(w, "redirect must be loopback", http.StatusBadRequest)
		return
	}
	sealPub, err := decodeKey32(q.Get("seal_key"))
	if err != nil {
		http.Error(w, "bad seal_key", http.StatusBadRequest)
		return
	}
	pubBytes, err := base64.RawURLEncoding.DecodeString(q.Get("pubkey"))
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		http.Error(w, "bad pubkey", http.StatusBadRequest)
		return
	}
	cliState := q.Get("state")
	if cliState == "" {
		http.Error(w, "missing state", http.StatusBadRequest)
		return
	}
	name := q.Get("connector")
	if name == "" {
		name = "default"
	}
	oc, err := s.resolve(name)
	if err != nil {
		http.Error(w, "unknown connector", http.StatusBadRequest)
		return
	}
	oidcState, err := randToken()
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	nonce, err := randToken()
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	verifier := oauth2.GenerateVerifier()
	s.sessions.put(oidcState, &session{
		cliRedirect: q.Get("redirect"), sealPub: sealPub,
		cliPubKey: ed25519.PublicKey(pubBytes), cliState: cliState, connector: name,
		pkceVerifier: verifier, nonce: nonce, expires: time.Now().Add(sessionTTL),
	})
	authURL := oc.cfg.AuthCodeURL(oidcState, oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce))
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) callbackHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	sess, ok := s.sessions.take(q.Get("state"))
	if !ok {
		http.Error(w, "unknown or expired login", http.StatusBadRequest)
		return
	}
	fail := func(reason string) {
		u, _ := url.Parse(sess.cliRedirect)
		v := u.Query()
		v.Set("error", reason)
		v.Set("state", sess.cliState)
		u.RawQuery = v.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	}
	if e := q.Get("error"); e != "" {
		fail(e)
		return
	}
	oc, err := s.resolve(sess.connector)
	if err != nil {
		fail("server_error")
		return
	}
	tok, err := oc.cfg.Exchange(r.Context(), q.Get("code"), oauth2.VerifierOption(sess.pkceVerifier))
	if err != nil {
		fail("exchange_failed")
		return
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok || raw == "" {
		fail("no_id_token")
		return
	}
	idTok, err := oc.provider.Verifier(&oidc.Config{ClientID: oc.conn.ClientID}).Verify(r.Context(), raw)
	if err != nil {
		fail("invalid_token")
		return
	}
	if idTok.Nonce != sess.nonce {
		fail("bad_nonce")
		return
	}
	var claims map[string]any
	if err := idTok.Claims(&claims); err != nil {
		fail("bad_claims")
		return
	}
	username, _ := claims[oc.conn.UsernameClaim].(string)
	if !usernameRe.MatchString(username) {
		fail("bad_username")
		return
	}
	roles := ClaimsToRoles(claims, oc.conn.ClaimsToRoles)
	if len(roles) == 0 {
		log.Printf("login result=denied user=%q reason=no_role", username)
		fail("access_denied")
		return
	}
	id := identity.SpiffeID{TrustDomain: s.td, Kind: "user", ID: username}
	bundle, err := s.ca.SignUser(ca.UserCertRequest{PublicKey: sess.cliPubKey, ID: id, Roles: roles, Generation: 0})
	if err != nil {
		fail("issue_failed")
		return
	}
	sshUserPub, err := ssh.NewPublicKey(ed25519.PublicKey(sess.cliPubKey))
	if err != nil {
		fail("issue_failed")
		return
	}
	sshCert, err := s.ca.SignSSHUser(sshUserPub, id.String(), 12*time.Hour)
	if err != nil {
		fail("issue_failed")
		return
	}
	sshHostCA, err := s.ca.SSHHostCAAuthorizedKey()
	if err != nil {
		fail("server_error")
		return
	}
	payload, err := json.Marshal(sealedPayload{
		CertPEM: bundle.CertPEM, ChainPEM: bundle.ChainPEM, CABundlePEM: s.ca.TrustBundlePEM(),
		SSHCert: ssh.MarshalAuthorizedKey(sshCert), SSHHostCA: sshHostCA,
	})
	if err != nil {
		fail("server_error")
		return
	}
	sealed, err := seal.Seal(payload, sess.sealPub)
	if err != nil {
		fail("server_error")
		return
	}
	log.Printf("login result=ok user=%q roles=%v spiffe=%s", username, roles, id.String())
	u, _ := url.Parse(sess.cliRedirect)
	v := u.Query()
	v.Set("sealed", base64.RawURLEncoding.EncodeToString(sealed))
	v.Set("state", sess.cliState)
	u.RawQuery = v.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func isLoopback(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" {
		return false
	}
	h := u.Hostname()
	return h == "127.0.0.1" || h == "::1"
}

func decodeKey32(s string) (*[32]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("login: key must be 32 bytes")
	}
	var k [32]byte
	copy(k[:], b)
	return &k, nil
}

func randToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
