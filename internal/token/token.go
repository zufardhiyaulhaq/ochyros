// internal/token/token.go
package token

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
)

const Kind = "token"

var ErrInvalidToken = errors.New("token: invalid or expired")

type ProvisionToken struct {
	SecretHash    string    `json:"secret_hash"`
	Roles         []string  `json:"roles"`
	ExpiresAt     time.Time `json:"expires_at"`
	UsesRemaining int       `json:"uses_remaining"`
}

// New returns a fresh token: an 8-char base32 id and a 32-byte base64url secret.
// On a crypto/rand failure it returns an error rather than silently producing
// an all-zero (predictable) id/secret.
func New() (id, secret, full string, err error) {
	idb := make([]byte, 5) // 5 bytes -> 8 base32 chars
	sb := make([]byte, 32)
	if _, err := rand.Read(idb); err != nil {
		return "", "", "", err
	}
	if _, err := rand.Read(sb); err != nil {
		return "", "", "", err
	}
	id = strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(idb))
	secret = base64.RawURLEncoding.EncodeToString(sb)
	return id, secret, id + "." + secret, nil
}

func Parse(full string) (id, secret string, err error) {
	i := strings.IndexByte(full, '.')
	if i <= 0 || i == len(full)-1 {
		return "", "", fmt.Errorf("token: malformed")
	}
	return full[:i], full[i+1:], nil
}

func Hash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func Generate(roles []string, ttl time.Duration, uses int) (full, name string, spec []byte, err error) {
	id, secret, full, err := New()
	if err != nil {
		return "", "", nil, err
	}
	pt := ProvisionToken{SecretHash: Hash(secret), Roles: roles, ExpiresAt: time.Now().Add(ttl).UTC(), UsesRemaining: uses}
	spec, err = json.Marshal(pt)
	if err != nil {
		return "", "", nil, err
	}
	return full, id, spec, nil
}

// Validate looks up the token, constant-time-compares the secret hash, checks
// expiry + uses, and atomically consumes one use. Every failure returns the SAME
// sentinel (no oracle). Server-side only (needs the Backend).
//
// Concurrency note: for a token with uses>1, N concurrent joins all read the
// same revision, so only ONE wins the CAS (Apply/Delete) per revision — the
// losers get ErrInvalidToken even though uses remain. uses=N is therefore NOT
// a guarantee of N *concurrent* joins; it fails closed and never over-issues.
func Validate(ctx context.Context, b backend.Backend, full string) (*ProvisionToken, error) {
	id, secret, err := Parse(full)
	if err != nil {
		return nil, ErrInvalidToken
	}
	r, err := b.Get(ctx, Kind, id)
	if err != nil {
		return nil, ErrInvalidToken
	}
	var pt ProvisionToken
	if err := json.Unmarshal(r.Spec, &pt); err != nil {
		return nil, ErrInvalidToken
	}
	if subtle.ConstantTimeCompare([]byte(Hash(secret)), []byte(pt.SecretHash)) != 1 {
		return nil, ErrInvalidToken
	}
	if time.Now().After(pt.ExpiresAt) || pt.UsesRemaining <= 0 {
		return nil, ErrInvalidToken
	}
	pt.UsesRemaining--
	if pt.UsesRemaining <= 0 {
		if err := b.Delete(ctx, Kind, id, r.Revision); err != nil { // CAS: concurrent consume -> conflict
			return nil, ErrInvalidToken
		}
	} else {
		spec, _ := json.Marshal(pt)
		if _, err := b.Apply(ctx, backend.Resource{Kind: Kind, Name: id, Spec: spec}, r.Revision); err != nil {
			return nil, ErrInvalidToken
		}
	}
	return &pt, nil
}
