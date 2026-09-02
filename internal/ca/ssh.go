// internal/ca/ssh.go
package ca

import (
	"crypto/rand"
	"time"

	"golang.org/x/crypto/ssh"
)

// sshUserSigner / sshHostSigner wrap the intermediate ECDSA keys as SSH signers.
func (ca *CA) sshUserSigner() (ssh.Signer, error) { return ssh.NewSignerFromSigner(ca.user.key) }
func (ca *CA) sshHostSigner() (ssh.Signer, error) { return ssh.NewSignerFromSigner(ca.host.key) }

// SSHUserCAAuthorizedKey returns the SSH User CA public key in authorized_keys form.
func (ca *CA) SSHUserCAAuthorizedKey() ([]byte, error) {
	pub, err := ssh.NewPublicKey(ca.user.key.Public())
	if err != nil {
		return nil, err
	}
	return ssh.MarshalAuthorizedKey(pub), nil
}

// SSHHostCAAuthorizedKey returns the SSH Host CA public key in authorized_keys form.
func (ca *CA) SSHHostCAAuthorizedKey() ([]byte, error) {
	pub, err := ssh.NewPublicKey(ca.host.key.Public())
	if err != nil {
		return nil, err
	}
	return ssh.MarshalAuthorizedKey(pub), nil
}

// SignSSHUser certifies userKey as an SSH user cert. Empty principals ⇒ valid for any
// login (M3a; RBAC/principals are M4). keyID carries the Ochyros SPIFFE user id.
func (ca *CA) SignSSHUser(userKey ssh.PublicKey, keyID string, ttl time.Duration) (*ssh.Certificate, error) {
	signer, err := ca.sshUserSigner()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	cert := &ssh.Certificate{
		Key:         userKey,
		Serial:      uint64(now.UnixNano()),
		CertType:    ssh.UserCert,
		KeyId:       keyID,
		ValidAfter:  uint64(now.Add(-5 * time.Minute).Unix()),
		ValidBefore: uint64(now.Add(ttl).Unix()),
		Permissions: ssh.Permissions{Extensions: map[string]string{"permit-pty": ""}},
	}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		return nil, err
	}
	return cert, nil
}

// SignSSHHost certifies hostKey as an SSH host cert with principal hostID.
func (ca *CA) SignSSHHost(hostKey ssh.PublicKey, hostID string, ttl time.Duration) (*ssh.Certificate, error) {
	signer, err := ca.sshHostSigner()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	cert := &ssh.Certificate{
		Key:             hostKey,
		Serial:          uint64(now.UnixNano()),
		CertType:        ssh.HostCert,
		KeyId:           hostID,
		ValidPrincipals: []string{hostID},
		ValidAfter:      uint64(now.Add(-5 * time.Minute).Unix()),
		ValidBefore:     uint64(now.Add(ttl).Unix()),
	}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		return nil, err
	}
	return cert, nil
}
