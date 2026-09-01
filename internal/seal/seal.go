// internal/seal/seal.go
package seal

import (
	"crypto/rand"

	"golang.org/x/crypto/nacl/box"
)

// GenerateKeys returns a fresh X25519 keypair for receiving an anonymous sealed box.
func GenerateKeys() (pub, priv *[32]byte, err error) {
	return box.GenerateKey(rand.Reader)
}

// Seal encrypts msg to recipientPub as an anonymous sealed box (NaCl crypto_box_seal).
// The ephemeral sender key is generated internally, so the ciphertext carries no sender
// identity and reveals nothing without recipientPub's private key.
func Seal(msg []byte, recipientPub *[32]byte) ([]byte, error) {
	return box.SealAnonymous(nil, msg, recipientPub, rand.Reader)
}

// Open decrypts a sealed box addressed to (pub, priv). ok is false on any failure
// (wrong recipient, tampered ciphertext, truncation).
func Open(sealed []byte, pub, priv *[32]byte) (msg []byte, ok bool) {
	return box.OpenAnonymous(nil, sealed, pub, priv)
}
