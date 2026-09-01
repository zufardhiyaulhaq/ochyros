// internal/seal/seal_test.go
package seal

import (
	"bytes"
	"testing"
)

func TestSealOpenRoundTrip(t *testing.T) {
	pub, priv, err := GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("top secret credential")
	sealed, err := Seal(msg, pub)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := Open(sealed, pub, priv)
	if !ok || !bytes.Equal(got, msg) {
		t.Fatalf("round-trip failed: ok=%v got=%q", ok, got)
	}
}

func TestOpenTamperedFails(t *testing.T) {
	pub, priv, _ := GenerateKeys()
	sealed, _ := Seal([]byte("x"), pub)
	sealed[len(sealed)-1] ^= 0xff
	if _, ok := Open(sealed, pub, priv); ok {
		t.Fatal("tampered ciphertext must not open")
	}
}

func TestOpenWrongKeyFails(t *testing.T) {
	pub, _, _ := GenerateKeys()
	otherPub, otherPriv, _ := GenerateKeys()
	sealed, _ := Seal([]byte("x"), pub)
	if _, ok := Open(sealed, otherPub, otherPriv); ok {
		t.Fatal("wrong keypair must not open")
	}
}
