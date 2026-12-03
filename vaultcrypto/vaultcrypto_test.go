package vaultcrypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

func TestSealOpensOnlyWithTheSameBinding(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	info, aad := ItemInfo("a", "site-1"), ItemAAD("a", "site-1", "example.test", 1)
	enc, ct, err := Seal(key.PublicKey().Bytes(), info, aad, []byte(`{"username":"u","password":"p"}`))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := Open(key, enc, info, aad, ct)
	if err != nil || string(plain) != `{"username":"u","password":"p"}` {
		t.Fatalf("open: %q %v", plain, err)
	}
	if _, err := Open(key, enc, info, ItemAAD("a", "site-1", "other.test", 1), ct); err != ErrOpen {
		t.Fatalf("another domain opened: %v", err)
	}
	if _, err := Open(key, enc, ItemInfo("b", "site-1"), aad, ct); err != ErrOpen {
		t.Fatalf("another account opened: %v", err)
	}
}
