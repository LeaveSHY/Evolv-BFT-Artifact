package admincap

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestCanonicalMessageBindsTargetNodeAndBody(t *testing.T) {
	base := CanonicalMessage(7, "POST", "/leave", "1800000000", "0123456789abcdef", []byte("body"))
	mutations := [][]byte{
		CanonicalMessage(8, "POST", "/leave", "1800000000", "0123456789abcdef", []byte("body")),
		CanonicalMessage(7, "POST", "/join", "1800000000", "0123456789abcdef", []byte("body")),
		CanonicalMessage(7, "POST", "/leave", "1800000000", "0123456789abcdef", []byte("tampered")),
	}
	for i, mutation := range mutations {
		if bytes.Equal(base, mutation) {
			t.Fatalf("mutation %d did not change the capability transcript", i)
		}
	}
}

func TestLoadKeysAcceptsHexAndBase64WithoutChangingKeyMaterial(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	publicPath := filepath.Join(dir, "operator.pub")
	privatePath := filepath.Join(dir, "operator.key")
	if err := os.WriteFile(publicPath, []byte(hex.EncodeToString(publicKey)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privatePath, []byte(base64.StdEncoding.EncodeToString(privateKey)), 0o600); err != nil {
		t.Fatal(err)
	}
	loadedPublic, err := LoadPublicKey(publicPath)
	if err != nil {
		t.Fatal(err)
	}
	loadedPrivate, err := LoadPrivateKey(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(loadedPublic, publicKey) || !bytes.Equal(loadedPrivate, privateKey) {
		t.Fatal("loaded key material changed")
	}
}
