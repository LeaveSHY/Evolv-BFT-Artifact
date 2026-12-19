package types

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

func TestReconfigSignatureRejectsMalformedKeyWithoutPanic(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))
	valid := &ReconfigData{Type: ReconfigJoin, NodeID: 1, Epoch: 1, PublicKey: key.Public().(ed25519.PublicKey)}
	valid.Sign(key)
	if !valid.VerifySignature() {
		t.Fatal("valid original signature rejected")
	}
	for _, keyBytes := range []int{0, 1, 31, 33, 128} {
		bad := *valid
		bad.PublicKey = make([]byte, keyBytes)
		if bad.VerifySignature() {
			t.Fatal("malformed public key accepted")
		}
	}
	bad := *valid
	bad.Signature = nil
	if bad.VerifySignature() || (*ReconfigData)(nil).VerifySignature() {
		t.Fatal("absent reconfiguration signature accepted")
	}
}
