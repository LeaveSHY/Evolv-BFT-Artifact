package reconfig

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestMigrationV3TestGenesisFixedBeforeUse(t *testing.T) {
	origin, _ := migrationVerifierFixture(t)
	contract := json.RawMessage(`{"example":"test-only execution contract"}`)
	origin.Contract = MigrationDigest("evolvbft.batch.contract.v3", contract)
	genesis := MigrationTestGenesisV3{Version: 3, Purpose: "isolated-test-only", Origin: origin, Contract: contract}
	raw, _ := json.Marshal(genesis)
	root, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed := SignedMigrationTestGenesisV3{Body: raw, Signature: ed25519.Sign(private, MigrationTestGenesisSigningBytesV3(raw))}
	directory := filepath.Join(t.TempDir(), "fresh")
	verified, err := VerifyMigrationTestGenesisV3(root, signed, directory)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verified.Genesis(); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyMigrationTestGenesisV3(root, signed, directory); err != nil {
		t.Fatal("exact test genesis restart", err)
	}
	genesis.Origin.Policy++
	raw, _ = json.Marshal(genesis)
	changed := SignedMigrationTestGenesisV3{Body: raw, Signature: ed25519.Sign(private, MigrationTestGenesisSigningBytesV3(raw))}
	if _, err := VerifyMigrationTestGenesisV3(root, changed, directory); err == nil {
		t.Fatal("existing test origin replaced")
	}
	changed.Signature[0] ^= 1
	if _, err := VerifyMigrationTestGenesisV3(root, changed, filepath.Join(t.TempDir(), "bad-root")); err == nil {
		t.Fatal("unsigned or substituted test origin accepted")
	}
	old := t.TempDir()
	if err := os.WriteFile(filepath.Join(old, "old-record"), []byte("old configuration"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyMigrationTestGenesisV3(root, signed, old); err == nil {
		t.Fatal("old configuration adopted as fresh test genesis")
	}
	if _, err := (VerifiedMigrationTestGenesisV3{}).Genesis(); err == nil {
		t.Fatal("zero-value test capability accepted")
	}
}
