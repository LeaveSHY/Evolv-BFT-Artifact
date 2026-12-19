package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/bootstrap"
	"evolvbft/evolvbft/consensus/hotstuff"
)

func TestConfiguredReferenceRuntimeAuthenticatesGenesisAndExactContext(t *testing.T) {
	operator := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{61}, ed25519.SeedSize))
	actor := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{62}, ed25519.SeedSize))
	key := actor.Public().(ed25519.PublicKey)
	manifest := &bootstrap.GenesisManifest{DeploymentAuthorities: []bootstrap.DeploymentAuthorityManifest{{KeyID: "operator", PublicKeyHex: hex.EncodeToString(operator.Public().(ed25519.PublicKey))}}}
	genesis := referenceApplicationGenesis{Version: 1, DeploymentVersion: 4, ConfigVersion: 2, IssuerKeyID: "operator", Config: hotstuff.ReferenceConfig{Domain: 7, Selector: hotstuff.ReferencePayloadDigest([]byte("all-current-v1")), Detector: []byte("byte-sum-v1"), Width: 2, Threshold: 1, Genesis: []hotstuff.ReferenceLineage{{Group: 1, Device: 3, Credential: 1, Generation: 1}}, Users: []hotstuff.ReferenceUserKey{{Domain: 7, Group: 1, Device: 3, Credential: 1, Key: key}}, Groups: []hotstuff.ReferenceGroupAuthority{{Group: 1, Observer: 5, Adapter: 6, ObserverKey: key, AdapterKey: key, Policy: bytes.Repeat([]byte{5}, 32)}}, RecoveryKeys: []hotstuff.ReferenceRecoveryAuthority{{Group: 1, Device: 3, Key: key}}}}
	genesis.Signature = ed25519.Sign(operator, referenceApplicationGenesisSigningBytes(genesis))
	raw, _ := json.Marshal(genesis)
	dir := t.TempDir()
	path := filepath.Join(dir, "genesis.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	app, err := openConfiguredDurableApplication(filepath.Join(dir, "reference.wal"), path, manifest, 4, 2)
	if err != nil {
		t.Fatal(err)
	}
	state, err := app.ReferenceStateSnapshot()
	if err != nil || len(state.Current) != 1 || !state.Current[0].Present || state.Current[0].Pending != nil {
		t.Fatal("authenticated canonical business genesis missing")
	}
	for _, kind := range []string{"generation", "signature", "authority", "policy", "trailing"} {
		t.Run(kind, func(t *testing.T) {
			bad := genesis
			localManifest := manifest
			deployment, config := uint64(4), uint64(2)
			switch kind {
			case "generation":
				config++
			case "signature":
				bad.Signature = bytes.Repeat([]byte{0}, ed25519.SignatureSize)
			case "authority":
				localManifest = &bootstrap.GenesisManifest{}
			case "policy":
				bad.Config.Detector = []byte("unimplemented-policy")
				bad.Signature = ed25519.Sign(operator, referenceApplicationGenesisSigningBytes(bad))
			}
			encoded, _ := json.Marshal(bad)
			if kind == "trailing" {
				encoded = append(encoded, []byte(" {}")...)
			}
			badPath := filepath.Join(dir, kind+".json")
			if err := os.WriteFile(badPath, encoded, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := openConfiguredDurableApplication(filepath.Join(dir, "unused-"+kind+".wal"), badPath, localManifest, deployment, config); err == nil {
				t.Fatal("invalid business genesis admitted")
			}
		})
	}
	legacy, err := openConfiguredDurableApplication(filepath.Join(dir, "legacy.wal"), "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.ReferenceStateSnapshot(); err == nil {
		t.Fatal("compatibility adapter misidentified as full business state")
	}
}
