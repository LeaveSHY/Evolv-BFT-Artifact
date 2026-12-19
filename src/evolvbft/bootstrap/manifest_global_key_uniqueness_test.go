package bootstrap

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"evolvbft/evolvbft/types"
)

func TestNormalize_RejectsConsensusKeyReuseAcrossIdentitiesAndDomains(t *testing.T) {
	seed := sha256.Sum256([]byte("shared-consensus-key"))
	sharedPublicKey := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
	first := makeTestManifestNode(t, 0, "127.0.0.1", 8080)
	first.ConsensusKeys = []ManifestConsensusKey{{
		Domain:       types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0},
		PublicKeyHex: hex.EncodeToString(sharedPublicKey),
	}}
	second := makeTestManifestNode(t, 1, "127.0.0.1", 8081)
	second.ConsensusKeys = []ManifestConsensusKey{{
		Domain:       types.SigningDomain{DeploymentVersion: 1, ConfigID: 2, Epoch: 2, Lane: 1},
		PublicKeyHex: hex.EncodeToString(sharedPublicKey),
	}}

	manifest := &GenesisManifest{Version: 1, Nodes: []ManifestNode{first, second}}
	if err := manifest.Normalize(); err == nil {
		t.Fatal("expected manifest normalization to reject consensus-key reuse across identities and signing domains")
	}
}
