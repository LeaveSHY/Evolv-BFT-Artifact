package hotstuff_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"testing"

	hotstuff "evolvbft/evolvbft/consensus/hotstuff"
	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

func TestLegacyCertifiedBarrierCannotMutateProductionEngine(t *testing.T) {
	oldPublic, oldPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	oldRegistry := ebcrypto.NewKeyRegistry(nil)
	if err := oldRegistry.InstallGenesis(0, oldDomain, oldPublic); err != nil {
		t.Fatal(err)
	}
	oldSigner, err := ebcrypto.NewEd25519ConsensusSigner(0, oldDomain, oldPrivate)
	if err != nil {
		t.Fatal(err)
	}
	initial := types.NewValidatorSet(1, map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: oldPublic, Power: 1, IsActive: true},
	})
	keypair := &types.Keypair{PublicKey: oldPublic, PrivateKey: oldPrivate}
	options := hotstuff.DefaultEngineOptions()
	options.DeploymentVersion = 1
	options.AllowLegacyExperimentKeys = false
	options.ConsensusSigner = oldSigner
	options.KeyRegistry = oldRegistry
	options.ConsensusSafetyStore = hotstuff.NewMemoryConsensusSafetyStore()
	engine := hotstuff.NewEngineWithInstanceAndOptions(0, keypair, initial, nil, storage.NewStorageManager(0), 0, 1, "external-anchor-test", nil, options)
	if !engine.ConsensusSafetyReady() {
		t.Fatalf("production engine was not safety-ready: %v", engine.ConsensusSafetyError())
	}

	attackerCA, attackerCAKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 2, Epoch: 2, Lane: 0}
	attackerRegistry := ebcrypto.NewKeyRegistry(map[string]ed25519.PublicKey{"attacker-ca": attackerCA})
	digest := sha256.Sum256([]byte("attacker-state-sync"))
	qcDigest := sha256.Sum256([]byte("attacker-authorization-qc"))
	gbcDigest := sha256.Sum256([]byte("attacker-gbc"))
	nonce := sha256.Sum256([]byte("attacker-provisioning-nonce"))
	certificate := types.EpochKeyCertificate{
		IdentityID: 1, PublicKey: newPublic, OldDomain: oldDomain, NewDomain: newDomain,
		RecoveryNonce: nonce[:], StateSyncDigest: digest[:], AuthorizationQCDigest: qcDigest[:],
		GBCDigest: gbcDigest[:], IssuerKeyID: "attacker-ca",
	}
	if err := types.SignEpochKeyCertificate(&certificate, attackerCAKey); err != nil {
		t.Fatal(err)
	}
	if err := attackerRegistry.InstallSuccessorKey(certificate); err != nil {
		t.Fatal(err)
	}
	anchor := sha256.Sum256([]byte("attacker-anchor"))
	next := types.NewValidatorSet(2, map[uint64]*types.Validator{
		1: {ID: 1, PublicKey: newPublic, Power: 1, IsActive: true},
	})
	barrier, err := hotstuff.BeginValidatorSetInstallation([]*hotstuff.Engine{engine})
	if err != nil {
		t.Fatal(err)
	}
	context := hotstuff.SuccessorSecurityContext{Domain: newDomain, KeyRegistry: attackerRegistry, AnchorDigest: anchor[:], AnchorHeight: 2}
	err = barrier.ApplyCertifiedWithVRFKeys(next, nil, map[uint64]hotstuff.SuccessorSecurityContext{0: context})
	barrier.Abort()
	if err == nil {
		t.Fatalf("legacy certified barrier mutated a production engine without a certified install permit: epoch=%d", engine.GetCurrentValidatorSet().Epoch)
	}
}

func TestLegacyValidatorSetUpdateCannotMutateProductionEngine(t *testing.T) {
	oldPublic, oldPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	oldRegistry := ebcrypto.NewKeyRegistry(nil)
	if err := oldRegistry.InstallGenesis(0, oldDomain, oldPublic); err != nil {
		t.Fatal(err)
	}
	oldSigner, err := ebcrypto.NewEd25519ConsensusSigner(0, oldDomain, oldPrivate)
	if err != nil {
		t.Fatal(err)
	}
	initial := types.NewValidatorSet(1, map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: oldPublic, Power: 1, IsActive: true},
	})
	options := hotstuff.DefaultEngineOptions()
	options.DeploymentVersion = 1
	options.AllowLegacyExperimentKeys = false
	options.ConsensusSigner = oldSigner
	options.KeyRegistry = oldRegistry
	options.ConsensusSafetyStore = hotstuff.NewMemoryConsensusSafetyStore()
	engine := hotstuff.NewEngineWithInstanceAndOptions(0, &types.Keypair{PublicKey: oldPublic, PrivateKey: oldPrivate}, initial, nil, storage.NewStorageManager(0), 0, 1, "external-validator-update-test", nil, options)
	if !engine.ConsensusSafetyReady() {
		t.Fatalf("production engine was not safety-ready: %v", engine.ConsensusSafetyError())
	}

	replacementPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	replacement := types.NewValidatorSet(1, map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: replacementPublic, Power: 1, IsActive: true},
	})
	before := engine.GetCurrentValidatorSet()
	if before == nil {
		t.Fatal("production engine returned no initial validator set")
	}
	beforeHash := before.Hash()
	engine.UpdateValidatorSet(replacement)
	after := engine.GetCurrentValidatorSet()
	if after == nil {
		t.Fatal("production engine returned no validator set after rejected update")
	}
	if !bytes.Equal(beforeHash, after.Hash()) {
		t.Fatalf("legacy validator-set update mutated a production engine without a certified install permit: before=%x after=%x", beforeHash, after.Hash())
	}
}
