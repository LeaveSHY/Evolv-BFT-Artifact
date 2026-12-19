package main

import (
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/consensus/hotstuff"
	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

func newSealedStartupLane(t *testing.T) (*hotstuff.Engine, hotstuff.StartupReleasePermit) {
	t.Helper()
	tmp := t.TempDir()
	store, err := hotstuff.NewFileStartupDecisionStore(filepath.Join(tmp, "startup.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	zeroQC := &types.QuorumCertificate{
		DeploymentVersion: domain.DeploymentVersion,
		ConfigID:          domain.ConfigID,
		Epoch:             domain.Epoch,
		Lane:              domain.Lane,
		Phase:             types.PhaseDecide,
	}
	vector := hotstuff.StartupRecoveryVector{
		RequireComplete:    true,
		RequireApplication: true,
		Orderer: hotstuff.GlobalOrdererRecoverySnapshot{
			NumInstances:    1,
			InitialRank:     1,
			NextRank:        1,
			ContractVersion: 3,
			AckContractMode: hotstuff.AckContractDurableV3,
		},
		LanePrefixes: []storage.CommittedPrefix{{Domain: domain}},
		SafetyStates: []hotstuff.ConsensusSafetyState{{
			FormatVersion: 1,
			NodeID:        1,
			Domain:        domain,
			HighQC:        zeroQC,
			LockedQC:      zeroQC,
			CommitQC:      zeroQC,
		}},
	}
	applicationSnapshot := hotstuff.ApplicationRecoverySnapshot{
		FormatVersion: 1,
	}
	applicationSnapshot.PrefixDigest = hotstuff.ComputeApplicationRecoveryPrefixDigest(applicationSnapshot)
	vector.Application, err = hotstuff.ApplicationRecoverySnapshotV1FromSnapshot(applicationSnapshot)
	if err != nil {
		t.Fatalf("build empty application recovery snapshot: %v", err)
	}
	record, err := hotstuff.NewStartupDecisionRecordV2(vector, hotstuff.StartupRecoveryDecision{Ready: true})
	if err != nil {
		t.Fatalf("build startup decision: %v", err)
	}
	if err := store.AppendV2(record); err != nil {
		t.Fatalf("append startup decision: %v", err)
	}
	permit, err := hotstuff.NewStartupReleasePermit(store, vector)
	if err != nil {
		t.Fatalf("construct startup release permit: %v", err)
	}
	keypair, err := ebcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate strict engine key: %v", err)
	}
	validators := map[uint64]*types.Validator{
		1: {ID: 1, PublicKey: keypair.PublicKey, Power: 1, IsActive: true},
	}
	valSet := types.NewValidatorSet(1, validators)
	registry := ebcrypto.NewKeyRegistry(nil)
	if err := registry.InstallGenesis(1, domain, keypair.PublicKey); err != nil {
		t.Fatalf("install strict engine genesis key: %v", err)
	}
	signer, err := ebcrypto.NewEd25519ConsensusSigner(1, domain, keypair.PrivateKey)
	if err != nil {
		t.Fatalf("create strict engine signer: %v", err)
	}
	votingGroup := hotstuff.NewCertifiedVotingGroup()
	options := hotstuff.DefaultEngineOptions()
	options.DeploymentVersion = domain.DeploymentVersion
	options.ConsensusSigner = signer
	options.KeyRegistry = registry
	options.ConsensusSafetyStore = hotstuff.NewMemoryConsensusSafetyStore()
	options.VotingGroup = votingGroup
	options.AllowLegacyExperimentKeys = false
	engine := hotstuff.NewEngineWithInstanceAndOptions(
		1, (*types.Keypair)(keypair), valSet, nil, storage.NewStorageManager(1),
		0, 1, "startup-release-gate-test", nil, options,
	)
	engine.FenceVoting()
	if err := engine.SealStartupConfiguration(permit); err != nil {
		t.Fatalf("seal strict engine startup configuration: %v", err)
	}
	return engine, permit
}

func TestApplyCertifiedStartupVotingGateUsesDurablePermit(t *testing.T) {
	engine, permit := newSealedStartupLane(t)
	if err := applyCertifiedStartupVotingGate([]*hotstuff.Engine{engine}, true, permit); err != nil {
		t.Fatalf("apply startup release permit: %v", err)
	}
	if engine.VotingFenced() {
		t.Fatal("strict engine remained fenced after durable startup permit")
	}
}

func TestRecoveryPublishesStartupPermitOnlyOnce(t *testing.T) {
	engine, permit := newSealedStartupLane(t)
	engines := []*hotstuff.Engine{engine}
	gate := newRuntimeStartupUnfenceGate()
	gate.SetReleasePermit(permit)
	if allEnginesReleased(engines) {
		t.Fatal("publishing a permit must not release voting before recovery")
	}
	if err := gate.Unfence(engines); err != nil {
		t.Fatalf("apply startup release permit: %v", err)
	}
	if !allEnginesReleased(engines) || gate.UnfenceError() != nil {
		t.Fatal("strict engine remained fenced after durable startup permit")
	}
	if err := releaseCertifiedStartupVotingGate(engines, permit); err == nil {
		t.Fatal("a second startup publication unexpectedly succeeded")
	}
}
