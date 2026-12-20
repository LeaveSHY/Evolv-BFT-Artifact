package main

import (
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/consensus/mpa"
	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

func newSealedStartupLane(t *testing.T) (*mpa.Engine, mpa.StartupReleasePermit) {
	t.Helper()
	tmp := t.TempDir()
	store, err := mpa.NewFileStartupDecisionStore(filepath.Join(tmp, "startup.jsonl"))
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
	vector := mpa.StartupRecoveryVector{
		RequireComplete:    true,
		RequireApplication: true,
		Orderer: mpa.GlobalOrdererRecoverySnapshot{
			NumInstances:    1,
			InitialRank:     1,
			NextRank:        1,
			ContractVersion: 3,
			AckContractMode: mpa.AckContractDurableV3,
		},
		LanePrefixes: []storage.CommittedPrefix{{Domain: domain}},
		SafetyStates: []mpa.ConsensusSafetyState{{
			FormatVersion: 1,
			NodeID:        1,
			Domain:        domain,
			HighQC:        zeroQC,
			LockedQC:      zeroQC,
			CommitQC:      zeroQC,
		}},
	}
	applicationSnapshot := mpa.ApplicationRecoverySnapshot{
		FormatVersion: 1,
	}
	applicationSnapshot.PrefixDigest = mpa.ComputeApplicationRecoveryPrefixDigest(applicationSnapshot)
	vector.Application, err = mpa.ApplicationRecoverySnapshotV1FromSnapshot(applicationSnapshot)
	if err != nil {
		t.Fatalf("build empty application recovery snapshot: %v", err)
	}
	record, err := mpa.NewStartupDecisionRecordV2(vector, mpa.StartupRecoveryDecision{Ready: true})
	if err != nil {
		t.Fatalf("build startup decision: %v", err)
	}
	if err := store.AppendV2(record); err != nil {
		t.Fatalf("append startup decision: %v", err)
	}
	permit, err := mpa.NewStartupReleasePermit(store, vector)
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
	votingGroup := mpa.NewCertifiedVotingGroup()
	options := mpa.DefaultEngineOptions()
	options.DeploymentVersion = domain.DeploymentVersion
	options.ConsensusSigner = signer
	options.KeyRegistry = registry
	options.ConsensusSafetyStore = mpa.NewMemoryConsensusSafetyStore()
	options.VotingGroup = votingGroup
	options.AllowLegacyExperimentKeys = false
	engine := mpa.NewEngineWithInstanceAndOptions(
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
	if err := applyCertifiedStartupVotingGate([]*mpa.Engine{engine}, true, permit); err != nil {
		t.Fatalf("apply startup release permit: %v", err)
	}
	if engine.VotingFenced() {
		t.Fatal("strict engine remained fenced after durable startup permit")
	}
}

func TestRecoveryPublishesStartupPermitOnlyOnce(t *testing.T) {
	engine, permit := newSealedStartupLane(t)
	engines := []*mpa.Engine{engine}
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
