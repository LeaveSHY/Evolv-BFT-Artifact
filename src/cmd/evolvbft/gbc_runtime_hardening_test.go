package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"evolvbft/evolvbft/adaptive"
	"evolvbft/evolvbft/bootstrap"
	"evolvbft/evolvbft/consensus/gbc"
	"evolvbft/evolvbft/membership"
	"evolvbft/evolvbft/types"
)

func signedRuntimeFaultManifest(t *testing.T, ids []uint64, pipelines int, committee gbc.GBCCommitteeConfig, provenByzantine []uint64) (*bootstrap.GenesisManifest, ed25519.PrivateKey) {
	t.Helper()
	seed := sha256.Sum256([]byte("runtime-fault-manifest-authority"))
	privateKey := ed25519.NewKeyFromSeed(seed[:])
	manifest := &bootstrap.GenesisManifest{
		Version: 1,
		Nodes:   make([]bootstrap.ManifestNode, 0, len(ids)),
		GBCCommittee: &bootstrap.GBCCommitteeManifest{
			Version:          committee.Version,
			MemberIDs:        append([]uint64(nil), committee.MemberIDs...),
			Faults:           committee.Faults,
			GenesisDigestHex: hex.EncodeToString(committee.GenesisDigest),
		},
		DeploymentAuthorities: []bootstrap.DeploymentAuthorityManifest{{
			KeyID:        "runtime-fault-authority",
			PublicKeyHex: hex.EncodeToString(privateKey.Public().(ed25519.PublicKey)),
		}},
	}
	for _, id := range ids {
		manifest.Nodes = append(manifest.Nodes, bootstrap.ManifestNode{ID: id})
	}
	pipelineRecords := make([]bootstrap.PipelineFaultManifest, 0, pipelines)
	for instanceID := 0; instanceID < pipelines; instanceID++ {
		pipelineRecords = append(pipelineRecords, bootstrap.PipelineFaultManifest{
			InstanceID: uint64(instanceID),
			MemberIDs:  append([]uint64(nil), ids...),
			Budget: bootstrap.FaultBudgetManifest{
				Value:           1,
				Version:         1,
				ProvenByzantine: append([]uint64(nil), provenByzantine...),
			},
		})
	}
	certificate := &bootstrap.DeploymentFaultCertificate{
		DeploymentVersion: 1,
		ConfigVersion:     1,
		GlobalIdentities:  append([]uint64(nil), ids...),
		GlobalBudget:      1,
		Pipelines:         pipelineRecords,
		GBCIdentities:     append([]uint64(nil), committee.MemberIDs...),
		GBCBudget:         committee.Faults,
	}
	if err := bootstrap.SealDeploymentFaultCertificate(certificate, "runtime-fault-authority", privateKey); err != nil {
		t.Fatalf("seal runtime deployment fault certificate: %v", err)
	}
	manifest.DeploymentFaultCertificate = certificate
	return manifest, privateKey
}

func TestCurrentGBCPrimariesUsesExplicitCommitteeNotActiveValidators(t *testing.T) {
	committee, err := gbc.NewGenesisCommitteeConfig([]uint64{10, 11, 12, 13, 14, 15, 16}, 2)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	validators := make(map[uint64]*types.Validator, 7)
	for _, id := range committee.MemberIDs {
		validators[id] = &types.Validator{ID: id, PublicKey: ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)), IsActive: id != 13}
	}
	primaries, err := currentGBCPrimaries(committee, validators)
	if err != nil {
		t.Fatalf("explicit committee rejected: %v", err)
	}
	if len(primaries) != len(committee.MemberIDs) || primaries[13] == nil || !primaries[13].IsActive {
		t.Fatalf("GBC primaries were rebuilt from data-plane activity: %+v", primaries)
	}
	delete(validators, 14)
	if _, err := currentGBCPrimaries(committee, validators); err == nil {
		t.Fatal("missing explicit committee member must fail closed")
	}
}

func TestBuildDeploymentFaultLedgerUsesGenesisIdentityAndGBCSources(t *testing.T) {
	committee, err := gbc.NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	validators := make(map[uint64]*types.Validator, 4)
	for id := uint64(0); id < 4; id++ {
		validators[id] = &types.Validator{ID: id, PublicKey: ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)), IsActive: true}
	}
	manifest, _ := signedRuntimeFaultManifest(t, []uint64{0, 1, 2, 3}, 2, committee, nil)
	ledger, err := buildDeploymentFaultLedger(manifest, validators, 2, committee)
	if err != nil {
		t.Fatalf("build deployment ledger: %v", err)
	}
	if err := ledger.Validate(); err != nil {
		t.Fatalf("ledger failed validation: %v", err)
	}
	if len(ledger.GlobalReplicaMembers) != 4 || len(ledger.PipelineMembers) != 2 || len(ledger.GBCCommitteeMembers) != 4 {
		t.Fatalf("ledger lost explicit identity sources: %+v", ledger)
	}
	graph := ledger.OverlapGraph()
	if len(graph[0]) != 1 || graph[0][0] != 1 {
		t.Fatalf("expected two logical pipelines to overlap, graph=%v", graph)
	}
	manifest.DeploymentFaultCertificate = nil
	if _, err := buildDeploymentFaultLedger(manifest, validators, 2, committee); err == nil {
		t.Fatal("missing provenance must fail closed")
	}
}

func TestInstallCommittedValidatorSetConsumesSignedRetirementCertificate(t *testing.T) {
	committee, err := gbc.NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	validators := make(map[uint64]*types.Validator, 4)
	for id := uint64(0); id < 4; id++ {
		validators[id] = &types.Validator{ID: id, PublicKey: ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)), Power: 1, IsActive: true}
	}
	manifest, authorityPrivateKey := signedRuntimeFaultManifest(t, []uint64{0, 1, 2, 3}, 1, committee, []uint64{0})
	ledger, err := buildDeploymentFaultLedger(manifest, validators, 1, committee)
	if err != nil {
		t.Fatalf("build deployment ledger: %v", err)
	}

	targetValidators := make(map[uint64]*types.Validator, 3)
	for id := uint64(1); id < 4; id++ {
		copyValidator := *validators[id]
		targetValidators[id] = &copyValidator
	}
	target := types.NewValidatorSet(2, targetValidators)
	evidenceDigest := sha256.Sum256([]byte("retire-node-0-at-config-2"))
	retirement := types.IdentityRetirementCertificate{
		DeploymentVersion: 1,
		OldConfigID:       1,
		NewConfigID:       2,
		IdentityID:        0,
		EvidenceDigest:    append([]byte(nil), evidenceDigest[:]...),
		IssuerKeyID:       "runtime-fault-authority",
	}
	if err := types.SignIdentityRetirementCertificate(&retirement, authorityPrivateKey); err != nil {
		t.Fatalf("sign retirement: %v", err)
	}
	transition := &types.EpochTransition{
		OldEpoch:            1,
		NewEpoch:            2,
		Removed:             []uint64{0},
		QuorumSize:          target.QuorumSize,
		ConfigHash:          append([]byte(nil), target.Hash()...),
		IdentityRetirements: []types.IdentityRetirementCertificate{retirement},
	}
	manager := membership.NewMembershipManager(validators)
	if err := installCommittedValidatorSet(target, []*types.EpochTransition{transition}, manager, nil, nil, "", nil, &ledger); err != nil {
		t.Fatalf("install certified retirement: %v", err)
	}
	if ledger.Authority.ConfigVersion != 2 || ledger.GlobalReplicaBudget != 0 || ledger.PipelineBudgets[0].Value != 0 {
		t.Fatalf("signed retirement did not atomically advance the ledger: %+v", ledger)
	}
	installed := manager.GetCurrentConfig()
	if installed == nil || installed.ID != 2 {
		t.Fatalf("membership manager did not install the certified successor: %+v", installed)
	}
}

func TestInstallCommittedValidatorSetRejectsMissingDeploymentLedgerWhenRequested(t *testing.T) {
	if err := installCommittedValidatorSet(&types.ValidatorSet{}, nil, nil, nil, nil, "", nil, (*adaptive.DeploymentFaultLedger)(nil)); err == nil {
		t.Fatal("production install boundary must freeze when the requested identity ledger is unavailable")
	}
}

func TestRuntimeUsesDurableStateSyncAuthorityProviderByDefault(t *testing.T) {
	store := gbc.NewMemoryNodeStateStore()
	provider, err := runtimeStateSyncAuthorityProvider(store, nil)
	if err != nil {
		t.Fatalf("construct default durable authority provider: %v", err)
	}
	if provider == nil {
		t.Fatal("runtime did not install a durable state-sync authority provider")
	}
}
