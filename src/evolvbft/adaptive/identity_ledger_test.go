package adaptive

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"testing"

	"evolvbft/evolvbft/types"
)

const testDeploymentAuthorityKeyID = "test-deployment-authority"

func testDeploymentFaultAuthority(configVersion uint64) (DeploymentFaultAuthority, ed25519.PrivateKey) {
	seed := sha256.Sum256([]byte("evolvbft-test-deployment-authority"))
	privateKey := ed25519.NewKeyFromSeed(seed[:])
	digest := sha256.Sum256([]byte(fmt.Sprintf("deployment-certificate-%d", configVersion)))
	return DeploymentFaultAuthority{
		DeploymentVersion: 1,
		ConfigVersion:     configVersion,
		IssuerKeyID:       testDeploymentAuthorityKeyID,
		CanonicalDigest:   append([]byte(nil), digest[:]...),
		PublicKeys: map[string]ed25519.PublicKey{
			testDeploymentAuthorityKeyID: append(ed25519.PublicKey(nil), privateKey.Public().(ed25519.PublicKey)...),
		},
	}, privateKey
}

func testIdentityLedger(t *testing.T) DeploymentFaultLedger {
	t.Helper()
	authority, _ := testDeploymentFaultAuthority(1)
	ledger, err := NewDeploymentFaultLedger([]PipelineIdentityRecord{
		{InstanceID: 0, Members: []uint64{1, 2, 3, 4, 5, 6, 7}, Budget: CertifiedFaultBudget{Value: 1, Version: 1}},
		{InstanceID: 1, Members: []uint64{5, 6, 7, 8, 9, 10, 11}, Budget: CertifiedFaultBudget{Value: 1, Version: 1}},
	}, 1, []uint64{101, 102, 103, 104}, 1, 0, authority)
	if err != nil {
		t.Fatalf("construct identity ledger: %v", err)
	}
	return ledger
}

func testRetirementCertificate(t *testing.T, privateKey ed25519.PrivateKey, identityID, oldConfigID, newConfigID uint64) types.IdentityRetirementCertificate {
	t.Helper()
	evidenceDigest := sha256.Sum256([]byte(fmt.Sprintf("retire:%d:%d:%d", identityID, oldConfigID, newConfigID)))
	certificate := types.IdentityRetirementCertificate{
		DeploymentVersion: 1,
		OldConfigID:       oldConfigID,
		NewConfigID:       newConfigID,
		IdentityID:        identityID,
		EvidenceDigest:    append([]byte(nil), evidenceDigest[:]...),
		IssuerKeyID:       testDeploymentAuthorityKeyID,
	}
	if err := types.SignIdentityRetirementCertificate(&certificate, privateKey); err != nil {
		t.Fatalf("sign retirement certificate: %v", err)
	}
	return certificate
}

func stagePipelineTransition(t *testing.T, ledger *DeploymentFaultLedger, instanceID, oldConfigID, newConfigID uint64, successor []uint64, retirements []types.IdentityRetirementCertificate) {
	t.Helper()
	nextBudget, err := ledger.NextPipelineBudget(instanceID, oldConfigID, newConfigID, successor, retirements)
	if err != nil {
		t.Fatalf("derive pipeline %d budget: %v", instanceID, err)
	}
	if err := ledger.ValidateIdentityTransition(instanceID, oldConfigID, newConfigID, successor, nextBudget, retirements); err != nil {
		t.Fatalf("stage pipeline %d transition: %v", instanceID, err)
	}
}

func TestDeploymentFaultLedgerCountsOverlappingIdentityOnce(t *testing.T) {
	ledger := testIdentityLedger(t)
	if len(ledger.GlobalReplicaMembers) != 11 {
		t.Fatalf("expected union of 11 identities, got %v", ledger.GlobalReplicaMembers)
	}
	graph := ledger.OverlapGraph()
	if len(graph[0]) != 1 || graph[0][0] != 1 || len(graph[1]) != 1 || graph[1][0] != 0 {
		t.Fatalf("overlap graph did not record the shared identities: %+v", graph)
	}
}

func TestDeploymentFaultLedgerRejectsDuplicateOrMissingProvenance(t *testing.T) {
	authority, _ := testDeploymentFaultAuthority(1)
	if _, err := NewDeploymentFaultLedger([]PipelineIdentityRecord{
		{InstanceID: 0, Members: []uint64{1, 1, 2, 3}, Budget: CertifiedFaultBudget{Value: 1, Version: 1}},
	}, 1, []uint64{101, 102, 103, 104}, 1, 0, authority); err == nil {
		t.Fatal("duplicate pipeline identity must be rejected")
	}
	if _, err := NewDeploymentFaultLedger([]PipelineIdentityRecord{
		{InstanceID: 0, Members: []uint64{1, 2, 3, 4}, Budget: CertifiedFaultBudget{Value: 1, Version: 1}},
	}, 1, []uint64{101, 102, 103, 104}, 1, 0, DeploymentFaultAuthority{}); err == nil {
		t.Fatal("missing signed authority provenance must fail closed")
	}
}

func TestDeploymentFaultLedgerRejectsCorrelatedFaultBudgetBelowLocalEvidence(t *testing.T) {
	authority, _ := testDeploymentFaultAuthority(1)
	if _, err := NewDeploymentFaultLedger([]PipelineIdentityRecord{
		{InstanceID: 0, Members: []uint64{1, 2, 3, 4}, Budget: CertifiedFaultBudget{Value: 1, Version: 1, ProvenByzantine: []uint64{1}}},
		{InstanceID: 1, Members: []uint64{1, 5, 6, 7}, Budget: CertifiedFaultBudget{Value: 1, Version: 1, ProvenByzantine: []uint64{1}}},
	}, 0, []uint64{101, 102, 103, 104}, 1, 0, authority); err == nil {
		t.Fatal("global budget below a correlated identity should be rejected")
	}
}

func TestDeploymentFaultLedgerSiblingRejoinCannotBypassIdentityAccounting(t *testing.T) {
	ledger := testIdentityLedger(t)
	stagePipelineTransition(t, &ledger, 0, 1, 2, []uint64{1, 2, 3, 4, 6, 7}, nil)
	stagePipelineTransition(t, &ledger, 1, 1, 2, []uint64{5, 6, 7, 8, 9, 10, 11}, nil)
	if err := ledger.FinalizeConfigTransition(1, 2); err != nil {
		t.Fatalf("finalize sibling-preserving eviction: %v", err)
	}
	if ledger.GlobalReplicaBudget != 1 || !containsIdentity(ledger.GlobalReplicaMembers, 5) {
		t.Fatalf("sibling eviction incorrectly retired shared identity: budget=%d members=%v", ledger.GlobalReplicaBudget, ledger.GlobalReplicaMembers)
	}

	bad := ledger.Copy()
	if err := bad.ValidateIdentityTransition(0, 2, 3, []uint64{1, 2, 3, 4, 5, 6, 7}, CertifiedFaultBudget{Value: 1, Version: 3}, nil); err == nil {
		t.Fatal("sibling rejoin must not reuse the old local budget")
	}
	stagePipelineTransition(t, &ledger, 0, 2, 3, []uint64{1, 2, 3, 4, 5, 6, 7}, nil)
	stagePipelineTransition(t, &ledger, 1, 2, 3, []uint64{5, 6, 7, 8, 9, 10, 11}, nil)
	if err := ledger.FinalizeConfigTransition(2, 3); err != nil {
		t.Fatalf("finalize sibling rejoin: %v", err)
	}
	if ledger.GlobalReplicaBudget != 2 {
		t.Fatalf("rejoin did not preserve the raised conservative global budget: %d", ledger.GlobalReplicaBudget)
	}
}

func TestDeploymentFaultLedgerUnprovenRetirementCannotLowerGlobalBudget(t *testing.T) {
	authority, _ := testDeploymentFaultAuthority(1)
	ledger, err := NewDeploymentFaultLedger([]PipelineIdentityRecord{
		{InstanceID: 0, Members: []uint64{1, 2, 3, 4, 5, 6, 7}, Budget: CertifiedFaultBudget{Value: 1, Version: 1}},
	}, 1, []uint64{101, 102, 103, 104}, 1, 0, authority)
	if err != nil {
		t.Fatalf("construct single-pipeline ledger: %v", err)
	}
	stagePipelineTransition(t, &ledger, 0, 1, 2, []uint64{2, 3, 4, 5, 6, 7}, nil)
	if err := ledger.FinalizeConfigTransition(1, 2); err != nil {
		t.Fatalf("finalize unproven eviction: %v", err)
	}
	if ledger.GlobalReplicaBudget != 1 {
		t.Fatalf("unproven retirement lowered global budget to %d", ledger.GlobalReplicaBudget)
	}
}

func TestDeploymentFaultLedgerCryptographicRetirementMayReduceBudget(t *testing.T) {
	authority, privateKey := testDeploymentFaultAuthority(1)
	ledger, err := NewDeploymentFaultLedger([]PipelineIdentityRecord{
		{InstanceID: 0, Members: []uint64{1, 2, 3, 4}, Budget: CertifiedFaultBudget{Value: 1, Version: 1, ProvenByzantine: []uint64{1}}},
	}, 1, []uint64{101, 102, 103, 104}, 1, 0, authority)
	if err != nil {
		t.Fatalf("construct retirement ledger: %v", err)
	}
	certificate := testRetirementCertificate(t, privateKey, 1, 1, 2)
	stagePipelineTransition(t, &ledger, 0, 1, 2, []uint64{2, 3, 4}, []types.IdentityRetirementCertificate{certificate})
	if err := ledger.FinalizeConfigTransition(1, 2); err != nil {
		t.Fatalf("finalize cryptographic retirement: %v", err)
	}
	if ledger.GlobalReplicaBudget != 0 || len(ledger.GlobalReplicaMembers) != 3 {
		t.Fatalf("cryptographic retirement did not update global accounting: budget=%d members=%v", ledger.GlobalReplicaBudget, ledger.GlobalReplicaMembers)
	}
}

func TestDeploymentFaultLedgerRejectsStaleTamperedAndDuplicateRetirements(t *testing.T) {
	authority, privateKey := testDeploymentFaultAuthority(1)
	newLedger := func() DeploymentFaultLedger {
		ledger, err := NewDeploymentFaultLedger([]PipelineIdentityRecord{
			{InstanceID: 0, Members: []uint64{1, 2, 3, 4}, Budget: CertifiedFaultBudget{Value: 1, Version: 1, ProvenByzantine: []uint64{1}}},
		}, 1, []uint64{101, 102, 103, 104}, 1, 0, authority)
		if err != nil {
			t.Fatalf("construct retirement ledger: %v", err)
		}
		return ledger
	}
	valid := testRetirementCertificate(t, privateKey, 1, 1, 2)

	stale := valid
	stale.NewConfigID = 3
	if _, err := newLedger().NextPipelineBudget(0, 1, 2, []uint64{2, 3, 4}, []types.IdentityRetirementCertificate{stale}); err == nil {
		t.Fatal("stale/wrong-config retirement certificate must be rejected")
	}

	tampered := valid
	tampered.EvidenceDigest = append([]byte(nil), valid.EvidenceDigest...)
	tampered.EvidenceDigest[0] ^= 0xff
	if _, err := newLedger().NextPipelineBudget(0, 1, 2, []uint64{2, 3, 4}, []types.IdentityRetirementCertificate{tampered}); err == nil {
		t.Fatal("tampered retirement certificate must be rejected")
	}

	unsigned := valid
	unsigned.Signature = nil
	if _, err := newLedger().NextPipelineBudget(0, 1, 2, []uint64{2, 3, 4}, []types.IdentityRetirementCertificate{unsigned}); err == nil {
		t.Fatal("unsigned retirement certificate must be rejected")
	}

	if _, err := newLedger().NextPipelineBudget(0, 1, 2, []uint64{2, 3, 4}, []types.IdentityRetirementCertificate{valid, valid}); err == nil {
		t.Fatal("duplicate retirement certificates must be rejected")
	}
}
