package adaptive

import (
	"testing"

	"evolvbft/evolvbft/types"
)

func TestTrustEstimateCannotLowerCertifiedFaultBudget(t *testing.T) {
	budget := CertifiedFaultBudget{Value: 2, Version: 4}
	next, err := UpdateCertifiedFaultBudget(budget, []uint64{1, 2, 3, 4, 5, 6, 7}, []uint64{1, 2, 3, 4, 5, 6}, RetirementEvidence{})
	if err != nil {
		t.Fatalf("budget update unexpectedly failed: %v", err)
	}
	if next.Value < budget.Value || next.Version != budget.Version+1 {
		t.Fatalf("trust-only eviction lowered certified budget: before=%+v after=%+v", budget, next)
	}
	sf := DefaultSafetyFilter()
	if sf.CheckQuorumInvariant(InstanceState{
		ValidatorCount:       7,
		PendingEvicts:        1,
		FaultsEstimate:       0,
		CertifiedFaultBudget: 2,
		CertifiedBudgetSet:   true,
	}) {
		t.Fatal("safety filter used the lower trust estimate instead of the certified budget")
	}
}

func TestRemovingProvenIdentityWithoutRetirementKeepsNumericBudget(t *testing.T) {
	budget := CertifiedFaultBudget{Value: 1, Version: 1, ProvenByzantine: []uint64{7}}
	next, err := UpdateCertifiedFaultBudget(budget, []uint64{1, 2, 3, 4, 5, 6, 7}, []uint64{1, 2, 3, 4, 5, 6}, RetirementEvidence{})
	if err != nil {
		t.Fatalf("conservative removal rejected: %v", err)
	}
	if next.Value != 1 || next.Version != 2 || len(next.ProvenByzantine) != 0 {
		t.Fatalf("unretired removal must preserve b while dropping inactive diagnostic identity: %+v", next)
	}
}

func TestCertifiedSafetyFilterFailsClosedWithoutInstalledBudget(t *testing.T) {
	sf := DefaultCertifiedSafetyFilter()
	if sf.CheckQuorumInvariant(InstanceState{
		ValidatorCount: 10,
		PendingEvicts:  1,
		FaultsEstimate: 0,
	}) {
		t.Fatal("production safety filter must not authorize membership change without an installed certified budget")
	}
	if !sf.CheckQuorumInvariant(InstanceState{
		ValidatorCount:       10,
		PendingEvicts:        1,
		FaultsEstimate:       0,
		CertifiedFaultBudget: 2,
		CertifiedBudgetSet:   true,
	}) {
		t.Fatal("a feasible transition with an installed certified budget should pass")
	}
}

func TestCertifiedSafetyFilterMasksAdmissionWithoutInstalledBudget(t *testing.T) {
	sf := DefaultCertifiedSafetyFilter()
	masked, _, anyMasked := sf.MaskUnsafeAction(Observation{ValidatorCount: 4, CommitteeSize: 4}, Action{SubmitJoin: true})
	if !anyMasked || masked.SubmitJoin {
		t.Fatalf("uncertified admission escaped the fail-closed mask: masked=%+v any=%v", masked, anyMasked)
	}
}

func TestCertifiedSafetyFilterMasksPerAgentAdmissionWithoutInstalledBudget(t *testing.T) {
	sf := DefaultCertifiedSafetyFilter()
	obs := Observation{Agents: []AgentObservation{{InstanceID: 7, ValidatorCount: 4, CommitteeSize: 4}}}
	action := Action{AgentActions: []AgentAction{{InstanceID: 7, ReconfigAdmitNodeIDs: []uint64{99}}}}
	masked, instances, anyMasked := sf.MaskUnsafeAction(obs, action)
	if !anyMasked || len(instances) != 1 || len(masked.AgentActions) != 1 || len(masked.AgentActions[0].ReconfigAdmitNodeIDs) != 0 {
		t.Fatalf("uncertified per-agent admission escaped the fail-closed mask: masked=%+v instances=%v any=%v", masked, instances, anyMasked)
	}
}

func TestUnsafeSuccessorCompositionIsRejectedDespitePassingTrustEvidence(t *testing.T) {
	current := []uint64{1, 2, 3, 4, 5, 6, 7}
	// The candidate removes the only identities that the trust layer labels
	// suspicious, leaving a composition that can contain >1/3 Byzantine nodes.
	successor := []uint64{1, 2, 3, 4, 5}
	err := ValidateCertifiedTransition(current, successor, CertifiedFaultBudget{Value: 2}, TransitionEvidence{
		EvidenceProvenance: true,
		StateSynchronized:  true,
		BridgeCertificate:  true,
		TrustOnlyEviction:  true,
		CandidateEvictions: []uint64{6, 7},
	}, 1)
	if err == nil {
		t.Fatal("trust-only evidence must not install a successor whose certified fault bound is infeasible")
	}
}

func TestTransitionRequiresOldQuorumIdentityOverlap(t *testing.T) {
	err := ValidateCertifiedTransition(
		[]uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10},
		[]uint64{1, 2, 3, 4, 5, 6, 7, 11},
		CertifiedFaultBudget{Value: 1},
		TransitionEvidence{EvidenceProvenance: true, StateSynchronized: true, BridgeCertificate: true},
		1,
	)
	if err == nil {
		t.Fatal("successor with less than the old quorum overlap must be rejected")
	}
}

func TestTransitionRejectsDuplicateSuccessorIdentity(t *testing.T) {
	err := ValidateCertifiedTransition(
		[]uint64{1, 2, 3, 4},
		[]uint64{1, 2, 3, 4, 4},
		CertifiedFaultBudget{Value: 1},
		TransitionEvidence{EvidenceProvenance: true, StateSynchronized: true, BridgeCertificate: true},
		1,
	)
	if err == nil {
		t.Fatal("duplicate successor identities must not satisfy the size guard")
	}
}

func TestSoftEvidenceQuarantinesWhenSuccessorCannotBeCertified(t *testing.T) {
	decision := EvaluateEvictionEvidence([]uint64{1, 2, 3, 4}, []uint64{1, 2, 3}, CertifiedFaultBudget{Value: 1}, TransitionEvidence{
		EvidenceProvenance: true,
		TrustOnlyEviction:  true,
	}, 1)
	if decision != EvidenceQuarantine {
		t.Fatalf("expected quarantine/no-op for uncertified soft evidence, got %v", decision)
	}
}

func TestCryptographicFaultCertificateMayReduceOnlyProvenBudget(t *testing.T) {
	budget := CertifiedFaultBudget{Value: 2, Version: 8, ProvenByzantine: []uint64{6, 7}}
	authority, privateKey := testDeploymentFaultAuthority(8)
	certificate := testRetirementCertificate(t, privateKey, 6, 8, 9)
	next, err := UpdateCertifiedFaultBudget(budget, []uint64{1, 2, 3, 4, 5, 6, 7}, []uint64{1, 2, 3, 4, 5}, RetirementEvidence{
		DeploymentVersion: authority.DeploymentVersion,
		OldConfigID:       8,
		NewConfigID:       9,
		Certificates:      []types.IdentityRetirementCertificate{certificate},
		Verify: func(certificate types.IdentityRetirementCertificate) bool {
			return types.VerifyIdentityRetirementCertificate(certificate, authority.PublicKeys)
		},
	})
	if err != nil {
		t.Fatalf("cryptographic fault update failed: %v", err)
	}
	if next.Value != 1 {
		t.Fatalf("expected one proven fault to be retired from the budget, got %+v", next)
	}
}

func TestCryptographicProofMustBeIdentityBoundToInstalledBudget(t *testing.T) {
	authority, privateKey := testDeploymentFaultAuthority(1)
	certificate := testRetirementCertificate(t, privateKey, 99, 1, 2)
	err := ValidateCertifiedTransition(
		[]uint64{1, 2, 3, 4, 5, 6, 7},
		[]uint64{1, 2, 3, 4, 5, 6},
		CertifiedFaultBudget{Value: 2, ProvenByzantine: []uint64{6}},
		TransitionEvidence{
			EvidenceProvenance: true,
			StateSynchronized:  true,
			BridgeCertificate:  true,
			Retirement: RetirementEvidence{
				DeploymentVersion: authority.DeploymentVersion,
				OldConfigID:       1,
				NewConfigID:       2,
				Certificates:      []types.IdentityRetirementCertificate{certificate},
				Verify: func(certificate types.IdentityRetirementCertificate) bool {
					return types.VerifyIdentityRetirementCertificate(certificate, authority.PublicKeys)
				},
			},
		},
		1,
	)
	if err == nil {
		t.Fatal("a fault proof for an identity absent from the installed budget must be rejected")
	}
}

func TestProposedBudgetMustMatchAuthenticatedRecurrence(t *testing.T) {
	current := CertifiedFaultBudget{Value: 1, Version: 4}
	members := []uint64{1, 2, 3, 4, 5, 6, 7}
	successor := []uint64{1, 2, 3, 4, 5, 6, 8}
	if err := ValidateCertifiedBudgetTransition(current, members, successor, CertifiedFaultBudget{Value: 1, Version: 5}, RetirementEvidence{}); err == nil {
		t.Fatal("a trust-only budget decrease must not match the certified recurrence")
	}
	if err := ValidateCertifiedBudgetTransition(current, members, successor, CertifiedFaultBudget{Value: 2, Version: 5}, RetirementEvidence{}); err != nil {
		t.Fatalf("the authenticated addition recurrence should be accepted: %v", err)
	}
}

func TestDelayedSoftEvidenceCannotBypassOldQuorumOverlap(t *testing.T) {
	current := []uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	// Removing four identities can leave the surviving Byzantine identities
	// concentrated above one third, even though the raw size looks plausible.
	successor := []uint64{1, 2, 3, 4, 5, 6}
	evidence := TransitionEvidence{
		EvidenceProvenance: true,
		StateSynchronized:  true,
		BridgeCertificate:  true,
		TrustOnlyEviction:  true,
		CandidateEvictions: []uint64{7, 8, 9, 10},
	}
	if decision := EvaluateEvictionEvidence(current, successor, CertifiedFaultBudget{Value: 2}, evidence, 1); decision != EvidenceQuarantine {
		t.Fatalf("delayed soft evidence must quarantine an overlap-unsafe survivor set, got %v", decision)
	}
}

func TestRetainedByzantineConcentrationFailsClosedEvenWhenSizeGuardLooksClose(t *testing.T) {
	current := []uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	// Treat 9 and 10 as the retained Byzantine identities.  Removing four
	// honest identities would leave six replicas and a 2/6 Byzantine fraction;
	// the certified old quorum overlap rejects this timing-dependent transition.
	successor := []uint64{1, 2, 3, 4, 9, 10}
	err := ValidateCertifiedTransition(current, successor, CertifiedFaultBudget{Value: 2}, TransitionEvidence{
		EvidenceProvenance: true,
		StateSynchronized:  true,
		BridgeCertificate:  true,
		TrustOnlyEviction:  true,
		CandidateEvictions: []uint64{5, 6, 7, 8},
	}, 0)
	if err == nil {
		t.Fatal("retained-Byzantine concentration must fail closed")
	}
}
