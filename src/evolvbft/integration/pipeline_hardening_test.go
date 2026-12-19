package integration

import (
	"testing"

	"evolvbft/evolvbft/adaptive"
	"evolvbft/evolvbft/consensus/gbc"
	"evolvbft/evolvbft/trust"
)

func TestLocalMetadataCannotActivateMembershipByDefault(t *testing.T) {
	pipe := NewPipeline(DefaultPipelineConfig(), gbc.NewLogWithMembers(4), trust.NewCombinedEstimator(
		trust.BayesianConfig{WindowSize: 2, MinSamples: 1}, 0.5, 0.5,
	))
	before := pipe.gbcLog.Height()
	if err := pipe.publishToGBC(gbc.EntryMembership, []byte(`{"target_config_id":2}`)); err == nil {
		t.Fatal("membership metadata must not be activated by an uncertified local append")
	}
	if got := pipe.gbcLog.Height(); got != before {
		t.Fatalf("rejected local membership append changed GBC height from %d to %d", before, got)
	}
}

func TestPolicyTraceMayUseExplicitLocalSimulationFallback(t *testing.T) {
	config := DefaultPipelineConfig()
	config.AllowLocalMetadataFallback = true
	pipe := NewPipeline(config, gbc.NewLogWithMembers(4), trust.NewCombinedEstimator(
		trust.BayesianConfig{WindowSize: 2, MinSamples: 1}, 0.5, 0.5,
	))
	if err := pipe.publishToGBC(gbc.EntryPolicyUpdate, []byte(`{"epoch":1}`)); err != nil {
		t.Fatalf("explicit simulation fallback should permit a non-critical policy trace: %v", err)
	}
}

func TestComputePhiRequiresCertifiedGBCBudgetInProduction(t *testing.T) {
	pipe := NewPipeline(DefaultPipelineConfig(), gbc.NewLogWithMembers(4), trust.NewCombinedEstimator(
		trust.BayesianConfig{WindowSize: 2, MinSamples: 1}, 0.5, 0.5,
	))
	pipe.SetInstances([]InstanceHandle{{
		InstanceID:         0,
		ValidatorCount:     4,
		FaultTolerance:     1,
		CertifiedBudget:    adaptive.CertifiedFaultBudget{Value: 1, Version: 1},
		CertifiedBudgetSet: true,
	}})
	pipe.mu.Lock()
	phi := pipe.computePhiLocked()
	pipe.mu.Unlock()
	if phi >= 0 {
		t.Fatalf("count-only GBC log supplied production Phi authority: %d", phi)
	}
}

func TestComputePhiUsesCertifiedGBCBudget(t *testing.T) {
	committee, err := gbc.NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	pipe := NewPipeline(DefaultPipelineConfig(), gbc.NewLogWithCommitteeConfig(committee), trust.NewCombinedEstimator(
		trust.BayesianConfig{WindowSize: 2, MinSamples: 1}, 0.5, 0.5,
	))
	pipe.SetInstances([]InstanceHandle{{
		InstanceID:         0,
		ValidatorCount:     4,
		FaultTolerance:     1,
		CertifiedBudget:    adaptive.CertifiedFaultBudget{Value: 1, Version: 1},
		CertifiedBudgetSet: true,
	}})
	pipe.mu.Lock()
	phi := pipe.computePhiLocked()
	pipe.mu.Unlock()
	if phi != 0 {
		t.Fatalf("certified GBC budget produced Phi=%d, want 0", phi)
	}
}
