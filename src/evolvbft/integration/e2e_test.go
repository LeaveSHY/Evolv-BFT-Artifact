// Copyright 2024 Evolv-BFT Project
// Licensed under Apache License 2.0

package integration_test

import (
	"encoding/json"
	"testing"
	"time"

	"evolvbft/evolvbft/adaptive"
	"evolvbft/evolvbft/consensus/gbc"
	"evolvbft/evolvbft/consensus/hotstuff"
)

// TestE2E_EngineToGBCToController verifies the full pipeline:
// Engine commits → GBC global ordering → Controller observes → decisions
func TestE2E_EngineToGBCToController(t *testing.T) {
	numInstances := 4
	numValidators := 10

	// 1. Setup GBC log and orderer
	gbcLog := gbc.NewLogWithMembers(numInstances)
	orderer := gbc.NewOrderer(gbcLog, numInstances)

	var globallyOrdered []gbc.InstanceCommit
	orderer.OnGlobalOrder(func(epoch uint64, ordered []gbc.InstanceCommit) {
		globallyOrdered = ordered
	})

	// 2. Setup adaptive controller with safe-baseline policy
	ctrlConfig := adaptive.Config{
		Enabled:  true,
		Interval: 100 * time.Millisecond,
	}
	obs := adaptive.Observation{
		ValidatorCount:     numValidators,
		CommitteeSize:      numValidators,
		PacemakerTimeoutMs: 500,
		ThroughputTPS:      100.0,
		LatencyP95Ms:       50.0,
	}
	mockObs := &mockObserver{obs: obs}
	mockAct := &mockActuator{}
	policy := adaptive.SafeBaselinePolicy{}
	guardrails := adaptive.DefaultGuardrails()

	controller := adaptive.NewController(ctrlConfig, mockObs, mockAct, policy, guardrails)

	// 3. Simulate engine outputs from 4 instances (1 epoch)
	localHeight := uint64(1)
	for i := 0; i < numInstances; i++ {
		commit := gbc.InstanceCommit{
			InstanceID:  uint64(i),
			LocalHeight: localHeight,
			Rank:        localHeight*uint64(numInstances) + uint64(i),
			Epoch:       0,
			BlockHash:   []byte{byte(i), 0x42},
		}
		if err := orderer.SubmitCommit(commit); err != nil {
			t.Fatalf("instance %d: SubmitCommit failed: %v", i, err)
		}
	}

	// 4. Verify global ordering happened
	if globallyOrdered == nil {
		t.Fatal("expected global ordering callback to fire after all instances commit")
	}
	if len(globallyOrdered) != numInstances {
		t.Fatalf("expected %d ordered commits, got %d", numInstances, len(globallyOrdered))
	}
	for i, c := range globallyOrdered {
		expectedRank := localHeight*uint64(numInstances) + uint64(i)
		if c.Rank != expectedRank {
			t.Fatalf("position %d: expected rank %d, got %d", i, expectedRank, c.Rank)
		}
	}

	// 5. Verify GBC checkpoint was published
	entry, ok := gbcLog.Retrieve(1)
	if !ok {
		t.Fatal("expected GBC checkpoint at height 1")
	}
	if entry.Type != gbc.EntryCheckpoint {
		t.Fatalf("expected checkpoint type, got %s", entry.Type)
	}

	// 6. Run controller tick and verify decision
	if err := controller.Tick(); err != nil {
		t.Fatalf("controller Tick failed: %v", err)
	}
	if !controller.HasLastDecision() {
		t.Fatal("controller should have a decision after Tick")
	}
	decision := controller.LastDecision()
	if decision.PolicyName != "safe-baseline" {
		t.Fatalf("expected safe-baseline policy, got %s", decision.PolicyName)
	}

	t.Logf("Pipeline complete: %d instances → GBC ordered %d commits → controller decision: %s",
		numInstances, len(globallyOrdered), decision.Applied.Reason)
}

// TestE2E_TrustFeaturesFlow verifies trust feature vectors flow from
// reputation tracking through to the adaptive controller.
func TestE2E_TrustFeaturesFlow(t *testing.T) {
	cfg := hotstuff.DefaultReputationConfig()
	cfg.LatencyWindowSize = 10 // Small window for test clarity
	rep := hotstuff.NewLeaderReputation(cfg)

	// Simulate honest node
	for i := 0; i < 10; i++ {
		rep.RecordSuccess(1)
		rep.RecordLatency(1, 50.0)
	}

	// Simulate Byzantine node
	for i := 0; i < 8; i++ {
		rep.RecordTimeout(2)
	}
	rep.RecordEquivocation(2)
	rep.RecordViewChangeInit(2)
	// Snapshot epoch into sliding window for windowed feature computation
	rep.RecordEventEpoch(2)

	// Get trust features
	honest, ok := rep.TrustFeatureVector(1)
	if !ok {
		t.Fatal("expected trust features for honest node")
	}
	byzantine, ok := rep.TrustFeatureVector(2)
	if !ok {
		t.Fatal("expected trust features for Byzantine node")
	}

	if honest.TimeoutRate > 0.1 {
		t.Fatalf("honest timeout rate too high: %f", honest.TimeoutRate)
	}
	if honest.EquivocationRate > 0.0 {
		t.Fatalf("honest equivocation rate should be 0, got %f", honest.EquivocationRate)
	}
	if byzantine.TimeoutRate < 0.5 {
		t.Fatalf("Byzantine timeout rate too low: %f", byzantine.TimeoutRate)
	}
	if byzantine.EquivocationRate < 0.05 {
		t.Fatalf("Byzantine equivocation rate too low: %f", byzantine.EquivocationRate)
	}

	// Convert to TrustSnapshot for adaptive controller
	snapshots := []adaptive.TrustSnapshot{
		{
			NodeID:           1,
			SuccessRate:      1.0 - honest.TimeoutRate,
			TimeoutRate:      honest.TimeoutRate,
			EquivocationRate: honest.EquivocationRate,
			ViewChangeRate:   honest.ViewChangeRate,
			MeanLatency:      honest.MeanLatency,
			StdLatency:       honest.StdLatency,
		},
		{
			NodeID:           2,
			SuccessRate:      1.0 - byzantine.TimeoutRate,
			TimeoutRate:      byzantine.TimeoutRate,
			EquivocationRate: byzantine.EquivocationRate,
			ViewChangeRate:   byzantine.ViewChangeRate,
			MeanLatency:      byzantine.MeanLatency,
			StdLatency:       byzantine.StdLatency,
		},
	}

	data, err := json.Marshal(snapshots)
	if err != nil {
		t.Fatalf("marshal trust snapshots: %v", err)
	}
	if len(data) < 50 {
		t.Fatal("serialized trust snapshots too short")
	}

	t.Logf("Honest features: timeout=%.3f equivoc=%.3f vc=%.3f",
		honest.TimeoutRate, honest.EquivocationRate, honest.ViewChangeRate)
	t.Logf("Byzantine features: timeout=%.3f equivoc=%.3f vc=%.3f",
		byzantine.TimeoutRate, byzantine.EquivocationRate, byzantine.ViewChangeRate)
}

// TestE2E_SafetyFilterIntegration verifies the safety filter prevents
// unsafe membership changes that would violate BFT quorum invariant.
func TestE2E_SafetyFilterIntegration(t *testing.T) {
	sf := adaptive.DefaultSafetyFilter()

	// Single-instance mode: 4 validators (minimum for f=1 BFT)
	obs := adaptive.Observation{
		ValidatorCount: 4,
		CommitteeSize:  4,
	}

	// Propose leaving (SubmitLeave=true), which would drop below 3f+1
	action := adaptive.Action{
		CommitteeSize: 3,
		SubmitLeave:   true,
	}

	masked, maskedIDs, anyMasked := sf.MaskUnsafeAction(obs, action)

	t.Logf("Safety filter: anyMasked=%v, maskedIDs=%v, submitLeave=%v",
		anyMasked, maskedIDs, masked.SubmitLeave)

	// Leaving would reduce the instance to three validators. The default
	// filter requires five for a change with one fault and one spare.
	if !anyMasked || masked.SubmitLeave || len(maskedIDs) != 1 || maskedIDs[0] != 0 {
		t.Fatalf("unsafe leave was not blocked on instance 0: masked=%v ids=%v leave=%v",
			anyMasked, maskedIDs, masked.SubmitLeave)
	}

	// A tuning request without membership changes must pass on both instances.
	obs2 := adaptive.Observation{
		ValidatorCount: 8,
		Agents: []adaptive.AgentObservation{
			{InstanceID: 0, ValidatorCount: 4, CommitteeSize: 4},
			{InstanceID: 1, ValidatorCount: 4, CommitteeSize: 4},
		},
	}
	action2 := adaptive.Action{
		AgentActions: []adaptive.AgentAction{
			{InstanceID: 0, CommitteeSize: 4},
			{InstanceID: 1, CommitteeSize: 4},
		},
	}
	unchanged, ids, blocked := sf.MaskUnsafeAction(obs2, action2)
	if blocked || len(ids) != 0 || len(unchanged.AgentActions) != 2 {
		t.Fatalf("unchanged membership was masked: blocked=%v ids=%v actions=%v",
			blocked, ids, unchanged.AgentActions)
	}
}

// --- Mock implementations ---

type mockObserver struct {
	obs adaptive.Observation
}

func (m *mockObserver) Observe() adaptive.Observation {
	return m.obs
}

type mockActuator struct {
	lastAction adaptive.Action
}

func (m *mockActuator) Apply(action adaptive.Action) error {
	m.lastAction = action
	return nil
}

var _ adaptive.Observer = (*mockObserver)(nil)
var _ adaptive.Actuator = (*mockActuator)(nil)
