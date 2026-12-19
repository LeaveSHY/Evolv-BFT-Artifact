package adaptive

import (
	"math"
	"strings"
	"testing"
)

func newEWReferenceForTest(t *testing.T, experts []ExponentialWeightsExpert) *ExponentialWeightsReference {
	t.Helper()
	reference, err := NewExponentialWeightsReference(experts, 0.5, 1.0, 7)
	if err != nil {
		t.Fatalf("NewExponentialWeightsReference: %v", err)
	}
	return reference
}

func TestExponentialWeightsReferenceRequiresCertifiedFixedCatalog(t *testing.T) {
	_, err := NewExponentialWeightsReference([]ExponentialWeightsExpert{{
		Name:   "uncertified",
		Action: Action{},
	}}, 0.5, 1.0, 1)
	if err == nil || !strings.Contains(err.Error(), "not certified safe") {
		t.Fatalf("expected uncertified catalog rejection, got %v", err)
	}
}

func TestExponentialWeightsReferenceFullInformationUpdate(t *testing.T) {
	reference := newEWReferenceForTest(t, []ExponentialWeightsExpert{
		{Name: "better", Action: Action{}, CertifiedSafe: true},
		{Name: "worse", Action: Action{}, CertifiedSafe: true},
	})
	for i := 0; i < 20; i++ {
		if err := reference.ObserveFullInformationLosses([]float64{0, 1}); err != nil {
			t.Fatalf("ObserveFullInformationLosses: %v", err)
		}
	}
	distribution := reference.Distribution()
	if distribution[0] <= 0.999 {
		t.Fatalf("expected mass on lower-loss expert, got %v", distribution)
	}
	if reference.Steps() != 20 {
		t.Fatalf("expected 20 complete loss vectors, got %d", reference.Steps())
	}
	bound, err := reference.PotentialBound(20)
	if err != nil {
		t.Fatalf("PotentialBound: %v", err)
	}
	expected := math.Log(2)/0.5 + 0.5*20/8.0
	if math.Abs(bound-expected) > 1e-12 {
		t.Fatalf("bound=%v, want %v", bound, expected)
	}
}

func TestExponentialWeightsReferenceUsesSharedCertifiedSafetyPath(t *testing.T) {
	unsafeCandidate := Action{AgentActions: []AgentAction{{
		InstanceID:           9,
		ReconfigEvictNodeIDs: []uint64{2, 3, 4},
	}}}
	reference := newEWReferenceForTest(t, []ExponentialWeightsExpert{{
		Name:          "catalog-entry",
		Action:        unsafeCandidate,
		CertifiedSafe: true, // catalog assertion is rechecked fail-closed below
	}})
	observer := staticObserver{observation: Observation{Agents: []AgentObservation{{
		InstanceID:             9,
		ValidatorCount:         7,
		CertifiedFaultBudget:   1,
		CertifiedBudgetVersion: 4,
		CertifiedBudgetSet:     true,
	}}}}
	actuator := &recordingActuator{}
	controller := NewController(Config{Enabled: true}, observer, actuator, reference, DefaultGuardrails())
	filter := DefaultCertifiedSafetyFilter()
	controller.SetSafetyFilter(&filter)
	if err := controller.Tick(); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	applied := actuator.Applied()
	if len(applied) != 1 {
		t.Fatalf("expected one actuator call, got %d", len(applied))
	}
	if got := applied[0].AgentActions[0].ReconfigEvictNodeIDs; len(got) != 0 {
		t.Fatalf("certified safety path failed to mask unsafe eviction: %v", got)
	}
	if controller.LastDecision().PolicyName != "ew-reference" {
		t.Fatalf("candidate did not originate from reference policy")
	}
}

func TestExponentialWeightsReferenceRejectsIncompleteLossVector(t *testing.T) {
	reference := newEWReferenceForTest(t, []ExponentialWeightsExpert{
		{Name: "a", CertifiedSafe: true},
		{Name: "b", CertifiedSafe: true},
	})
	if err := reference.ObserveFullInformationLosses([]float64{0.2}); err == nil {
		t.Fatal("expected incomplete full-information vector to fail")
	}
	if err := reference.ObserveFullInformationLosses([]float64{0.2, 1.1}); err == nil {
		t.Fatal("expected out-of-range loss to fail")
	}
}
