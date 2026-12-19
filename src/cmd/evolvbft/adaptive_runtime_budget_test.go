package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"sync"
	"testing"

	"evolvbft/evolvbft/adaptive"
	"evolvbft/evolvbft/membership"
	"evolvbft/evolvbft/types"
)

func runtimeTestDeploymentLedger(t *testing.T, members []uint64, budgetValue int) adaptive.DeploymentFaultLedger {
	t.Helper()
	seed := sha256.Sum256([]byte("runtime-budget-authority"))
	privateKey := ed25519.NewKeyFromSeed(seed[:])
	digest := sha256.Sum256([]byte("runtime-budget-certificate"))
	authority := adaptive.DeploymentFaultAuthority{
		DeploymentVersion: 1,
		ConfigVersion:     1,
		IssuerKeyID:       "runtime-budget-authority",
		CanonicalDigest:   append([]byte(nil), digest[:]...),
		PublicKeys: map[string]ed25519.PublicKey{
			"runtime-budget-authority": append(ed25519.PublicKey(nil), privateKey.Public().(ed25519.PublicKey)...),
		},
	}
	ledger, err := adaptive.NewDeploymentFaultLedger([]adaptive.PipelineIdentityRecord{{
		InstanceID: 0,
		Members:    append([]uint64(nil), members...),
		Budget:     adaptive.CertifiedFaultBudget{Value: budgetValue, Version: 1},
	}}, budgetValue, []uint64{101, 102, 103, 104}, 1, 0, authority)
	if err != nil {
		t.Fatalf("construct runtime deployment ledger: %v", err)
	}
	return ledger
}

func validatorsForIDs(ids []uint64) map[uint64]*types.Validator {
	validators := make(map[uint64]*types.Validator, len(ids))
	for _, id := range ids {
		validators[id] = &types.Validator{ID: id, Power: 1, IsActive: true}
	}
	return validators
}

func TestAdaptiveRuntimeCertifiedBudgetComesOnlyFromVerifiedLedger(t *testing.T) {
	members := []uint64{1, 2, 3, 4, 5, 6, 7}
	valSet := types.NewValidatorSet(1, validatorsForIDs(members))

	withoutLedger := &evolvbftAdaptiveRuntime{}
	if _, ok := withoutLedger.certifiedBudgetFor(0, valSet); ok {
		t.Fatal("runtime must not derive an authority-bearing budget from validator count")
	}

	ledger := runtimeTestDeploymentLedger(t, members, 1)
	runtime := &evolvbftAdaptiveRuntime{deploymentLedger: &ledger}
	budget, ok := runtime.certifiedBudgetFor(0, valSet)
	if !ok || budget.Value != 1 || budget.Version != 1 {
		t.Fatalf("runtime did not expose the verified ledger budget: ok=%v budget=%+v", ok, budget)
	}

	wrongMembers := types.NewValidatorSet(1, validatorsForIDs([]uint64{1, 2, 3, 4, 5, 6}))
	if _, ok := runtime.certifiedBudgetFor(0, wrongMembers); ok {
		t.Fatal("runtime must fail closed when engine membership differs from the signed ledger")
	}
}

func TestAdaptiveRuntimeBudgetAdvancesOnlyAfterLedgerFinalization(t *testing.T) {
	first := []uint64{1, 2, 3, 4, 5, 6, 7}
	second := []uint64{1, 2, 3, 4, 5, 6}
	ledger := runtimeTestDeploymentLedger(t, first, 1)
	runtime := &evolvbftAdaptiveRuntime{deploymentLedger: &ledger}

	nextBudget, err := ledger.NextPipelineBudget(0, 1, 2, second, nil)
	if err != nil {
		t.Fatalf("derive successor budget: %v", err)
	}
	if err := ledger.ValidateIdentityTransition(0, 1, 2, second, nextBudget, nil); err != nil {
		t.Fatalf("stage successor budget: %v", err)
	}
	if _, ok := runtime.certifiedBudgetFor(0, types.NewValidatorSet(2, validatorsForIDs(second))); ok {
		t.Fatal("staged pipeline budget must not be visible before atomic ledger finalization")
	}
	if err := ledger.FinalizeConfigTransition(1, 2); err != nil {
		t.Fatalf("finalize successor ledger: %v", err)
	}
	after, ok := runtime.certifiedBudgetFor(0, types.NewValidatorSet(2, validatorsForIDs(second)))
	if !ok || after.Value != 1 || after.Version != 2 {
		t.Fatalf("finalized ledger budget unavailable: ok=%v budget=%+v", ok, after)
	}
}

func TestAdaptiveRuntimeLedgerReadIsSerializedWithInstallation(t *testing.T) {
	first := []uint64{1, 2, 3, 4, 5, 6, 7}
	second := []uint64{1, 2, 3, 4, 5, 6}
	ledger := runtimeTestDeploymentLedger(t, first, 1)
	runtime := &evolvbftAdaptiveRuntime{deploymentLedger: &ledger}
	oldSet := types.NewValidatorSet(1, validatorsForIDs(first))
	newSet := types.NewValidatorSet(2, validatorsForIDs(second))
	manager := membership.NewMembershipManager(validatorsForIDs(first))
	transition := &types.EpochTransition{
		OldEpoch:   1,
		NewEpoch:   2,
		Removed:    []uint64{7},
		QuorumSize: newSet.QuorumSize,
		ConfigHash: append([]byte(nil), newSet.Hash()...),
	}

	var readers sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for i := 0; i < 200; i++ {
				_, _ = runtime.certifiedBudgetFor(0, oldSet)
			}
		}()
	}
	if err := installCommittedValidatorSet(newSet, []*types.EpochTransition{transition}, manager, nil, nil, "", nil, &ledger); err != nil {
		t.Fatalf("install successor while ledger readers are active: %v", err)
	}
	readers.Wait()
	budget, ok := runtime.certifiedBudgetFor(0, newSet)
	if !ok || budget.Value != 1 || budget.Version != 2 {
		t.Fatalf("concurrent install did not publish one certified successor: ok=%v budget=%+v", ok, budget)
	}
}
