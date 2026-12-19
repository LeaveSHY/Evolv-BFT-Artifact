package main

import (
	"crypto/ed25519"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/adaptive"
	"evolvbft/evolvbft/consensus/hotstuff"
	"evolvbft/evolvbft/consensus/mempool"
	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

func realEffectRuntimeV1(t *testing.T) *evolvbftAdaptiveRuntime {
	t.Helper()
	validators := map[uint64]*types.Validator{}
	var private ed25519.PrivateKey
	for i := uint64(0); i < 4; i++ {
		pub, key, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		validators[i] = &types.Validator{ID: i, PublicKey: pub, Power: 1, IsActive: true}
		if i == 0 {
			private = key
		}
	}
	r := &evolvbftAdaptiveRuntime{nodeID: 0}
	for lane := uint64(0); lane < 2; lane++ {
		e := hotstuff.NewEngineWithInstanceAndOptions(0, &types.Keypair{PublicKey: private.Public().(ed25519.PublicKey), PrivateKey: private}, types.NewValidatorSet(1, validators), nil, storage.NewStorageManager(0), lane, 2, "isolated-effects", nil, hotstuff.DefaultEngineOptions())
		cap := 6
		if lane == 1 {
			cap = 4
		}
		e.SetMempoolAdaptiveTuning(mempool.AdaptiveTuning{MaxBatchTxs: cap})
		r.engines = append(r.engines, e)
	}
	return r
}
func isolatedEffectContractV1() isolatedAdaptiveContractV1 {
	return isolatedAdaptiveContractV1{Binding: adaptive.EffectBindingV1{History: "engine-test", Config: 1, Epoch: 1, Policy: 1}, Capacity: 10, MaximumBatch: 8}
}
func swapActionV1() adaptive.Action {
	return adaptive.Action{AgentActions: []adaptive.AgentAction{{InstanceID: 0, MempoolMaxBatchTxs: 4}, {InstanceID: 1, MempoolMaxBatchTxs: 6}}}
}

func TestIsolatedEffectsV1RealEngineAndLostReturn(t *testing.T) {
	r := realEffectRuntimeV1(t)
	dir := filepath.Join(t.TempDir(), "effects")
	contract := isolatedEffectContractV1()
	feedback := adaptive.FeedbackContractV1{History: contract.Binding.History, Work: 1}
	s, _, err := assembleIsolatedAdaptiveEffectsV1(r, dir, contract, feedback, true)
	if err != nil {
		t.Fatal(err)
	}
	result, err := s.Submit(adaptive.Observation{}, swapActionV1(), swapActionV1())
	if err != nil || result.Status != "Applied" {
		t.Fatal(result, err)
	}
	if r.engines[0].GetMempoolAdaptiveTuning().MaxBatchTxs != 4 || r.engines[1].GetMempoolAdaptiveTuning().MaxBatchTxs != 6 {
		t.Fatal("not actual engine effects")
	}
	_ = s.Close()
	s, _, err = assembleIsolatedAdaptiveEffectsV1(r, dir, contract, feedback, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	out, err := s.AdvanceEpoch(2)
	if err != nil || out[0].Status != "Applied" || out[0].Receipts[0] != result.Receipts[0] {
		t.Fatal(out, err)
	}
	if r.engines[0].GetAdaptiveTuning().CommitteeSize != 0 {
		t.Fatal("quorum changed")
	}
}

func TestIsolatedEffectsV1PrefixStalenessAndUnsupportedMembership(t *testing.T) {
	r := realEffectRuntimeV1(t)
	contract := isolatedEffectContractV1()
	b := &isolatedAdaptiveEffectsV1{runtime: r, contract: contract}
	a := swapActionV1()
	a.AgentActions[0], a.AgentActions[1] = a.AgentActions[1], a.AgentActions[0]
	if _, err := b.PlanEffectsV1(a); err == nil {
		t.Fatal("unsafe intermediate allocation accepted")
	}
	if _, err := b.PlanEffectsV1(adaptive.Action{SubmitJoin: true}); err == nil {
		t.Fatal("enqueue invented a recovery receipt")
	}
	plan, err := b.PlanEffectsV1(swapActionV1())
	if err != nil {
		t.Fatal(err)
	}
	b.contract.Binding.Policy++
	if _, err = b.ExecuteEffectV1(plan, 0, "original"); err != adaptive.ErrEffectRejectedV1 {
		t.Fatal("stale policy", err)
	}
	if r.engines[0].GetMempoolAdaptiveTuning().MaxBatchTxs != 6 {
		t.Fatal("stale effect changed engine")
	}
	if _, err = b.RecoverEffectV1(plan, 0, "original"); err == nil {
		t.Fatal("unrecorded effect manufactured")
	}
}

func TestIsolatedEffectsV1DefaultProductionOff(t *testing.T) {
	r := realEffectRuntimeV1(t)
	if _, ok := any(r).(adaptive.EffectRuntimeV1); ok {
		t.Fatal("legacy production runtime implicitly enabled")
	}
	// A fresh constructor, not an interface assertion on Apply, is mandatory.
	b := &isolatedAdaptiveEffectsV1{runtime: r, contract: isolatedEffectContractV1(), notBefore: 2}
	plan, err := b.PlanEffectsV1(swapActionV1())
	if err != nil || plan.NotBefore != 2 {
		t.Fatal(plan, err)
	}
}
