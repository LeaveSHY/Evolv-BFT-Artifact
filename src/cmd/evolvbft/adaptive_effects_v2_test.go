package main

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/adaptive"
	"evolvbft/evolvbft/consensus/hotstuff"
	"evolvbft/evolvbft/hydra"
	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

func runtimeFixtureV2(t *testing.T) (*evolvbftAdaptiveRuntime, isolatedAdaptiveContractV2, originalMemberSourceV2) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{27}, 32))
	pub := key.Public().(ed25519.PublicKey)
	validators := map[uint64]*types.Validator{}
	for i := uint64(0); i < 4; i++ {
		k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(27 + i)}, 32))
		validators[i] = &types.Validator{ID: i, PublicKey: k.Public().(ed25519.PublicKey), Power: 1, IsActive: true}
	}
	r := &evolvbftAdaptiveRuntime{nodeID: 0}
	c := isolatedAdaptiveContractV2{Binding: adaptive.EffectBindingV1{History: "v2-fresh", Config: 1, Epoch: 1, Policy: 1}, Capacity: []uint64{10, 250, 10}, Reserved: []uint64{0, 0, 0}}
	for lane := uint64(0); lane < 2; lane++ {
		cap := 6
		if lane == 1 {
			cap = 4
		}
		opts := hotstuff.DefaultEngineOptions()
		opts.Mempool.MaxBatchTxs = cap
		e := hotstuff.NewEngineWithInstanceAndOptions(0, &types.Keypair{PublicKey: pub, PrivateKey: key}, types.NewValidatorSet(1, validators), nil, storage.NewStorageManager(0), lane, 2, "isolated-feedback-v2", nil, opts)
		r.engines = append(r.engines, e)
		c.Parameters = append(c.Parameters, hotstuff.ParameterContractV2{Context: hotstuff.ParameterContextV2{History: c.Binding.History, Config: 1, Epoch: 1, Policy: 1, Lane: lane}, Initial: e.ParameterValuesV2(), MaximumBatch: 8, MinimumTimeoutMs: 100, MinimumIntervalMs: 20})
	}
	initial := &hydra.Configuration{ID: 1, Validators: validators, QuorumSize: 3}
	r.hydraMgr = &hydra.HydraManager{TempConfigManager: hydra.NewTemporaryConfigurationManager(initial)}
	c.Queue = hydra.MemberQueueContractV2{History: c.Binding.History, Config: 1, Policy: 1, Initial: initial, Limit: 4, Submitters: map[uint64]ed25519.PublicKey{0: pub}, Candidates: map[uint64]*hydra.Validator{8: {ID: 8, PublicKey: pub, Power: 1, IsActive: true}}}
	source := func(plan string, target uint64, join bool) (hydra.MemberQueueOperationV2, error) {
		req := &hydra.MemberRequest{Type: hydra.RequestLeave, ID: target}
		if join {
			req = &hydra.MemberRequest{Type: hydra.RequestJoin, ID: target, PublicKey: bytes.Clone(pub), Power: 1}
		}
		op := hydra.MemberQueueOperationV2{History: c.Binding.History, Config: 1, Policy: 1, Submitter: 0, ActionPlan: plan, Request: req}
		op.Signature = ed25519.Sign(key, hydra.MemberQueueSigningBytesV2(op))
		return op, nil
	}
	return r, c, source
}
func allActionV2() adaptive.Action {
	return adaptive.Action{AgentActions: []adaptive.AgentAction{
		{InstanceID: 0, MempoolMaxBatchTxs: 4, PacemakerTimeoutMs: 700, MempoolProposalIntervalMs: 75, ReconfigAdmitNodeIDs: []uint64{8}, ReconfigEvictNodeIDs: []uint64{1}},
		{InstanceID: 1, MempoolMaxBatchTxs: 6, PacemakerTimeoutMs: 600, MempoolProposalIntervalMs: 60},
	}}
}
func TestIsolatedEffectsV2AllParametersQueueAndRestart(t *testing.T) {
	r, c, source := runtimeFixtureV2(t)
	live := c.Binding
	dir := filepath.Join(t.TempDir(), "v2")
	feedback := adaptive.FeedbackContractV1{History: c.Binding.History, Work: 1}
	s, b, err := assembleIsolatedAdaptiveEffectsV2(r, dir, c, feedback, func() adaptive.EffectBindingV1 { return live }, source, true)
	if err != nil {
		t.Fatal(err)
	}
	a := allActionV2()
	result, err := s.Submit(adaptive.Observation{}, a, a)
	if err != nil || result.Status != "Applied" || len(result.Receipts) != 8 {
		t.Fatal(result, err)
	}
	if r.engines[0].ParameterValuesV2() != (hotstuff.ParameterValuesV2{Batch: 4, TimeoutMs: 700, IntervalMs: 75}) || r.engines[1].ParameterValuesV2() != (hotstuff.ParameterValuesV2{Batch: 6, TimeoutMs: 600, IntervalMs: 60}) {
		t.Fatal("actual parameters differ")
	}
	if len(r.hydraMgr.TempConfigManager.GetPendingJoins()) != 1 || len(r.hydraMgr.TempConfigManager.GetPendingLeaves()) != 1 {
		t.Fatal("actual enqueue missing")
	}
	sample, err := s.Account(adaptive.FeedbackEvidenceV1{})
	if err != nil || sample == nil || sample.Reward != 0 || sample.Version != adaptive.EffectsVersionV2 {
		t.Fatal("enqueue minted reward", sample, err)
	}
	if err = s.Deliver(s.Inbox()); err != nil {
		t.Fatal(err)
	}
	if err = s.Deliver(s.Inbox()); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	_ = b.Close()
	r, c, source = runtimeFixtureV2(t)
	s, b, err = assembleIsolatedAdaptiveEffectsV2(r, dir, c, feedback, func() adaptive.EffectBindingV1 { return live }, source, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	defer b.Close()
	results, err := s.AdvanceEpoch(2)
	if err != nil || len(results) != 1 || results[0].Status != "Applied" {
		t.Fatal(results, err)
	}
	if sample, err = s.Account(adaptive.FeedbackEvidenceV1{}); err != nil || sample != nil {
		t.Fatal("duplicate feedback", sample, err)
	}
	if len(r.hydraMgr.TempConfigManager.GetPendingJoins()) != 1 || r.engines[1].ParameterValuesV2().Batch != 6 {
		t.Fatal("component restart lost effects")
	}
}
func TestIsolatedEffectsV2DelayedStaleAndIllegalPrefix(t *testing.T) {
	for _, stale := range []bool{false, true} {
		t.Run(map[bool]string{false: "legal", true: "stale"}[stale], func(t *testing.T) {
			r, c, source := runtimeFixtureV2(t)
			live := c.Binding
			dir := filepath.Join(t.TempDir(), "effects")
			fb := adaptive.FeedbackContractV1{History: c.Binding.History}
			s, b, err := assembleIsolatedAdaptiveEffectsV2(r, dir, c, fb, func() adaptive.EffectBindingV1 { return live }, source, true)
			if err != nil {
				t.Fatal(err)
			}
			bad := allActionV2()
			bad.AgentActions[0], bad.AgentActions[1] = bad.AgentActions[1], bad.AgentActions[0]
			if _, err := b.PlanEffectsV1(bad); err == nil {
				t.Fatal("illegal increase-first prefix")
			}
			b.notBefore = 2
			a := allActionV2()
			result, err := s.Submit(adaptive.Observation{}, a, a)
			if err != nil || !result.Pending {
				t.Fatal(result, err)
			}
			if _, err := s.Submit(adaptive.Observation{}, a, a); !errors.Is(err, adaptive.ErrEffectPendingV2) {
				t.Fatal("overtook delayed action", err)
			}
			_ = s.Close()
			_ = b.Close()
			r, c, source = runtimeFixtureV2(t)
			s, b, err = assembleIsolatedAdaptiveEffectsV2(r, dir, c, fb, func() adaptive.EffectBindingV1 { return live }, source, false)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			defer b.Close()
			if stale {
				live.Policy++
			}
			results, err := s.AdvanceEpoch(2)
			if err != nil {
				t.Fatal(err)
			}
			want := "Applied"
			if stale {
				want = "NotApplied"
			}
			if results[0].Status != want {
				t.Fatal(results)
			}
			if stale && r.engines[0].ParameterValuesV2() != c.Parameters[0].Initial {
				t.Fatal("stale plan changed parameters")
			}
		})
	}
}
func TestIsolatedEffectsV2PartialLostReturnRecovery(t *testing.T) {
	for _, at := range []int{1, 6} {
		t.Run(fmtIndexV2(at), func(t *testing.T) {
			r, c, source := runtimeFixtureV2(t)
			dir := filepath.Join(t.TempDir(), "effects")
			fb := adaptive.FeedbackContractV1{History: c.Binding.History}
			s, b, err := assembleIsolatedAdaptiveEffectsV2(r, dir, c, fb, func() adaptive.EffectBindingV1 { return c.Binding }, source, true)
			if err != nil {
				t.Fatal(err)
			}
			b.afterBoundary = func(index int) error {
				if index == at {
					return errors.New("lost return")
				}
				return nil
			}
			a := allActionV2()
			result, err := s.Submit(adaptive.Observation{}, a, a)
			if err == nil || !result.Uncertain || result.Status != "Partial" || len(result.Receipts) != at {
				t.Fatal(result, err)
			}
			_ = s.Close()
			_ = b.Close()
			r, c, source = runtimeFixtureV2(t)
			s, b, err = assembleIsolatedAdaptiveEffectsV2(r, dir, c, fb, func() adaptive.EffectBindingV1 { return c.Binding }, source, false)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			defer b.Close()
			results, err := s.AdvanceEpoch(1)
			if err != nil || results[0].Status != "Applied" || len(results[0].Receipts) != 8 {
				t.Fatal(results, err)
			}
			if len(r.hydraMgr.TempConfigManager.GetPendingJoins()) != 1 {
				t.Fatal("replayed queue twice")
			}
		})
	}
}
func fmtIndexV2(i int) string {
	if i == 1 {
		return "parameter"
	}
	return "queue"
}
