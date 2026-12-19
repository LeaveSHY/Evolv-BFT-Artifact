package main

import (
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"sync"

	"evolvbft/evolvbft/adaptive"
	"evolvbft/evolvbft/consensus/hotstuff"
	"evolvbft/evolvbft/consensus/mempool"
)

// Explicit isolated assembly only; newAdaptiveController does not enable this.
// Capacity is a fixed test-contract reservation in proposal slots, NOT an
// inferred hardware capacity or a production certified resource envelope.
type isolatedAdaptiveContractV1 struct {
	Binding            adaptive.EffectBindingV1
	Capacity, Reserved uint64
	MaximumBatch       int64
}

type isolatedAdaptiveEffectsV1 struct {
	mu        sync.Mutex
	runtime   *evolvbftAdaptiveRuntime
	contract  isolatedAdaptiveContractV1
	notBefore uint64
}

func assembleIsolatedAdaptiveEffectsV1(r *evolvbftAdaptiveRuntime, dir string, contract isolatedAdaptiveContractV1, feedback adaptive.FeedbackContractV1, fresh bool) (*adaptive.EffectsV1, *isolatedAdaptiveEffectsV1, error) {
	if r == nil || contract.Binding.History == "" || contract.Capacity == 0 || contract.MaximumBatch <= 0 {
		return nil, nil, adaptive.ErrEffectConflictV1
	}
	backend := &isolatedAdaptiveEffectsV1{runtime: r, contract: contract}
	s, err := adaptive.OpenIsolatedEffectsV1(dir, contract.Binding.History, backend, fresh)
	if err != nil {
		return nil, nil, err
	}
	if err = s.BindContractV1("runtime", contract); err == nil {
		err = s.BindContractV1("feedback", feedback)
	}
	if err != nil {
		_ = s.Close()
		return nil, nil, err
	}
	return s, backend, nil
}

func (b *isolatedAdaptiveEffectsV1) lanes() ([]*hotstuff.Engine, adaptive.ServiceBudgetV1, error) {
	lanes := append([]*hotstuff.Engine(nil), b.runtime.engines...)
	for _, e := range lanes {
		if e == nil {
			return nil, adaptive.ServiceBudgetV1{}, adaptive.ErrEffectUnsupportedV1
		}
	}
	sort.Slice(lanes, func(i, j int) bool { return lanes[i].GetInstanceID() < lanes[j].GetInstanceID() })
	budget := adaptive.ServiceBudgetV1{Binding: b.contract.Binding.Config, Capacity: []uint64{b.contract.Capacity}, Reserved: []uint64{b.contract.Reserved}}
	for i, e := range lanes {
		if e.GetInstanceID() != uint64(i) || e.GetCurrentValidatorSet().Epoch != b.contract.Binding.Epoch {
			return nil, budget, adaptive.ErrEffectConflictV1
		}
		v := e.GetMempoolAdaptiveTuning().MaxBatchTxs
		if v <= 0 {
			return nil, budget, adaptive.ErrEffectUnsupportedV1
		}
		budget.Lanes = append(budget.Lanes, []uint64{uint64(v)})
	}
	if err := adaptive.ValidateServicePrefixesV1(budget, b.contract.Binding.Config, nil); err != nil {
		return nil, budget, err
	}
	return lanes, budget, nil
}

func (b *isolatedAdaptiveEffectsV1) PlanEffectsV1(action adaptive.Action) (adaptive.EffectPlanV1, error) {
	installCommittedValidatorSetMu.Lock()
	defer installCommittedValidatorSetMu.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	lanes, budget, err := b.lanes()
	if err != nil {
		return adaptive.EffectPlanV1{}, err
	}
	plan := adaptive.EffectPlanV1{Binding: b.contract.Binding, NotBefore: b.notBefore, Budget: budget}
	if action.SubmitJoin || action.SubmitLeave || action.HydraDiscoveryTarget != 0 {
		return plan, adaptive.ErrEffectUnsupportedV1
	}
	items := action.AgentActions
	if len(items) == 0 {
		for _, e := range lanes {
			items = append(items, adaptive.AgentAction{InstanceID: e.GetInstanceID(), CommitteeSize: action.CommitteeSize, PacemakerTimeoutMs: action.PacemakerTimeoutMs, MempoolMaxBatchTxs: action.MempoolMaxBatchTxs, MempoolProposalIntervalMs: action.MempoolProposalIntervalMs})
		}
	}
	seen := make(map[uint64]bool)
	for _, a := range items {
		if a.InstanceID >= uint64(len(lanes)) || seen[a.InstanceID] {
			return plan, adaptive.ErrEffectConflictV1
		}
		seen[a.InstanceID] = true
		e := lanes[a.InstanceID]
		mp := e.GetMempoolAdaptiveTuning()
		if a.CommitteeSize != 0 || a.RotateLeader || len(a.Reconfig) != 0 || len(a.ReconfigAdmitNodeIDs) != 0 || len(a.ReconfigEvictNodeIDs) != 0 || len(a.ParamVector) != 0 ||
			(a.PacemakerTimeoutMs != 0 && int64(a.PacemakerTimeoutMs) != e.GetAdaptiveTuning().TimeoutMs) ||
			(a.MempoolProposalIntervalMs != 0 && int64(a.MempoolProposalIntervalMs) != mp.ProposalInterval.Milliseconds()) {
			return plan, adaptive.ErrEffectUnsupportedV1
		}
		if a.MempoolMaxBatchTxs < 0 || int64(a.MempoolMaxBatchTxs) > b.contract.MaximumBatch {
			return plan, adaptive.ErrEffectConflictV1
		}
		if a.MempoolMaxBatchTxs > 0 && a.MempoolMaxBatchTxs != mp.MaxBatchTxs {
			plan.Effects = append(plan.Effects, adaptive.EffectV1{Lane: a.InstanceID, Kind: "proposal-cap", Before: int64(mp.MaxBatchTxs), After: int64(a.MempoolMaxBatchTxs)})
			plan.Edits = append(plan.Edits, adaptive.ServiceEditV1{Lane: int(a.InstanceID), Demand: []uint64{uint64(a.MempoolMaxBatchTxs)}})
		}
	}
	if err := adaptive.ValidateServicePrefixesV1(budget, plan.Binding.Config, plan.Edits); err != nil {
		return plan, err
	}
	return plan, nil
}

func (b *isolatedAdaptiveEffectsV1) ExecuteEffectV1(plan adaptive.EffectPlanV1, index int, id string) (adaptive.EffectReceiptV1, error) {
	installCommittedValidatorSetMu.Lock()
	defer installCommittedValidatorSetMu.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	reject := func() (adaptive.EffectReceiptV1, error) {
		return adaptive.EffectReceiptV1{}, adaptive.ErrEffectRejectedV1
	}
	if plan.Binding != b.contract.Binding || index < 0 || index >= len(plan.Effects) || len(plan.Edits) != len(plan.Effects) {
		return reject()
	}
	lanes, current, err := b.lanes()
	if err != nil {
		return reject()
	}
	if adaptive.ValidateServicePrefixesV1(plan.Budget, plan.Binding.Config, plan.Edits) != nil {
		return reject()
	}
	// Bind every effect to the checked edit and reconstruct its exact prefix.
	expected := plan.Budget
	encoded, _ := json.Marshal(expected)
	_ = json.Unmarshal(encoded, &expected)
	for i, e := range plan.Effects {
		if e.Lane >= uint64(len(lanes)) || e.Kind != "proposal-cap" || e.After <= 0 || e.After > b.contract.MaximumBatch || e.Before != int64(plan.Budget.Lanes[e.Lane][0]) ||
			plan.Edits[i].Lane != int(e.Lane) || !reflect.DeepEqual(plan.Edits[i].Demand, []uint64{uint64(e.After)}) {
			return reject()
		}
		if i < index {
			expected.Lanes[e.Lane] = []uint64{uint64(e.After)}
		}
	}
	if !reflect.DeepEqual(expected, current) {
		return reject()
	}
	e := plan.Effects[index]
	lanes[e.Lane].SetMempoolAdaptiveTuning(mempool.AdaptiveTuning{MaxBatchTxs: int(e.After)})
	if lanes[e.Lane].GetMempoolAdaptiveTuning().MaxBatchTxs != int(e.After) {
		return adaptive.EffectReceiptV1{}, adaptive.ErrEffectUncertainV1
	}
	return adaptive.EffectReceiptV1{Identity: id, Binding: plan.Binding, Effect: e, Result: "proposal-cap-set"}, nil
}

func (b *isolatedAdaptiveEffectsV1) RecoverEffectV1(plan adaptive.EffectPlanV1, index int, id string) (adaptive.EffectReceiptV1, error) {
	// Engine setters do not have an original-effect receipt query. Equal current
	// values are not evidence that this identity caused them. Keep this window
	// fenced instead of blindly reapplying or manufacturing a completion.
	return adaptive.EffectReceiptV1{}, errors.Join(adaptive.ErrEffectUncertainV1, adaptive.ErrEffectUnsupportedV1)
}
