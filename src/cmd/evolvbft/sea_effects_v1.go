package main

import (
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"sync"

	"evolvbft/evolvbft/consensus/mempool"
	"evolvbft/evolvbft/consensus/mpa"
	"evolvbft/evolvbft/sea"
)

// isolatedSEAContractV1 reserves a fixed number of proposal slots for tests.
// The node controller uses its configured runtime limits.
type isolatedSEAContractV1 struct {
	Binding            sea.EffectBindingV1
	Capacity, Reserved uint64
	MaximumBatch       int64
}

type isolatedSEAEffectsV1 struct {
	mu        sync.Mutex
	runtime   *seaRuntime
	contract  isolatedSEAContractV1
	notBefore uint64
}

func assembleIsolatedSEAEffectsV1(r *seaRuntime, dir string, contract isolatedSEAContractV1, feedback sea.FeedbackContractV1, fresh bool) (*sea.EffectsV1, *isolatedSEAEffectsV1, error) {
	if r == nil || contract.Binding.History == "" || contract.Capacity == 0 || contract.MaximumBatch <= 0 {
		return nil, nil, sea.ErrEffectConflictV1
	}
	backend := &isolatedSEAEffectsV1{runtime: r, contract: contract}
	s, err := sea.OpenIsolatedEffectsV1(dir, contract.Binding.History, backend, fresh)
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

func (b *isolatedSEAEffectsV1) lanes() ([]*mpa.Engine, sea.ServiceBudgetV1, error) {
	lanes := append([]*mpa.Engine(nil), b.runtime.engines...)
	for _, e := range lanes {
		if e == nil {
			return nil, sea.ServiceBudgetV1{}, sea.ErrEffectUnsupportedV1
		}
	}
	sort.Slice(lanes, func(i, j int) bool { return lanes[i].GetInstanceID() < lanes[j].GetInstanceID() })
	budget := sea.ServiceBudgetV1{Binding: b.contract.Binding.Config, Capacity: []uint64{b.contract.Capacity}, Reserved: []uint64{b.contract.Reserved}}
	for i, e := range lanes {
		if e.GetInstanceID() != uint64(i) || e.GetCurrentValidatorSet().Epoch != b.contract.Binding.Epoch {
			return nil, budget, sea.ErrEffectConflictV1
		}
		v := e.GetMempoolAdaptiveTuning().MaxBatchTxs
		if v <= 0 {
			return nil, budget, sea.ErrEffectUnsupportedV1
		}
		budget.Lanes = append(budget.Lanes, []uint64{uint64(v)})
	}
	if err := sea.ValidateServicePrefixesV1(budget, b.contract.Binding.Config, nil); err != nil {
		return nil, budget, err
	}
	return lanes, budget, nil
}

func (b *isolatedSEAEffectsV1) PlanEffectsV1(action sea.Action) (sea.EffectPlanV1, error) {
	installCommittedValidatorSetMu.Lock()
	defer installCommittedValidatorSetMu.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	lanes, budget, err := b.lanes()
	if err != nil {
		return sea.EffectPlanV1{}, err
	}
	plan := sea.EffectPlanV1{Binding: b.contract.Binding, NotBefore: b.notBefore, Budget: budget}
	if action.SubmitJoin || action.SubmitLeave || action.HydraDiscoveryTarget != 0 {
		return plan, sea.ErrEffectUnsupportedV1
	}
	items := action.AgentActions
	if len(items) == 0 {
		for _, e := range lanes {
			items = append(items, sea.AgentAction{InstanceID: e.GetInstanceID(), CommitteeSize: action.CommitteeSize, PacemakerTimeoutMs: action.PacemakerTimeoutMs, MempoolMaxBatchTxs: action.MempoolMaxBatchTxs, MempoolProposalIntervalMs: action.MempoolProposalIntervalMs})
		}
	}
	seen := make(map[uint64]bool)
	for _, a := range items {
		if a.InstanceID >= uint64(len(lanes)) || seen[a.InstanceID] {
			return plan, sea.ErrEffectConflictV1
		}
		seen[a.InstanceID] = true
		e := lanes[a.InstanceID]
		mp := e.GetMempoolAdaptiveTuning()
		if a.CommitteeSize != 0 || a.RotateLeader || len(a.Reconfig) != 0 || len(a.ReconfigAdmitNodeIDs) != 0 || len(a.ReconfigEvictNodeIDs) != 0 || len(a.ParamVector) != 0 ||
			(a.PacemakerTimeoutMs != 0 && int64(a.PacemakerTimeoutMs) != e.GetAdaptiveTuning().TimeoutMs) ||
			(a.MempoolProposalIntervalMs != 0 && int64(a.MempoolProposalIntervalMs) != mp.ProposalInterval.Milliseconds()) {
			return plan, sea.ErrEffectUnsupportedV1
		}
		if a.MempoolMaxBatchTxs < 0 || int64(a.MempoolMaxBatchTxs) > b.contract.MaximumBatch {
			return plan, sea.ErrEffectConflictV1
		}
		if a.MempoolMaxBatchTxs > 0 && a.MempoolMaxBatchTxs != mp.MaxBatchTxs {
			plan.Effects = append(plan.Effects, sea.EffectV1{Lane: a.InstanceID, Kind: "proposal-cap", Before: int64(mp.MaxBatchTxs), After: int64(a.MempoolMaxBatchTxs)})
			plan.Edits = append(plan.Edits, sea.ServiceEditV1{Lane: int(a.InstanceID), Demand: []uint64{uint64(a.MempoolMaxBatchTxs)}})
		}
	}
	if err := sea.ValidateServicePrefixesV1(budget, plan.Binding.Config, plan.Edits); err != nil {
		return plan, err
	}
	return plan, nil
}

func (b *isolatedSEAEffectsV1) ExecuteEffectV1(plan sea.EffectPlanV1, index int, id string) (sea.EffectReceiptV1, error) {
	installCommittedValidatorSetMu.Lock()
	defer installCommittedValidatorSetMu.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	reject := func() (sea.EffectReceiptV1, error) {
		return sea.EffectReceiptV1{}, sea.ErrEffectRejectedV1
	}
	if plan.Binding != b.contract.Binding || index < 0 || index >= len(plan.Effects) || len(plan.Edits) != len(plan.Effects) {
		return reject()
	}
	lanes, current, err := b.lanes()
	if err != nil {
		return reject()
	}
	if sea.ValidateServicePrefixesV1(plan.Budget, plan.Binding.Config, plan.Edits) != nil {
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
		return sea.EffectReceiptV1{}, sea.ErrEffectUncertainV1
	}
	return sea.EffectReceiptV1{Identity: id, Binding: plan.Binding, Effect: e, Result: "proposal-cap-set"}, nil
}

func (b *isolatedSEAEffectsV1) RecoverEffectV1(plan sea.EffectPlanV1, index int, id string) (sea.EffectReceiptV1, error) {
	// Engine setters do not have an original-effect receipt query. Equal current
	// values are not evidence that this identity caused them. Keep this window
	// fenced instead of blindly reapplying or manufacturing a completion.
	return sea.EffectReceiptV1{}, errors.Join(sea.ErrEffectUncertainV1, sea.ErrEffectUnsupportedV1)
}
