package main

// Explicit fresh-history assembly. Neither the production constructor nor the
// legacy Apply path calls it. Contract rates below are isolated reservations,
// not measured production capacities or a certified migration implementation.
import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"reflect"
	"sort"
	"sync"

	"evolvbft/evolvbft/adaptive"
	"evolvbft/evolvbft/consensus/hotstuff"
	"evolvbft/evolvbft/hydra"
)

type isolatedAdaptiveContractV2 struct {
	Binding    adaptive.EffectBindingV1
	Parameters []hotstuff.ParameterContractV2
	Queue      hydra.MemberQueueContractV2
	// Integer units: batch slots, requests/second, timeout opportunities/second.
	Capacity, Reserved []uint64
}
type originalMemberSourceV2 func(plan string, target uint64, join bool) (hydra.MemberQueueOperationV2, error)
type isolatedAdaptiveEffectsV2 struct {
	mu             sync.Mutex
	runtime        *evolvbftAdaptiveRuntime
	contract       isolatedAdaptiveContractV2
	currentBinding func() adaptive.EffectBindingV1
	originalMember originalMemberSourceV2
	notBefore      uint64
	afterBoundary  func(int) error
}

func originalPlanIDV2(binding adaptive.EffectBindingV1, a adaptive.Action) string {
	raw, _ := json.Marshal(struct {
		Binding adaptive.EffectBindingV1
		Action  adaptive.Action
	}{binding, a})
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}
func effectPayloadV2(v any) string { raw, _ := json.Marshal(v); return string(raw) }
func parameterDemandV2(v hotstuff.ParameterValuesV2) ([]uint64, error) {
	if v.Batch <= 0 || v.IntervalMs <= 0 || v.TimeoutMs <= 0 || uint64(v.Batch) > math.MaxUint64/1000 {
		return nil, adaptive.ErrEffectConflictV1
	}
	ceil := func(n, d uint64) uint64 {
		q := n / d
		if n%d != 0 {
			q++
		}
		return q
	}
	return []uint64{uint64(v.Batch), ceil(uint64(v.Batch)*1000, uint64(v.IntervalMs)), ceil(1000, uint64(v.TimeoutMs))}, nil
}
func assembleIsolatedAdaptiveEffectsV2(r *evolvbftAdaptiveRuntime, dir string, c isolatedAdaptiveContractV2, feedback adaptive.FeedbackContractV1, live func() adaptive.EffectBindingV1, source originalMemberSourceV2, fresh bool) (*adaptive.EffectsV2, *isolatedAdaptiveEffectsV2, error) {
	if r == nil || len(r.engines) == 0 || len(c.Parameters) != len(r.engines) || live == nil || c.Binding.History == "" || len(c.Capacity) != 3 || len(c.Reserved) != 3 {
		return nil, nil, adaptive.ErrEffectConflictV1
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, nil, err
	}
	if err = json.Unmarshal(raw, &c); err != nil {
		return nil, nil, err
	}
	lanes := append([]*hotstuff.Engine(nil), r.engines...)
	for _, e := range lanes {
		if e == nil {
			return nil, nil, adaptive.ErrEffectConflictV1
		}
	}
	sort.Slice(lanes, func(i, j int) bool { return lanes[i].GetInstanceID() < lanes[j].GetInstanceID() })
	for i, e := range lanes {
		p := c.Parameters[i]
		x := p.Context
		if e.GetInstanceID() != uint64(i) || x.Lane != uint64(i) || x.History != c.Binding.History || x.Config != c.Binding.Config || x.Epoch != c.Binding.Epoch || x.Policy != c.Binding.Policy {
			return nil, nil, adaptive.ErrEffectConflictV1
		}
	}
	b := &isolatedAdaptiveEffectsV2{runtime: r, contract: c, currentBinding: live, originalMember: source}
	// The action contracts are durable before any component can accept an effect.
	s, err := adaptive.OpenIsolatedEffectsV2(filepath.Join(dir, "controller"), c.Binding.History, b, c, feedback, fresh)
	if err != nil {
		return nil, nil, err
	}
	closeOnError := func(err error) (*adaptive.EffectsV2, *isolatedAdaptiveEffectsV2, error) {
		_ = s.Close()
		for _, e := range lanes {
			_ = e.CloseParameterEffectsV2()
		}
		if r.hydraMgr != nil && r.hydraMgr.TempConfigManager != nil {
			_ = r.hydraMgr.TempConfigManager.CloseMemberQueueV2()
		}
		return nil, nil, err
	}
	for i, e := range lanes {
		if err = e.AttachIsolatedParameterEffectsV2(filepath.Join(dir, fmt.Sprintf("lane-%d", i)), c.Parameters[i], fresh); err != nil {
			return closeOnError(err)
		}
	}
	if c.Queue.History != "" {
		if r.hydraMgr == nil || r.hydraMgr.TempConfigManager == nil || c.Queue.History != c.Binding.History || c.Queue.Config != c.Binding.Config || c.Queue.Policy != c.Binding.Policy {
			return closeOnError(adaptive.ErrEffectConflictV1)
		}
		if err = r.hydraMgr.TempConfigManager.AttachIsolatedMemberQueueV2(filepath.Join(dir, "member-queue"), c.Queue, fresh); err != nil {
			return closeOnError(err)
		}
	}
	return s, b, nil
}
func (b *isolatedAdaptiveEffectsV2) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	var errs []error
	for _, e := range b.runtime.engines {
		errs = append(errs, e.CloseParameterEffectsV2())
	}
	if b.runtime.hydraMgr != nil && b.runtime.hydraMgr.TempConfigManager != nil {
		errs = append(errs, b.runtime.hydraMgr.TempConfigManager.CloseMemberQueueV2())
	}
	return errors.Join(errs...)
}
func (b *isolatedAdaptiveEffectsV2) lanes() ([]*hotstuff.Engine, []hotstuff.ParameterValuesV2, adaptive.ServiceBudgetV1, error) {
	lanes := append([]*hotstuff.Engine(nil), b.runtime.engines...)
	sort.Slice(lanes, func(i, j int) bool { return lanes[i].GetInstanceID() < lanes[j].GetInstanceID() })
	budget := adaptive.ServiceBudgetV1{Binding: b.contract.Binding.Config, Capacity: b.contract.Capacity, Reserved: b.contract.Reserved}
	var values []hotstuff.ParameterValuesV2
	for i, e := range lanes {
		vs := e.GetCurrentValidatorSet()
		if vs == nil || e.GetInstanceID() != uint64(i) || vs.Epoch != b.contract.Binding.Epoch {
			return nil, nil, budget, adaptive.ErrEffectRejectedV1
		}
		v := e.ParameterValuesV2()
		d, err := parameterDemandV2(v)
		if err != nil {
			return nil, nil, budget, err
		}
		values = append(values, v)
		budget.Lanes = append(budget.Lanes, d)
	}
	return lanes, values, budget, adaptive.ValidateServicePrefixesV2(budget, budget.Binding, nil)
}
func (b *isolatedAdaptiveEffectsV2) PlanEffectsV1(a adaptive.Action) (adaptive.EffectPlanV1, error) {
	plan := adaptive.EffectPlanV1{Binding: b.contract.Binding, NotBefore: b.notBefore}
	if a.CommitteeSize != 0 || a.HydraDiscoveryTarget != 0 {
		return plan, adaptive.ErrEffectUnsupportedV1
	}
	items := a.AgentActions
	if len(items) == 0 {
		for i := range b.contract.Parameters {
			items = append(items, adaptive.AgentAction{InstanceID: uint64(i), PacemakerTimeoutMs: a.PacemakerTimeoutMs, MempoolMaxBatchTxs: a.MempoolMaxBatchTxs, MempoolProposalIntervalMs: a.MempoolProposalIntervalMs})
		}
	}
	planID := originalPlanIDV2(plan.Binding, a)
	type memberTarget struct {
		lane, id uint64
		join     bool
	}
	var targets []memberTarget
	if a.SubmitJoin {
		targets = append(targets, memberTarget{0, b.runtime.nodeID, true})
	}
	if a.SubmitLeave {
		targets = append(targets, memberTarget{0, b.runtime.nodeID, false})
	}
	for _, item := range items {
		if item.CommitteeSize != 0 || item.RotateLeader || len(item.ParamVector) != 0 || len(item.Reconfig) != 0 {
			return plan, adaptive.ErrEffectUnsupportedV1
		}
		for _, id := range item.ReconfigAdmitNodeIDs {
			targets = append(targets, memberTarget{item.InstanceID, id, true})
		}
		for _, id := range item.ReconfigEvictNodeIDs {
			targets = append(targets, memberTarget{item.InstanceID, id, false})
		}
	}
	// Material providers can wait here, outside the installation/effect locks.
	members := map[memberTarget]hydra.MemberQueueOperationV2{}
	seenTarget := map[uint64]bool{}
	for _, target := range targets {
		if b.originalMember == nil || b.contract.Queue.History == "" || seenTarget[target.id] {
			return plan, adaptive.ErrEffectConflictV1
		}
		seenTarget[target.id] = true
		op, err := b.originalMember(planID, target.id, target.join)
		if err != nil {
			return plan, err
		}
		if op.Request == nil || op.Request.ID != target.id || op.ActionPlan != planID || ((op.Request.Type == hydra.RequestJoin) != target.join) {
			return plan, adaptive.ErrEffectConflictV1
		}
		members[target] = op
	}
	installCommittedValidatorSetMu.Lock()
	defer installCommittedValidatorSetMu.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.currentBinding() != b.contract.Binding {
		return plan, adaptive.ErrEffectRejectedV1
	}
	_, state, budget, err := b.lanes()
	if err != nil {
		return plan, err
	}
	plan.Budget = budget
	seenLane := map[uint64]bool{}
	for _, item := range items {
		lane := item.InstanceID
		if lane >= uint64(len(state)) || seenLane[lane] {
			return plan, adaptive.ErrEffectConflictV1
		}
		seenLane[lane] = true
		for _, change := range []struct {
			kind  string
			value int64
		}{{"proposal-cap", int64(item.MempoolMaxBatchTxs)}, {"timeout", int64(item.PacemakerTimeoutMs)}, {"proposal-interval", int64(item.MempoolProposalIntervalMs)}} {
			if change.value < 0 {
				return plan, adaptive.ErrEffectConflictV1
			}
			if change.value == 0 {
				continue
			}
			before := state[lane]
			after := before
			old := int64(0)
			switch change.kind {
			case "proposal-cap":
				old = before.Batch
				after.Batch = change.value
			case "timeout":
				old = before.TimeoutMs
				after.TimeoutMs = change.value
			case "proposal-interval":
				old = before.IntervalMs
				after.IntervalMs = change.value
			}
			if after == before {
				continue
			}
			c := b.contract.Parameters[lane]
			if after.Batch > c.MaximumBatch || after.TimeoutMs < c.MinimumTimeoutMs || after.IntervalMs < c.MinimumIntervalMs || after.TimeoutMs > math.MaxInt64/1000000 || after.IntervalMs > math.MaxInt64/1000000 {
				return plan, adaptive.ErrEffectConflictV1
			}
			d, err := parameterDemandV2(after)
			if err != nil {
				return plan, err
			}
			op := hotstuff.ParameterOperationV2{Context: c.Context, Plan: planID, Kind: change.kind, Before: before, After: after}
			plan.Effects = append(plan.Effects, adaptive.EffectV1{Lane: lane, Kind: change.kind, Before: old, After: change.value, PayloadV2: effectPayloadV2(op)})
			plan.Edits = append(plan.Edits, adaptive.ServiceEditV1{Lane: int(lane), Demand: d})
			state[lane] = after
		}
	}
	for _, target := range targets {
		if target.lane >= uint64(len(state)) {
			return plan, adaptive.ErrEffectConflictV1
		}
		kind := "member-leave"
		if target.join {
			kind = "member-join"
		}
		d, _ := parameterDemandV2(state[target.lane])
		plan.Effects = append(plan.Effects, adaptive.EffectV1{Lane: target.lane, Kind: kind, PayloadV2: effectPayloadV2(members[target])})
		plan.Edits = append(plan.Edits, adaptive.ServiceEditV1{Lane: int(target.lane), Demand: d})
	}
	return plan, adaptive.ValidateServicePrefixesV2(plan.Budget, plan.Binding.Config, plan.Edits)
}
func (b *isolatedAdaptiveEffectsV2) ExecuteEffectV1(p adaptive.EffectPlanV1, index int, id string) (adaptive.EffectReceiptV1, error) {
	return b.apply(p, index, id)
}
func (b *isolatedAdaptiveEffectsV2) RecoverEffectV1(p adaptive.EffectPlanV1, index int, id string) (adaptive.EffectReceiptV1, error) {
	return b.apply(p, index, id)
}

func (b *isolatedAdaptiveEffectsV2) validateOriginalPlan(p adaptive.EffectPlanV1) bool {
	if p.Binding != b.contract.Binding || len(p.Effects) != len(p.Edits) || len(p.Budget.Lanes) != len(b.contract.Parameters) ||
		!reflect.DeepEqual(p.Budget.Capacity, b.contract.Capacity) || !reflect.DeepEqual(p.Budget.Reserved, b.contract.Reserved) ||
		adaptive.ValidateServicePrefixesV2(p.Budget, p.Binding.Config, p.Edits) != nil {
		return false
	}
	state := append([][]uint64(nil), p.Budget.Lanes...)
	planID := ""
	for i, e := range p.Effects {
		edit := p.Edits[i]
		if e.Lane >= uint64(len(state)) || edit.Lane != int(e.Lane) {
			return false
		}
		currentID := ""
		if e.Kind == "member-join" || e.Kind == "member-leave" {
			var op hydra.MemberQueueOperationV2
			if json.Unmarshal([]byte(e.PayloadV2), &op) != nil || op.Request == nil || effectPayloadV2(op) != e.PayloadV2 ||
				op.History != p.Binding.History || op.Config != p.Binding.Config || op.Policy != p.Binding.Policy ||
				(e.Kind == "member-join" && op.Request.Type != hydra.RequestJoin) ||
				(e.Kind == "member-leave" && op.Request.Type != hydra.RequestLeave) || e.Before != 0 || e.After != 0 ||
				!reflect.DeepEqual(edit.Demand, state[e.Lane]) {
				return false
			}
			currentID = op.ActionPlan
		} else {
			var op hotstuff.ParameterOperationV2
			if json.Unmarshal([]byte(e.PayloadV2), &op) != nil || effectPayloadV2(op) != e.PayloadV2 || op.Context != b.contract.Parameters[e.Lane].Context || op.Kind != e.Kind {
				return false
			}
			before, err := parameterDemandV2(op.Before)
			if err != nil || !reflect.DeepEqual(before, state[e.Lane]) {
				return false
			}
			after, err := parameterDemandV2(op.After)
			if err != nil || !reflect.DeepEqual(after, edit.Demand) {
				return false
			}
			want := op.Before
			switch e.Kind {
			case "proposal-cap":
				if e.Before != want.Batch || e.After != op.After.Batch {
					return false
				}
				want.Batch = e.After
			case "timeout":
				if e.Before != want.TimeoutMs || e.After != op.After.TimeoutMs {
					return false
				}
				want.TimeoutMs = e.After
			case "proposal-interval":
				if e.Before != want.IntervalMs || e.After != op.After.IntervalMs {
					return false
				}
				want.IntervalMs = e.After
			default:
				return false
			}
			if want != op.After || op.Before == op.After {
				return false
			}
			currentID = op.Plan
		}
		if currentID == "" || (planID != "" && planID != currentID) {
			return false
		}
		planID = currentID
		state[e.Lane] = edit.Demand
	}
	return true
}
func (b *isolatedAdaptiveEffectsV2) apply(p adaptive.EffectPlanV1, index int, id string) (adaptive.EffectReceiptV1, error) {
	installCommittedValidatorSetMu.Lock()
	defer installCommittedValidatorSetMu.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	zero := adaptive.EffectReceiptV1{}
	if index < 0 || index >= len(p.Effects) || !b.validateOriginalPlan(p) {
		return zero, adaptive.ErrEffectRejectedV1
	}
	eff := p.Effects[index]
	if eff.Lane >= uint64(len(b.runtime.engines)) {
		return zero, adaptive.ErrEffectRejectedV1
	}
	var engine *hotstuff.Engine
	for _, e := range b.runtime.engines {
		if e.GetInstanceID() == eff.Lane {
			engine = e
		}
	}
	if engine == nil {
		return zero, adaptive.ErrEffectRejectedV1
	}
	member := eff.Kind == "member-join" || eff.Kind == "member-leave"
	var param hotstuff.ParameterOperationV2
	var request hydra.MemberQueueOperationV2
	var queue *hydra.TCM
	accepted := false
	wrap := func(result any) adaptive.EffectReceiptV1 {
		return adaptive.EffectReceiptV1{Identity: id, Binding: p.Binding, Effect: eff, Result: effectPayloadV2(result)}
	}
	if member {
		if b.runtime.hydraMgr == nil || b.runtime.hydraMgr.TempConfigManager == nil || json.Unmarshal([]byte(eff.PayloadV2), &request) != nil {
			return zero, adaptive.ErrEffectRejectedV1
		}
		queue = b.runtime.hydraMgr.TempConfigManager
		r, done, err := queue.QueryMemberRequestV2(id)
		if err != nil {
			return zero, err
		}
		accepted = r.Identity != ""
		if accepted && !reflect.DeepEqual(r.Operation, request) {
			return zero, adaptive.ErrEffectUncertainV1
		}
		if done {
			return wrap(r), nil
		}
	} else {
		if json.Unmarshal([]byte(eff.PayloadV2), &param) != nil || param.Kind != eff.Kind || param.Context != b.contract.Parameters[eff.Lane].Context {
			return zero, adaptive.ErrEffectRejectedV1
		}
		r, done, err := engine.QueryParameterEffectV2(id)
		if err != nil {
			return zero, err
		}
		accepted = r.Identity != ""
		if accepted && r.Operation != param {
			return zero, adaptive.ErrEffectUncertainV1
		}
		if done {
			return wrap(r), nil
		}
	}
	reject := func() (adaptive.EffectReceiptV1, error) {
		if accepted {
			return zero, adaptive.ErrEffectUncertainV1
		}
		return zero, adaptive.ErrEffectRejectedV1
	}
	if b.currentBinding() != p.Binding {
		return reject()
	}
	_, _, current, err := b.lanes()
	if err != nil {
		return reject()
	}
	expected := p.Budget
	expected.Lanes = append([][]uint64(nil), p.Budget.Lanes...)
	for i := 0; i < index; i++ {
		expected.Lanes[p.Edits[i].Lane] = p.Edits[i].Demand
	}
	if accepted {
		expected.Lanes[p.Edits[index].Lane] = p.Edits[index].Demand
	}
	// An accepted but uncompleted assignment may be reconstructed at its before
	// state on restart; either state is justified by that ORIGINAL acceptance.
	valid := reflect.DeepEqual(expected, current)
	if accepted && !valid {
		expected.Lanes[p.Edits[index].Lane] = p.Budget.Lanes[p.Edits[index].Lane]
		for i := 0; i < index; i++ {
			expected.Lanes[p.Edits[i].Lane] = p.Edits[i].Demand
		}
		valid = reflect.DeepEqual(expected, current)
	}
	if !valid {
		return reject()
	}
	if member {
		r, err := queue.AcceptMemberRequestV2(id, request)
		if err != nil {
			return zero, err
		}
		if b.afterBoundary != nil {
			if err = b.afterBoundary(index); err != nil {
				return zero, err
			}
		}
		return wrap(r), nil
	}
	d, err := parameterDemandV2(param.After)
	if err != nil || p.Edits[index].Lane != int(eff.Lane) || !reflect.DeepEqual(d, p.Edits[index].Demand) {
		return reject()
	}
	r, err := engine.ApplyParameterEffectV2(id, param)
	if err != nil {
		return zero, err
	}
	if b.afterBoundary != nil {
		if err = b.afterBoundary(index); err != nil {
			return zero, err
		}
	}
	return wrap(r), nil
}
