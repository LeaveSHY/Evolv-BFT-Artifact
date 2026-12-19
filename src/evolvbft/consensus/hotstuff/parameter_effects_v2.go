package hotstuff

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"time"

	"evolvbft/evolvbft/consensus/mempool"
	"evolvbft/internal/durable"
)

var ErrParameterEffectV2 = errors.New("hotstuff: invalid or stale original parameter effect")

type ParameterContextV2 struct {
	History                     string
	Config, Epoch, Policy, Lane uint64
}
type ParameterValuesV2 struct{ Batch, TimeoutMs, IntervalMs int64 }
type ParameterContractV2 struct {
	Context                                           ParameterContextV2
	Initial                                           ParameterValuesV2
	MaximumBatch, MinimumTimeoutMs, MinimumIntervalMs int64
}
type ParameterOperationV2 struct {
	Context       ParameterContextV2
	Plan, Kind    string
	Before, After ParameterValuesV2
}
type ParameterReceiptV2 struct {
	Identity  string
	Sequence  uint64
	Operation ParameterOperationV2
}
type parameterBoundaryV2 struct {
	contract   ParameterContractV2
	journal    *durable.EffectJournalV2
	afterApply func() error
}

func (e *Engine) ParameterValuesV2() ParameterValuesV2 {
	m := e.GetMempoolAdaptiveTuning()
	return ParameterValuesV2{int64(m.MaxBatchTxs), e.GetAdaptiveTuning().TimeoutMs, m.ProposalInterval.Milliseconds()}
}
func (c ParameterContractV2) valid(v ParameterValuesV2) bool {
	return c.Context.History != "" && c.Context.Config > 0 && c.Context.Epoch > 0 && c.Context.Policy > 0 &&
		c.MaximumBatch > 0 && c.MinimumTimeoutMs > 0 && c.MinimumIntervalMs > 0 &&
		v.Batch > 0 && v.Batch <= c.MaximumBatch && uint64(v.Batch) <= uint64(^uint(0)>>1) &&
		v.TimeoutMs >= c.MinimumTimeoutMs && v.TimeoutMs <= math.MaxInt64/int64(time.Millisecond) &&
		v.IntervalMs >= c.MinimumIntervalMs && v.IntervalMs <= math.MaxInt64/int64(time.Millisecond)
}
func (e *Engine) parameterBindingV2(c ParameterContextV2) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.instanceID == c.Lane && e.currentEpoch == c.Epoch && e.valSet != nil && e.valSet.Epoch == c.Config
}
func (c ParameterContractV2) operationValid(op ParameterOperationV2) bool {
	if op.Context != c.Context || op.Plan == "" || !c.valid(op.Before) || !c.valid(op.After) {
		return false
	}
	want := op.Before
	switch op.Kind {
	case "proposal-cap":
		want.Batch = op.After.Batch
	case "timeout":
		want.TimeoutMs = op.After.TimeoutMs
	case "proposal-interval":
		want.IntervalMs = op.After.IntervalMs
	default:
		return false
	}
	return want == op.After && op.Before != op.After
}

// Attach is exclusively for a new, not-yet-running component. On restart the
// caller supplies the SAME original contract, never a snapshot of current
// parameters. Completed entries reconstruct the latest accepted state in order.
// No production constructor calls this method.
func (e *Engine) AttachIsolatedParameterEffectsV2(dir string, c ParameterContractV2, fresh bool) error {
	e.parameterMu.Lock()
	defer e.parameterMu.Unlock()
	e.mu.RLock()
	running := e.isRunning
	e.mu.RUnlock()
	if e.parameterV2 != nil || running || !c.valid(c.Initial) || !e.parameterBindingV2(c.Context) || e.ParameterValuesV2() != c.Initial {
		return ErrParameterEffectV2
	}
	raw, _ := json.Marshal(c)
	j, err := durable.OpenEffectJournalV2(dir, raw, fresh)
	if err != nil {
		return err
	}
	b := &parameterBoundaryV2{contract: c, journal: j}
	entries, err := j.Entries()
	if err != nil {
		_ = j.Close()
		return err
	}
	state := c.Initial
	for _, entry := range entries {
		var op ParameterOperationV2
		if json.Unmarshal(entry.Payload, &op) != nil || !c.operationValid(op) || op.Before != state {
			_ = j.Close()
			return ErrParameterEffectV2
		}
		// Only completed operations are published during reconstruction. The
		// final accepted-but-incomplete operation is resumed by original identity.
		if entry.Completed {
			state = op.After
		}
	}
	e.parameterV2 = b
	if err = e.restoreParametersV2(state); err != nil {
		_ = j.Close()
		return err
	}
	return nil
}
func (e *Engine) restoreParametersV2(v ParameterValuesV2) error {
	if err := e.setAdaptiveTuning(AdaptiveTuning{TimeoutMs: v.TimeoutMs}); err != nil {
		return err
	}
	e.setMempoolAdaptiveTuning(mempool.AdaptiveTuning{MaxBatchTxs: int(v.Batch), ProposalInterval: time.Duration(v.IntervalMs) * time.Millisecond})
	return nil
}

// Apply uses the original acceptance to recover an interrupted assignment.
// Equal current values alone never manufacture a receipt. Completed retries
// return original evidence without writing parameters, even after newer edits.
func (e *Engine) ApplyParameterEffectV2(id string, op ParameterOperationV2) (ParameterReceiptV2, error) {
	e.parameterMu.Lock()
	defer e.parameterMu.Unlock()
	zero := ParameterReceiptV2{}
	b := e.parameterV2
	if b == nil || !b.contract.operationValid(op) {
		return zero, ErrParameterEffectV2
	}
	raw, _ := json.Marshal(op)
	entries, err := b.journal.Entries()
	if err != nil {
		return zero, err
	}
	var original *durable.EffectEntryV2
	for i := range entries {
		if entries[i].Identity == id {
			original = &entries[i]
			break
		}
	}
	if original != nil {
		if !bytes.Equal(raw, original.Payload) {
			return zero, ErrParameterEffectV2
		}
		if original.Completed {
			return ParameterReceiptV2{id, original.Sequence, op}, nil
		}
	}
	// Serialize the binding check, acceptance and actual parameter write with
	// engine configuration mutation, not merely with other controller calls.
	e.mu.Lock()
	if e.instanceID != op.Context.Lane || e.currentEpoch != op.Context.Epoch || e.valSet == nil || e.valSet.Epoch != op.Context.Config || e.mempool == nil {
		e.mu.Unlock()
		return zero, ErrParameterEffectV2
	}
	mp := e.mempool.GetAdaptiveTuning()
	current := ParameterValuesV2{int64(mp.MaxBatchTxs), e.timeoutMs, mp.ProposalInterval.Milliseconds()}
	if current != op.Before && (original == nil || current != op.After) {
		e.mu.Unlock()
		return zero, ErrParameterEffectV2
	}
	entry, err := b.journal.Begin(id, raw)
	if err != nil {
		e.mu.Unlock()
		return zero, err
	}
	pm := e.pacemaker
	switch op.Kind {
	case "proposal-cap":
		e.mempool.SetAdaptiveTuning(mempool.AdaptiveTuning{MaxBatchTxs: int(op.After.Batch)})
	case "proposal-interval":
		e.mempool.SetAdaptiveTuning(mempool.AdaptiveTuning{ProposalInterval: time.Duration(op.After.IntervalMs) * time.Millisecond})
	case "timeout":
		e.timeoutMs = op.After.TimeoutMs
		if e.reputation != nil {
			e.reputation.SetBaseTimeoutMs(op.After.TimeoutMs)
		}
	}
	e.mu.Unlock()
	// SetTimeout changes the next timer duration, never resets an entered timer.
	// A concurrent new pacemaker reads the already updated engine timeout.
	if op.Kind == "timeout" && pm != nil {
		pm.SetTimeout(time.Duration(op.After.TimeoutMs) * time.Millisecond)
	}
	if b.afterApply != nil {
		if err = b.afterApply(); err != nil {
			return zero, err
		}
	}
	if err = b.journal.Complete(id); err != nil {
		return zero, err
	}
	return ParameterReceiptV2{id, entry.Sequence, op}, nil
}
func (e *Engine) QueryParameterEffectV2(id string) (ParameterReceiptV2, bool, error) {
	e.parameterMu.Lock()
	defer e.parameterMu.Unlock()
	if e.parameterV2 == nil {
		return ParameterReceiptV2{}, false, ErrParameterEffectV2
	}
	entries, err := e.parameterV2.journal.Entries()
	if err != nil {
		return ParameterReceiptV2{}, false, err
	}
	for _, entry := range entries {
		if entry.Identity == id {
			var op ParameterOperationV2
			if json.Unmarshal(entry.Payload, &op) != nil {
				return ParameterReceiptV2{}, false, ErrParameterEffectV2
			}
			return ParameterReceiptV2{id, entry.Sequence, op}, entry.Completed, nil
		}
	}
	return ParameterReceiptV2{}, false, nil
}
func (e *Engine) CloseParameterEffectsV2() error {
	e.parameterMu.Lock()
	defer e.parameterMu.Unlock()
	if e.parameterV2 == nil {
		return nil
	}
	return e.parameterV2.journal.Close()
}
