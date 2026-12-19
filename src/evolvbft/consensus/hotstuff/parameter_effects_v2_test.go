package hotstuff

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"evolvbft/evolvbft/consensus/mempool"
	"evolvbft/evolvbft/types"
)

func parameterFixtureV2() (*Engine, ParameterContractV2) {
	c := ParameterContractV2{Context: ParameterContextV2{History: "isolated", Config: 1, Epoch: 1, Policy: 1, Lane: 0}, Initial: ParameterValuesV2{6, 500, 50}, MaximumBatch: 16, MinimumTimeoutMs: 10, MinimumIntervalMs: 1}
	opts := mempool.DefaultOptions()
	opts.MaxBatchTxs = 6
	opts.ProposalInterval = 50 * time.Millisecond
	vs := types.NewValidatorSet(1, map[uint64]*types.Validator{})
	e := &Engine{currentEpoch: 1, valSet: vs, timeoutMs: 500, mempool: mempool.NewMempoolWithOptions(0, nil, vs, nil, opts)}
	return e, c
}
func TestParameterEffectsV2OriginalRecoveryAndSupersession(t *testing.T) {
	e, c := parameterFixtureV2()
	dir := filepath.Join(t.TempDir(), "parameters")
	if err := e.AttachIsolatedParameterEffectsV2(dir, c, true); err != nil {
		t.Fatal(err)
	}
	before := c.Initial
	after := before
	after.Batch = 4
	op := ParameterOperationV2{Context: c.Context, Plan: "checked-plan", Kind: "proposal-cap", Before: before, After: after}
	e.parameterV2.afterApply = func() error { return errors.New("lost before receipt") }
	if _, err := e.ApplyParameterEffectV2("cap", op); err == nil {
		t.Fatal("missing failure")
	}
	if _, complete, err := e.QueryParameterEffectV2("cap"); err != nil || complete {
		t.Fatal(complete, err)
	}
	if e.ParameterValuesV2() != after {
		t.Fatal("not actual parameters")
	}
	_ = e.CloseParameterEffectsV2()
	e, c = parameterFixtureV2()
	if err := e.AttachIsolatedParameterEffectsV2(dir, c, false); err != nil {
		t.Fatal(err)
	}
	defer e.CloseParameterEffectsV2()
	r, err := e.ApplyParameterEffectV2("cap", op)
	if err != nil || r.Sequence != 1 {
		t.Fatal(r, err)
	}
	for _, kind := range []string{"timeout", "proposal-interval"} {
		before = after
		if kind == "timeout" {
			after.TimeoutMs = 700
		} else {
			after.IntervalMs = 75
		}
		next := ParameterOperationV2{Context: c.Context, Plan: "checked-plan", Kind: kind, Before: before, After: after}
		if _, err := e.ApplyParameterEffectV2(kind, next); err != nil {
			t.Fatal(err)
		}
	}
	if again, err := e.ApplyParameterEffectV2("cap", op); err != nil || again != r || e.ParameterValuesV2() != after {
		t.Fatal("old retry overwrote later state", again, err)
	}
	if err := e.SetAdaptiveTuning(AdaptiveTuning{TimeoutMs: 900}); err == nil {
		t.Fatal("legacy bypass")
	}
	e.SetMempoolAdaptiveTuning(mempool.AdaptiveTuning{MaxBatchTxs: 15})
	if e.ParameterValuesV2() != after {
		t.Fatal("void legacy setter bypass")
	}
	_ = e.CloseParameterEffectsV2()
	e, c = parameterFixtureV2()
	if err := e.AttachIsolatedParameterEffectsV2(dir, c, false); err != nil {
		t.Fatal(err)
	}
	defer e.CloseParameterEffectsV2()
	if e.ParameterValuesV2() != after {
		t.Fatal("restart lost completed parameters")
	}
}
func TestParameterEffectsV2RejectsStaleMissingAndChangedOperation(t *testing.T) {
	e, c := parameterFixtureV2()
	dir := filepath.Join(t.TempDir(), "parameters")
	if err := e.AttachIsolatedParameterEffectsV2(dir, c, true); err != nil {
		t.Fatal(err)
	}
	defer e.CloseParameterEffectsV2()
	if r, ok, err := e.QueryParameterEffectV2("missing"); err != nil || ok || r.Identity != "" {
		t.Fatal(r, ok, err)
	}
	op := ParameterOperationV2{Context: c.Context, Plan: "plan", Kind: "timeout", Before: c.Initial, After: c.Initial}
	op.After.TimeoutMs = 800
	op.Context.Policy++
	if _, err := e.ApplyParameterEffectV2("wrong-policy", op); err == nil {
		t.Fatal("stale policy accepted")
	}
	op.Context = c.Context
	e.mu.Lock()
	e.currentEpoch++
	e.mu.Unlock()
	if _, err := e.ApplyParameterEffectV2("wrong-epoch", op); err == nil {
		t.Fatal("stale epoch accepted")
	}
	if e.ParameterValuesV2() != c.Initial {
		t.Fatal("stale operation changed state")
	}
}
