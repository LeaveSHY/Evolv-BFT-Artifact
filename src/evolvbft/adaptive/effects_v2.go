package adaptive

import (
	"encoding/json"
	"errors"
)

const EffectsVersionV2 = "evolvbft-isolated-effects/v2"

var ErrEffectPendingV2 = errors.New("adaptive effects: original delayed action remains pending")

// V2 reuses the original state machine but has a distinct immutable format and
// explicit constructor. It cannot reopen V1 records. PayloadV2 contains the
// actual component's typed original operation, not an inferred effect.
type EffectsV2 struct{ store *EffectsV1 }

func OpenIsolatedEffectsV2(dir, history string, runtime EffectRuntimeV1, runtimeContract any, feedback FeedbackContractV1, fresh bool) (*EffectsV2, error) {
	if feedback.History != history || runtimeContract == nil {
		return nil, ErrEffectConflictV1
	}
	if b, err := json.Marshal(runtimeContract); err != nil || string(b) == "null" {
		return nil, ErrEffectConflictV1
	}
	s, err := openIsolatedEffects(dir, history, runtime, fresh, EffectsVersionV2)
	if err != nil {
		return nil, err
	}
	// Neither Submit nor controller attachment is exposed until BOTH contracts
	// have finished their immutable barriers, including on exact restart.
	if err = s.BindContractV1("runtime", runtimeContract); err == nil {
		err = s.BindContractV1("feedback", feedback)
	}
	if err == nil {
		_, err = s.verifyFeedback(FeedbackEvidenceV1{}, feedback)
	}
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	return &EffectsV2{store: s}, nil
}
func (s *EffectsV1) validatePlan(p EffectPlanV1) error {
	if s.formatVersion() == EffectsVersionV1 {
		for _, e := range p.Effects {
			if e.PayloadV2 != "" {
				return ErrEffectConflictV1
			}
		}
		return ValidateServicePrefixesV1(p.Budget, p.Binding.Config, p.Edits)
	}
	return ValidateServicePrefixesV2(p.Budget, p.Binding.Config, p.Edits)
}

// V2 permits several typed parameter effects on one lane, checking EACH
// intermediate state. V1 retains its original one-edit-per-lane interpretation.
func ValidateServicePrefixesV2(b ServiceBudgetV1, binding uint64, edits []ServiceEditV1) error {
	if err := ValidateServicePrefixesV1(b, binding, nil); err != nil {
		return err
	}
	b.Lanes = append([][]uint64(nil), b.Lanes...)
	for _, e := range edits {
		if err := ValidateServicePrefixesV1(b, binding, []ServiceEditV1{e}); err != nil {
			return err
		}
		b.Lanes[e.Lane] = append([]uint64(nil), e.Demand...)
	}
	return nil
}
func (s *EffectsV2) Submit(o Observation, raw, checked Action) (EffectResultV1, error) {
	return s.store.Submit(o, raw, checked)
}
func (s *EffectsV2) AdvanceEpoch(e uint64) ([]EffectResultV1, error) { return s.store.AdvanceEpoch(e) }
func (s *EffectsV2) Results() ([]EffectResultV1, error)              { return s.store.Results() }
func (s *EffectsV2) Account(e FeedbackEvidenceV1) (*FeedbackSampleV1, error) {
	return s.store.Account(e)
}
func (s *EffectsV2) AccountObserved(e FeedbackEvidenceV1, next Observation) (*FeedbackSampleV1, error) {
	return s.store.AccountObservedV2(e, next)
}
func (s *EffectsV2) Deliver(k FeedbackSinkV1) error { return s.store.Deliver(k) }
func (s *EffectsV2) Close() error                   { return s.store.Close() }
func (s *EffectsV2) Inbox() *FeedbackInboxV1        { return NewFeedbackInboxV1(s.store) }
func (c *Controller) AttachIsolatedEffectsV2(s *EffectsV2, source FeedbackSourceV1, sink FeedbackSinkV1) error {
	if s == nil || s.store == nil || s.store.formatVersion() != EffectsVersionV2 {
		return ErrEffectConflictV1
	}
	return c.AttachIsolatedEffectsV1(s.store, source, sink)
}
