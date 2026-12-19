package adaptive

import (
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"evolvbft/internal/durable"
)

type effectMachineV1 struct {
	mu          sync.Mutex
	plan        EffectPlanV1
	values      []int64
	calls       int
	fail        int
	original    map[string]EffectReceiptV1
	recoverable bool
}

func newEffectMachineV1() *effectMachineV1 {
	b := EffectBindingV1{History: "fresh-test", Config: 1, Epoch: 1, Policy: 1}
	return &effectMachineV1{plan: EffectPlanV1{Binding: b, Budget: ServiceBudgetV1{Binding: 1, Capacity: []uint64{10}, Reserved: []uint64{0}, Lanes: [][]uint64{{6}, {4}}}, Effects: []EffectV1{{Lane: 0, Kind: "proposal-cap", Before: 6, After: 4}, {Lane: 1, Kind: "proposal-cap", Before: 4, After: 6}}, Edits: []ServiceEditV1{{0, []uint64{4}}, {1, []uint64{6}}}}, values: []int64{6, 4}, fail: -1, original: map[string]EffectReceiptV1{}}
}
func (m *effectMachineV1) PlanEffectsV1(Action) (EffectPlanV1, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.plan, nil
}
func (m *effectMachineV1) ExecuteEffectV1(p EffectPlanV1, i int, id string) (EffectReceiptV1, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p.Binding != m.plan.Binding {
		return EffectReceiptV1{}, ErrEffectRejectedV1
	}
	if m.fail == i {
		return EffectReceiptV1{}, errors.New("interrupted")
	}
	e := p.Effects[i]
	if m.values[e.Lane] != e.Before {
		return EffectReceiptV1{}, ErrEffectRejectedV1
	}
	m.values[e.Lane] = e.After
	m.calls++
	r := EffectReceiptV1{Identity: id, Binding: p.Binding, Effect: e, Result: "set"}
	m.original[id] = r
	return r, nil
}
func (m *effectMachineV1) RecoverEffectV1(p EffectPlanV1, i int, id string) (EffectReceiptV1, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.recoverable {
		if r, ok := m.original[id]; ok {
			return r, nil
		}
	}
	return EffectReceiptV1{}, ErrEffectUncertainV1
}
func openEffectTestV1(t *testing.T, m *effectMachineV1) (*EffectsV1, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "new-history")
	s, err := OpenIsolatedEffectsV1(dir, "fresh-test", m, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.BindContractV1("feedback", FeedbackContractV1{History: "fresh-test", Success: 10, Failure: 4, Work: 1, Waiting: 1}); err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func TestEffectsV1ImmediateDelayedAndStale(t *testing.T) {
	for _, stale := range []bool{false, true} {
		t.Run(map[bool]string{false: "release", true: "stale"}[stale], func(t *testing.T) {
			m := newEffectMachineV1()
			m.plan.NotBefore = 2
			s, _ := openEffectTestV1(t, m)
			r, err := s.Submit(Observation{}, Action{Reason: "raw"}, Action{})
			if err != nil || !r.Pending || len(r.Receipts) != 0 || m.calls != 0 {
				t.Fatal(r, err)
			}
			if stale {
				m.plan.Binding.Policy++
			}
			out, err := s.AdvanceEpoch(2)
			if err != nil {
				t.Fatal(err)
			}
			if stale {
				if out[0].Status != "NotApplied" || m.calls != 0 {
					t.Fatal(out)
				}
			} else if out[0].Status != "Applied" || m.calls != 2 {
				t.Fatal(out)
			}
			_, err = s.AdvanceEpoch(3)
			if err != nil {
				t.Fatal(err)
			}
			if !stale && m.calls != 2 {
				t.Fatal("duplicate effects")
			}
		})
	}
}

func TestEffectsV1PartialCrashAndOriginalRecovery(t *testing.T) {
	m := newEffectMachineV1()
	s, dir := openEffectTestV1(t, m)
	s.afterEffect = func(id string) error {
		if strings.HasSuffix(id, "effect-1") {
			return errors.New("lost marker")
		}
		return nil
	}
	r, err := s.Submit(Observation{}, Action{}, Action{})
	if err == nil || r.Status != "Partial" || len(r.Receipts) != 1 || !r.Uncertain || m.calls != 2 {
		t.Fatal(r, err)
	}
	_ = s.Close()
	s, err = OpenIsolatedEffectsV1(dir, "fresh-test", m, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err = s.AdvanceEpoch(1); !errors.Is(err, ErrEffectUncertainV1) {
		t.Fatal(err)
	}
	if m.calls != 2 {
		t.Fatal("blindly repeated effect")
	}
	m.recoverable = true
	out, err := s.AdvanceEpoch(1)
	if err != nil || out[0].Status != "Applied" || m.calls != 2 {
		t.Fatal(out, err)
	}
}

func TestEffectsV1ReceiptFrameAndLostReturn(t *testing.T) {
	m := newEffectMachineV1()
	s, dir := openEffectTestV1(t, m)
	s.beforeSave = func(name string, r *durable.ImmutableRecord) {
		if strings.HasPrefix(name, "receipt-") {
			r.AfterFrame = func() error { return errors.New("between barriers") }
		}
	}
	if _, err := s.Submit(Observation{}, Action{}, Action{}); err == nil {
		t.Fatal("uncommitted receipt published")
	}
	if m.calls != 1 {
		t.Fatal(m.calls)
	}
	_ = s.Close()
	var err error
	s, err = OpenIsolatedEffectsV1(dir, "fresh-test", m, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	out, err := s.AdvanceEpoch(1)
	if err != nil || out[0].Status != "Applied" || m.calls != 2 {
		t.Fatal(out, err)
	}
	out, err = s.AdvanceEpoch(1)
	if err != nil || len(out[0].Receipts) != 2 || m.calls != 2 {
		t.Fatal(out, err)
	}
	if _, err = OpenIsolatedEffectsV1(dir, "fresh-test", m, true); err == nil {
		t.Fatal("upgraded existing history")
	}
}

func TestEffectsV1IntermediateCapacityAndConflict(t *testing.T) {
	m := newEffectMachineV1()
	m.plan.Effects[0], m.plan.Effects[1] = m.plan.Effects[1], m.plan.Effects[0]
	m.plan.Edits[0], m.plan.Edits[1] = m.plan.Edits[1], m.plan.Edits[0]
	s, _ := openEffectTestV1(t, m)
	r, err := s.Submit(Observation{}, Action{}, Action{})
	if err != nil || r.Status != "NotApplied" || m.calls != 0 {
		t.Fatal(r, err)
	}
	if err = s.BindContractV1("feedback", FeedbackContractV1{History: "replacement"}); err == nil {
		t.Fatal("contract replaced")
	}
}

type fixedSourceV1 struct{ input FeedbackEvidenceV1 }

func (s fixedSourceV1) CollectFeedbackV1() (FeedbackEvidenceV1, error) { return s.input, nil }

type lostAckV1 struct {
	sink FeedbackSinkV1
	fail bool
}

func (s *lostAckV1) AcceptFeedbackV1(v FeedbackSampleV1) error {
	if err := s.sink.AcceptFeedbackV1(v); err != nil {
		return err
	}
	if s.fail {
		s.fail = false
		return errors.New("return lost")
	}
	return nil
}

func TestEffectsV1ControllerUsesSamePathAndPersistentFeedback(t *testing.T) {
	m := newEffectMachineV1()
	m.plan.NotBefore = 2
	s, _ := openEffectTestV1(t, m)
	legacy := &recordingActuator{}
	c := NewController(Config{}, staticObserver{}, legacy, SafeBaselinePolicy{}, Guardrails{})
	if err := c.AttachIsolatedEffectsV1(s, fixedSourceV1{}, NewFeedbackInboxV1(s)); err != nil {
		t.Fatal(err)
	}
	if err := c.Tick(); err != nil {
		t.Fatal(err)
	}
	if !c.LastEffectV1().Pending || len(legacy.Applied()) != 0 {
		t.Fatal("legacy bypass")
	}
	if err := c.AdvanceEpoch(2); err != nil {
		t.Fatal(err)
	}
	if c.LastEffectV1().Status != "Applied" {
		t.Fatal(c.LastEffectV1())
	}
	if err := c.PumpEffectsFeedbackV1(); err != nil {
		t.Fatal(err)
	}
	if err := c.AttachIsolatedEffectsV1(s, nil, nil); err == nil {
		t.Fatal("attached mid-history")
	}
	if len(legacy.Applied()) != 0 {
		t.Fatal("legacy called")
	}
}

func TestFeedbackV1DedupRestartLostAckAndOverlappingWait(t *testing.T) {
	m := newEffectMachineV1()
	dir := filepath.Join(t.TempDir(), "fresh")
	s, err := OpenIsolatedEffectsV1(dir, "fresh-test", m, true)
	if err != nil {
		t.Fatal(err)
	}
	pub, key, _ := ed25519.GenerateKey(nil)
	contract := FeedbackContractV1{History: "fresh-test", Work: 1, Waiting: 1, Meters: map[string]ed25519.PublicKey{"original-meter": pub}}
	if err = s.BindContractV1("feedback", contract); err != nil {
		t.Fatal(err)
	}
	charge := MeterChargeV1{History: "fresh-test", Meter: "original-meter", Owner: "original-request", Kind: "wait", Ordinal: 1, Start: 5, End: 8, Quantity: 3}
	charge.Signature = ed25519.Sign(key, MeterSigningBytesV1(charge))
	input := FeedbackEvidenceV1{Charges: []MeterChargeV1{charge, charge}}
	sample, err := s.Account(input)
	if err != nil || sample.Reward != -3 || len(sample.Rows) != 1 {
		t.Fatal(sample, err)
	}
	inbox := NewFeedbackInboxV1(s)
	lost := &lostAckV1{sink: inbox, fail: true}
	if s.Deliver(lost) == nil {
		t.Fatal("lost return ignored")
	}
	_ = s.Close()
	s, err = OpenIsolatedEffectsV1(dir, "fresh-test", m, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if next, err := s.Account(input); err != nil || next != nil {
		t.Fatal("double credit", next, err)
	}
	if err := s.Deliver(NewFeedbackInboxV1(s)); err != nil {
		t.Fatal(err)
	}
	if names, _ := s.names("inbox-"); len(names) != 1 {
		t.Fatal("duplicate receipt", names)
	}
	charge.Ordinal = 2
	charge.Start = 7
	charge.End = 9
	charge.Quantity = 2
	charge.Signature = ed25519.Sign(key, MeterSigningBytesV1(charge))
	if _, err := s.Account(FeedbackEvidenceV1{Charges: []MeterChargeV1{charge}}); err == nil {
		t.Fatal("overlapping wait accepted")
	}
	charge.Kind = "success"
	charge.Signature = ed25519.Sign(key, MeterSigningBytesV1(charge))
	if _, err := s.Account(FeedbackEvidenceV1{Charges: []MeterChargeV1{charge}}); err == nil {
		t.Fatal("meter invented completion")
	}
}

func TestFeedbackV1ConcurrentDeliveryAndAccounting(t *testing.T) {
	m := newEffectMachineV1()
	s, _ := openEffectTestV1(t, m)
	if _, err := s.Submit(Observation{}, Action{}, Action{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Account(FeedbackEvidenceV1{}); err != nil {
		t.Fatal(err)
	}
	inbox := NewFeedbackInboxV1(s)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.Account(FeedbackEvidenceV1{}); err != nil {
				t.Error(err)
			}
			if err := s.Deliver(inbox); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if names, _ := s.names("inbox-"); len(names) != 1 {
		t.Fatal(names)
	}
}
