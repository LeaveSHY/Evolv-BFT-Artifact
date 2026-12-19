package adaptive

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"path/filepath"
	"testing"
	"time"
)

type successorObserver struct{ count int }

func (o *successorObserver) Observe() Observation {
	o.count++
	return Observation{Timestamp: time.Unix(int64(o.count), 0), NodeID: 7,
		CurrentConfigID: 1, Epoch: 1, LastOrderedRank: uint64(o.count), ThroughputTPS: float64(o.count)}
}

type successorSource struct{ err error }

func (s *successorSource) CollectFeedbackV1() (FeedbackEvidenceV1, error) {
	return FeedbackEvidenceV1{}, s.err
}

type successorSink struct {
	fail    bool
	samples [][]byte
}

func (s *successorSink) AcceptFeedbackV1(sample FeedbackSampleV1) error {
	raw, err := json.Marshal(sample)
	if err != nil {
		return err
	}
	s.samples = append(s.samples, raw)
	if s.fail {
		return errors.New("lost receiver reply")
	}
	return nil
}

func TestFeedbackV2CapturesActualSuccessorAndRetriesOriginalAfterRestart(t *testing.T) {
	m := newEffectMachineV1()
	dir := filepath.Join(t.TempDir(), "effects")
	fb := FeedbackContractV1{History: "fresh-test"}
	s, err := OpenIsolatedEffectsV2(dir, fb.History, m, "original-runtime", fb, true)
	if err != nil {
		t.Fatal(err)
	}
	observer, source, sink := &successorObserver{}, &successorSource{}, &successorSink{fail: true}
	c := NewController(Config{RequireDurableFeedback: true}, observer, &recordingActuator{}, &outcomePolicyProbe{}, DefaultGuardrails())
	if err := c.AttachIsolatedEffectsV2(s, source, sink); err != nil {
		t.Fatal(err)
	}
	if err := c.Tick(); err != nil {
		t.Fatal(err)
	}
	if samples, err := s.store.names("sample-"); err != nil || len(samples) != 0 {
		t.Fatal("decision state was used as its own successor", err)
	}
	if err := c.PumpEffectsFeedbackV1(); err == nil || len(sink.samples) != 1 {
		t.Fatal("missing lost-return witness", err)
	}
	var original FeedbackSampleV1
	if json.Unmarshal(sink.samples[0], &original) != nil || len(original.Actions) != 1 || len(original.Results) != 1 ||
		original.NextObservationV2 == nil || original.NextObservationV2.ThroughputTPS != 2 ||
		original.Actions[0].Observation.ThroughputTPS != 1 || original.Results[0].Status != "Applied" || original.Reward != 0 {
		t.Fatal("actual successor, outcome or zero business reward lost")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenIsolatedEffectsV2(dir, fb.History, m, "original-runtime", fb, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	sink.fail = false
	if err := s.Deliver(sink); err != nil || len(sink.samples) != 2 || !bytes.Equal(sink.samples[0], sink.samples[1]) {
		t.Fatal("restart changed original feedback or successor", err)
	}
	next := observer.Observe()
	if sample, err := s.AccountObserved(FeedbackEvidenceV1{}, next); err != nil || sample != nil {
		t.Fatal("new successor reconsumed original outcome", sample, err)
	}
}

func TestFeedbackV2InvalidSuccessorDoesNotConsumeOutcome(t *testing.T) {
	m := newEffectMachineV1()
	s, err := OpenIsolatedEffectsV2(filepath.Join(t.TempDir(), "effects"), "fresh-test", m, "runtime", FeedbackContractV1{History: "fresh-test"}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	original := Observation{Timestamp: time.Unix(1, 0), NodeID: 7, Epoch: 1, CurrentConfigID: 1, LastOrderedRank: 2}
	if _, err := s.Submit(original, Action{}, Action{}); err != nil {
		t.Fatal(err)
	}
	valid := original
	valid.Timestamp = time.Unix(2, 0)
	for _, kind := range []string{"same-state-time", "node", "epoch", "config", "rank", "nonfinite"} {
		bad := valid
		switch kind {
		case "same-state-time":
			bad.Timestamp = original.Timestamp
		case "node":
			bad.NodeID++
		case "epoch":
			bad.Epoch = 0
		case "config":
			bad.CurrentConfigID = 0
		case "rank":
			bad.LastOrderedRank = 1
		case "nonfinite":
			bad.ThroughputTPS = math.NaN()
		}
		if sample, err := s.AccountObserved(FeedbackEvidenceV1{}, bad); err == nil || sample != nil {
			t.Fatal("invalid successor consumed original result", kind)
		}
	}
	if sample, err := s.AccountObserved(FeedbackEvidenceV1{}, valid); err != nil || sample == nil || len(sample.Results) != 1 {
		t.Fatal("valid result was lost after invalid observation", sample, err)
	}
}

func TestFeedbackPumpDeliversStoredSampleWhenSourceIsUnavailable(t *testing.T) {
	m := newEffectMachineV1()
	s, err := OpenIsolatedEffectsV2(filepath.Join(t.TempDir(), "effects"), "fresh-test", m, "runtime", FeedbackContractV1{History: "fresh-test"}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	observer, source, sink := &successorObserver{}, &successorSource{}, &successorSink{fail: true}
	c := NewController(Config{}, observer, &recordingActuator{}, &outcomePolicyProbe{}, DefaultGuardrails())
	if err := c.AttachIsolatedEffectsV2(s, source, sink); err != nil {
		t.Fatal(err)
	}
	if err := c.Tick(); err != nil {
		t.Fatal(err)
	}
	if err := c.PumpEffectsFeedbackV1(); err == nil {
		t.Fatal("missing receiver failure")
	}
	sink.fail = false
	source.err = errors.New("new evidence unavailable")
	if err := c.PumpEffectsFeedbackV1(); !errors.Is(err, source.err) || len(sink.samples) != 2 ||
		!bytes.Equal(sink.samples[0], sink.samples[1]) || observer.count != 2 {
		t.Fatal("stored feedback blocked by unrelated new evidence", err)
	}
}
