package adaptive

import (
	"sync/atomic"
	"testing"
	"time"
)

type outcomeRewardProbe struct{ calls atomic.Int32 }

func (r *outcomeRewardProbe) Compute(Observation, Action) RewardSignal {
	r.calls.Add(1)
	return RewardSignal{Total: 17, TeamReward: 17}
}

type outcomePolicyProbe struct{ feedback atomic.Int32 }

func (*outcomePolicyProbe) Name() string { return "outcome-probe" }
func (*outcomePolicyProbe) Decide(Observation) Action {
	return Action{MempoolMaxBatchTxs: 128}
}
func (p *outcomePolicyProbe) Feedback(TrajectorySample) error {
	p.feedback.Add(1)
	return nil
}

func TestProductionFeedbackRequiresDurableOutcome(t *testing.T) {
	p, reward, actuator := &outcomePolicyProbe{}, &outcomeRewardProbe{}, &recordingActuator{}
	c := NewController(Config{RequireDurableFeedback: true}, staticObserver{}, actuator, p, DefaultGuardrails())
	c.SetRewardModel(reward)
	if err := c.Tick(); err != nil {
		t.Fatal(err)
	}
	// Legacy Apply returning nil is not a durable business completion.
	if len(actuator.Applied()) != 1 || !c.LastDecision().Applied.Present {
		t.Fatal("control application was lost")
	}
	if reward.calls.Load() != 0 || p.feedback.Load() != 0 || c.LastDecision().Reward != 0 {
		t.Fatal("an unreceipted intention reached reward/training")
	}
}

func TestDeferredIntentionHasNoAppliedStageOrReward(t *testing.T) {
	p, reward, actuator := &outcomePolicyProbe{}, &outcomeRewardProbe{}, &recordingActuator{}
	c := NewController(Config{RequireDurableFeedback: true}, staticObserver{}, actuator, p, DefaultGuardrails())
	c.SetRewardModel(reward)
	c.SetEpochGate(NewEpochGate(EpochGateConfig{MinCooldownEpochs: 2, MaxPendingAge: time.Hour}))
	if err := c.Tick(); err != nil {
		t.Fatal(err)
	}
	if err := c.Tick(); err != nil {
		t.Fatal(err)
	}
	if len(actuator.Applied()) != 1 || c.LastDecision().Applied.Present || c.LastDecision().Reward != 0 {
		t.Fatal("deferred action was reported as applied/completed")
	}
	if reward.calls.Load() != 0 || p.feedback.Load() != 0 {
		t.Fatal("deferred intention reached reward/training")
	}
}
