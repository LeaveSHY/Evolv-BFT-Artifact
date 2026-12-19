package adaptive

import "errors"

// AttachIsolatedEffectsV1 must precede the first tick. Production constructors
// never call it. A legacy history cannot be upgraded by attaching a journal.
func (c *Controller) AttachIsolatedEffectsV1(effects *EffectsV1, source FeedbackSourceV1, sink FeedbackSinkV1) error {
	c.tickMu.Lock()
	defer c.tickMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if effects == nil || c.started || c.epochCounter != 0 || c.effectsV1 != nil {
		return ErrEffectConflictV1
	}
	c.effectsV1, c.feedbackSourceV1, c.feedbackSinkV1 = effects, source, sink
	return nil
}

func (c *Controller) LastEffectV1() EffectResultV1 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	r := c.lastEffectV1
	r.Receipts = append([]EffectReceiptV1(nil), r.Receipts...)
	return r
}

// PumpEffectsFeedbackV1 runs separately from ordered execution and Tick. Source
// or receiver waiting therefore holds no business execution/actuation lock.
func (c *Controller) PumpEffectsFeedbackV1() error {
	c.mu.RLock()
	e, s, k, observer := c.effectsV1, c.feedbackSourceV1, c.feedbackSinkV1, c.observer
	c.mu.RUnlock()
	if e == nil || s == nil || k == nil {
		return ErrEffectUnsupportedV1
	}
	input, err := s.CollectFeedbackV1()
	if err != nil {
		// A temporarily unavailable source must not strand an existing durable
		// outbox sample whose receiver is available again.
		return errors.Join(err, e.Deliver(k))
	}
	if e.formatVersion() == EffectsVersionV2 {
		if observer == nil {
			return ErrEffectUnsupportedV1
		}
		_, err = e.AccountObservedV2(input, observer.Observe())
	} else {
		_, err = e.Account(input)
	}
	if err != nil {
		return errors.Join(err, e.Deliver(k))
	}
	return e.Deliver(k)
}
