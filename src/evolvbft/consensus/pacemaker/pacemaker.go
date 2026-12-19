// Copyright 2024 Evolv-BFT Project
// Licensed under Apache License 2.0

package pacemaker

import (
	"fmt"
	"math"
	"sync"
	"time"

	"evolvbft/evolvbft/types"
)

var logger = struct {
	Info func(format string, args ...interface{})
}{
	Info: func(format string, args ...interface{}) { fmt.Printf(format+"\n", args...) },
}

// LeaderSelector is a function that selects a leader for a given uint64 view.
// Provided for backward compatibility with existing engine callers.
type LeaderSelector func(view uint64) uint64

// ViewIDLeaderSelector is a function that selects a leader for a given types.ViewID.
// It supports arbitrarily large view numbers without uint64 truncation.
type ViewIDLeaderSelector func(view types.ViewID) uint64

// Pacemaker manages views and leader election with arbitrary precision view identifiers,
// guaranteeing infinite execution liveness without wrapping or shutdown clamps.
type Pacemaker struct {
	mu sync.RWMutex

	currentView types.ViewID // Unbounded big.Int view identifier
	validators  []uint64     // List of validator IDs
	laneID      uint64       // Lane offset for round-robin diversity

	// Dynamic leader selection
	leaderSelector       LeaderSelector
	viewIDLeaderSelector ViewIDLeaderSelector

	// Timeouts
	viewTimeout time.Duration
	timer       *time.Timer
	timerToken  *timeoutToken

	// Channels
	timeoutChan       chan uint64       // Backward-compatible channel
	timeoutViewIDChan chan types.ViewID // Primary unbounded ViewID channel
}

// timeoutToken identifies one timer arm, including resets within the same view.
type timeoutToken struct {
	view types.ViewID
}

// NewPacemaker creates a new pacemaker with laneID=0 (default for tests).
func NewPacemaker(validators []uint64, timeoutMs int64) *Pacemaker {
	return NewPacemakerWithLane(validators, timeoutMs, 0)
}

// NewPacemakerWithLane creates a new pacemaker bound to a specific lane.
// The laneID is used as an offset in round-robin leader selection so that
// different lanes elect different leaders even without a random beacon.
func NewPacemakerWithLane(validators []uint64, timeoutMs int64, laneID uint64) *Pacemaker {
	return NewPacemakerWithView(validators, timeoutMs, laneID, types.ViewIDFromUint64(1))
}

// NewPacemakerWithView creates a new pacemaker starting at a specific ViewID.
func NewPacemakerWithView(validators []uint64, timeoutMs int64, laneID uint64, initialView types.ViewID) *Pacemaker {
	if initialView.IsZero() {
		initialView = types.ViewIDFromUint64(1)
	}
	pm := &Pacemaker{
		currentView:       initialView,
		validators:        validators,
		laneID:            laneID,
		viewTimeout:       time.Duration(timeoutMs) * time.Millisecond,
		timeoutChan:       make(chan uint64, 10),
		timeoutViewIDChan: make(chan types.ViewID, 10),
	}
	return pm
}

// Start starts the pacemaker timer.
func (pm *Pacemaker) Start() {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	pm.startTimer()
	logger.Info("Pacemaker started at View %s", pm.currentView.String())
}

func (pm *Pacemaker) startTimer() {
	if pm.timer != nil {
		pm.timer.Stop()
	}

	token := &timeoutToken{view: pm.currentView}
	pm.timerToken = token
	pm.timer = time.AfterFunc(pm.viewTimeout, func() { pm.emitTimeout(token) })
}

func (pm *Pacemaker) emitTimeout(token *timeoutToken) {
	pm.mu.RLock()
	current := token != nil && token == pm.timerToken && token.view.Equal(pm.currentView)
	pm.mu.RUnlock()
	if current {
		// Primary unbounded ViewID channel: delivers the exact view without any 64-bit truncation.
		select {
		case pm.timeoutViewIDChan <- token.view:
		default:
		}

		// Deprecated: Delivery to legacy 64-bit timeout channel. Truncating to math.MaxUint64 is
		// retained strictly for backward compatibility with deprecated uint64 consumers. All modern
		// consensus event loops MUST subscribe to GetTimeoutViewIDChannel() to prevent
		// busy-wait deadlocks across the 2^64-1 boundary.
		if u, err := token.view.Uint64(); err == nil {
			select {
			case pm.timeoutChan <- u:
			default:
			}
		} else {
			select {
			case pm.timeoutChan <- math.MaxUint64:
			default:
			}
		}
	}
}

// toViewID safely normalizes supported input representations into a types.ViewID.
func toViewID(v any) (types.ViewID, bool) {
	switch val := v.(type) {
	case types.ViewID:
		return val, true
	case *types.ViewID:
		if val == nil {
			return types.ViewID{}, false
		}
		return *val, true
	case uint64:
		return types.ViewIDFromUint64(val), true
	case int:
		if val < 0 {
			return types.ViewID{}, false
		}
		return types.ViewIDFromUint64(uint64(val)), true
	case int64:
		if val < 0 {
			return types.ViewID{}, false
		}
		return types.ViewIDFromUint64(uint64(val)), true
	case uint:
		return types.ViewIDFromUint64(uint64(val)), true
	case uint32:
		return types.ViewIDFromUint64(uint64(val)), true
	case uint16:
		return types.ViewIDFromUint64(uint64(val)), true
	case uint8:
		return types.ViewIDFromUint64(uint64(val)), true
	case int32:
		if val < 0 {
			return types.ViewID{}, false
		}
		return types.ViewIDFromUint64(uint64(val)), true
	case int16:
		if val < 0 {
			return types.ViewID{}, false
		}
		return types.ViewIDFromUint64(uint64(val)), true
	case int8:
		if val < 0 {
			return types.ViewID{}, false
		}
		return types.ViewIDFromUint64(uint64(val)), true
	case string:
		var vid types.ViewID
		if err := vid.UnmarshalText([]byte(val)); err == nil {
			return vid, true
		}
		return types.ViewID{}, false
	default:
		return types.ViewID{}, false
	}
}

// GetCurrentViewID returns the current view as types.ViewID.
// This is the primary API supporting unbounded view execution.
func (pm *Pacemaker) GetCurrentViewID() types.ViewID {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	return pm.currentView
}

// GetCurrentView returns the current view as uint64 for backward compatibility.
// Deprecated: Use GetCurrentViewID() instead to support unbounded views without truncation at math.MaxUint64.
// If the view exceeds math.MaxUint64, it returns math.MaxUint64.
func (pm *Pacemaker) GetCurrentView() uint64 {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	v, err := pm.currentView.Uint64()
	if err != nil {
		return math.MaxUint64
	}
	return v
}

// GetCurrentViewUint64 returns the current view as uint64, or an error if it overflows.
func (pm *Pacemaker) GetCurrentViewUint64() (uint64, error) {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	return pm.currentView.Uint64()
}

// GetLeader returns the leader for a given view.
// It accepts types.ViewID, uint64, or integer constants, converting to types.ViewID internally.
func (pm *Pacemaker) GetLeader(view any) uint64 {
	vID, ok := toViewID(view)
	if !ok {
		return 0
	}
	return pm.GetLeaderID(vID)
}

// GetLeaderID returns the deterministic leader for a given types.ViewID.
// It uses arbitrary precision modular arithmetic, preventing any uint64 overflow.
func (pm *Pacemaker) GetLeaderID(view types.ViewID) uint64 {
	pm.mu.RLock()
	defer pm.mu.RUnlock()

	if len(pm.validators) == 0 {
		return 0
	}
	if view.IsZero() {
		view = types.ViewIDFromUint64(1)
	}

	// Dynamic leader selection:
	if pm.viewIDLeaderSelector != nil {
		return pm.viewIDLeaderSelector(view)
	}
	if pm.leaderSelector != nil {
		if u, err := view.Uint64(); err == nil {
			return pm.leaderSelector(u)
		}
		vMod, _ := view.ModUint64(math.MaxUint64)
		return pm.leaderSelector(vMod)
	}

	// Fallback: static round-robin with lane offset for multi-leader diversity.
	// Piecewise modulo arithmetic using ViewID.ModUint64 to prevent any overflow.
	n := uint64(len(pm.validators))
	vMod, _ := view.ModUint64(n)
	index := ((vMod+n-1)%n + pm.laneID%n) % n
	return pm.validators[index]
}

// AdvanceView moves to the next view.
// It accepts types.ViewID, uint64, or integer constants, converting to types.ViewID internally.
// It eliminates the math.MaxUint64 shutdown clamp / halt logic and allows infinite view advancement.
func (pm *Pacemaker) AdvanceView(qcView any) bool {
	vID, ok := toViewID(qcView)
	if !ok {
		return false
	}
	return pm.AdvanceViewID(vID)
}

// AdvanceViewID moves to the next view using types.ViewID.
// It eliminates the math.MaxUint64 shutdown clamp / halt logic and
// advances views via ViewID.Succ() arbitrarily large without wrapping or halting,
// guaranteeing infinite execution liveness.
func (pm *Pacemaker) AdvanceViewID(qcView types.ViewID) bool {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	if qcView.Cmp(pm.currentView) >= 0 {
		pm.currentView = qcView.Succ()
		pm.startTimer()
		logger.Info("Advanced to View %s", pm.currentView.String())
		return true
	}
	return false
}

// AdvanceViewUint64 moves to the next view using a uint64 QC view.
func (pm *Pacemaker) AdvanceViewUint64(qcView uint64) bool {
	return pm.AdvanceViewID(types.ViewIDFromUint64(qcView))
}

// TimeoutChan returns the backward-compatible timeout channel (uint64).
// Deprecated: Use GetTimeoutViewIDChannel() instead to avoid truncation at math.MaxUint64.
func (pm *Pacemaker) TimeoutChan() <-chan uint64 {
	return pm.timeoutChan
}

// GetTimeoutViewIDChannel returns the primary unbounded ViewID timeout channel.
func (pm *Pacemaker) GetTimeoutViewIDChannel() <-chan types.ViewID {
	return pm.timeoutViewIDChan
}

// TimeoutChanID returns the primary timeout channel delivering types.ViewID (backward-compatible alias).
func (pm *Pacemaker) TimeoutChanID() <-chan types.ViewID {
	return pm.timeoutViewIDChan
}

// SetTimeout dynamically adjusts the view timeout duration.
func (pm *Pacemaker) SetTimeout(d time.Duration) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	if d > 0 {
		pm.viewTimeout = d
	}
}

// UpdateValidators replaces the validator set used for leader selection.
// Called during epoch transitions or dynamic membership changes.
func (pm *Pacemaker) UpdateValidators(validators []uint64) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	pm.validators = validators
}

// SetLeaderSelector sets the legacy dynamic leader selection function.
// When set, GetLeader() uses this function instead of static round-robin.
// Pass nil to revert to round-robin.
func (pm *Pacemaker) SetLeaderSelector(fn LeaderSelector) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	pm.leaderSelector = fn
	pm.viewIDLeaderSelector = nil
}

// SetViewIDLeaderSelector sets the primary dynamic leader selection function using types.ViewID.
// When set, GetLeaderID() / GetLeader() uses this function instead of static round-robin.
// Pass nil to revert to round-robin.
func (pm *Pacemaker) SetViewIDLeaderSelector(fn ViewIDLeaderSelector) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	pm.viewIDLeaderSelector = fn
	pm.leaderSelector = nil
}
