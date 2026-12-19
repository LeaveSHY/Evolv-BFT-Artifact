package pacemaker

import (
	"math"
	"sync"
	"testing"
	"time"

	"evolvbft/evolvbft/types"
)

func TestPacemakerLaneOffsetDiversifiesLeaders(t *testing.T) {
	validators := []uint64{10, 20, 30, 40}
	const view = 1

	// Create 4 pacemakers on lanes 0-3.  Without beacon (leaderSelector=nil),
	// round-robin with lane offset should give different leaders.
	leaders := make(map[uint64]bool)
	for lane := uint64(0); lane < 4; lane++ {
		pm := NewPacemakerWithLane(validators, 1000, lane)
		l := pm.GetLeader(view)
		leaders[l] = true
	}
	// 4 lanes, 4 validators → all 4 should be different
	if len(leaders) != 4 {
		t.Errorf("expected 4 distinct leaders for 4 lanes with 4 validators, got %d", len(leaders))
	}
}

func TestPacemakerLane0BackwardCompatible(t *testing.T) {
	validators := []uint64{1, 2, 3}

	pm0 := NewPacemaker(validators, 1000)            // lane=0 (default)
	pmL := NewPacemakerWithLane(validators, 1000, 0) // explicit lane=0

	for v := uint64(1); v <= 10; v++ {
		a := pm0.GetLeader(v)
		b := pmL.GetLeader(v)
		if a != b {
			t.Errorf("view %d: NewPacemaker and NewPacemakerWithLane(0) disagree: %d vs %d", v, a, b)
		}
	}
}

func TestPacemakerLeaderSelectorOverridesRoundRobin(t *testing.T) {
	validators := []uint64{10, 20, 30}
	pm := NewPacemakerWithLane(validators, 1000, 1)

	// Set a custom leader selector that always returns 99.
	pm.SetLeaderSelector(func(view uint64) uint64 { return 99 })

	for v := uint64(1); v <= 5; v++ {
		if l := pm.GetLeader(v); l != 99 {
			t.Errorf("view %d: expected custom selector result 99, got %d", v, l)
		}
	}
}

func TestPacemakerInfiniteLivenessAcrossMaxUint64(t *testing.T) {
	validators := []uint64{101, 202, 303}
	pm := NewPacemaker(validators, 1000)

	// Advance to math.MaxUint64 - 1
	maxU := uint64(math.MaxUint64)
	ok := pm.AdvanceView(maxU - 1)
	if !ok {
		t.Fatal("failed to advance to math.MaxUint64 - 1")
	}
	if v := pm.GetCurrentView(); v != maxU {
		t.Fatalf("expected view math.MaxUint64, got %d", v)
	}

	// Advance across math.MaxUint64 threshold:
	// Prior implementation halted with:
	// if qcView == math.MaxUint64 || pm.currentView == math.MaxUint64 { return false }
	// The new implementation must advance without halting or clamping!
	ok = pm.AdvanceView(maxU)
	if !ok {
		t.Fatal("AdvanceView at math.MaxUint64 must NOT halt or clamp; infinite liveness required")
	}

	vid := pm.GetCurrentViewID()
	expectedStr := "18446744073709551616" // 2^64
	if vid.String() != expectedStr {
		t.Fatalf("expected view %s, got %s", expectedStr, vid.String())
	}

	// Legacy getter clamps to MaxUint64 without panic
	if v := pm.GetCurrentView(); v != math.MaxUint64 {
		t.Fatalf("expected clamped uint64 %d, got %d", maxU, v)
	}

	// Checked conversion reports overflow
	if _, err := pm.GetCurrentViewUint64(); err == nil {
		t.Fatal("expected error from GetCurrentViewUint64 when view exceeds uint64")
	}

	// Continue advancing beyond 2^64
	ok = pm.AdvanceViewID(vid)
	if !ok {
		t.Fatal("failed to advance beyond 2^64")
	}
	expectedStr2 := "18446744073709551617" // 2^64 + 1
	if pm.GetCurrentViewID().String() != expectedStr2 {
		t.Fatalf("expected view %s, got %s", expectedStr2, pm.GetCurrentViewID().String())
	}
}

func TestPacemakerArbitraryLargeViewID(t *testing.T) {
	validators := []uint64{10, 20, 30}
	hugeViewStr := "99999999999999999999999999999999999999999999" // 44 digits
	var hugeView types.ViewID
	if err := hugeView.UnmarshalText([]byte(hugeViewStr)); err != nil {
		t.Fatalf("failed to parse huge view: %v", err)
	}

	pm := NewPacemakerWithView(validators, 1000, 0, hugeView)
	if pm.GetCurrentViewID().String() != hugeViewStr {
		t.Fatalf("initial huge view mismatch: got %s, want %s", pm.GetCurrentViewID().String(), hugeViewStr)
	}

	// Leader election with huge view works deterministically
	l1 := pm.GetLeaderID(hugeView)
	l2 := pm.GetLeader(hugeViewStr)
	if l1 != l2 || l1 == 0 {
		t.Fatalf("expected consistent leader from huge view, got l1=%d l2=%d", l1, l2)
	}

	// Advance huge view
	ok := pm.AdvanceView(hugeViewStr)
	if !ok {
		t.Fatal("failed to advance huge view")
	}
	expectedNext := hugeView.Succ().String()
	if pm.GetCurrentViewID().String() != expectedNext {
		t.Fatalf("expected view %s, got %s", expectedNext, pm.GetCurrentViewID().String())
	}
}

func TestPacemakerViewIDTimeoutChannels(t *testing.T) {
	validators := []uint64{1, 2, 3}
	// Start at 2^64
	startView := types.ViewIDFromUint64(math.MaxUint64).Succ()
	pm := NewPacemakerWithView(validators, 50, 0, startView)
	pm.Start()

	if pm.GetTimeoutViewIDChannel() != pm.TimeoutChanID() {
		t.Fatal("GetTimeoutViewIDChannel and TimeoutChanID alias mismatch")
	}

	// TimeoutChanID delivers exact ViewID
	select {
	case vid := <-pm.TimeoutChanID():
		if !vid.Equal(startView) {
			t.Fatalf("timeout ViewID mismatch: got %s, want %s", vid.String(), startView.String())
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("TimeoutChanID did not fire")
	}

	// TimeoutChan delivers clamped MaxUint64
	select {
	case u := <-pm.TimeoutChan():
		if u != math.MaxUint64 {
			t.Fatalf("expected clamped timeout view %d, got %d", uint64(math.MaxUint64), u)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("TimeoutChan did not fire")
	}
}

func TestPacemakerGetTimeoutViewIDChannel(t *testing.T) {
	validators := []uint64{10, 20, 30}
	// Test timeout delivery crossing 64-bit boundary (2^64 = 18446744073709551616)
	startView := types.ViewIDFromUint64(math.MaxUint64).Succ()
	pm := NewPacemakerWithView(validators, 40, 0, startView)
	pm.Start()

	timeoutChan := pm.GetTimeoutViewIDChannel()
	if timeoutChan == nil {
		t.Fatal("GetTimeoutViewIDChannel returned nil")
	}

	select {
	case vid := <-timeoutChan:
		expectedStr := "18446744073709551616"
		if vid.String() != expectedStr {
			t.Fatalf("expected view %s, got %s", expectedStr, vid.String())
		}
		if !vid.Equal(startView) {
			t.Fatalf("received ViewID does not match armed view")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("GetTimeoutViewIDChannel timed out waiting for event")
	}

	// Advance across boundary and trigger second timeout
	nextView := startView.Succ()
	if !pm.AdvanceViewID(startView) {
		t.Fatal("failed to advance view past 2^64")
	}

	select {
	case vid2 := <-timeoutChan:
		expectedStr2 := "18446744073709551617"
		if vid2.String() != expectedStr2 {
			t.Fatalf("expected view %s, got %s", expectedStr2, vid2.String())
		}
		if !vid2.Equal(nextView) {
			t.Fatalf("received ViewID does not match expected view %s", nextView.String())
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("GetTimeoutViewIDChannel timed out waiting for second event")
	}
}

func TestPacemakerGetTimeoutViewIDChannelHugeViewNoTruncation(t *testing.T) {
	validators := []uint64{1, 2, 3}
	hugeStr := "1234567890123456789012345678901234567890" // 40-digit view
	var hugeView types.ViewID
	if err := hugeView.UnmarshalText([]byte(hugeStr)); err != nil {
		t.Fatalf("failed to unmarshal huge view: %v", err)
	}

	pm := NewPacemakerWithView(validators, 30, 0, hugeView)
	pm.Start()

	ch := pm.GetTimeoutViewIDChannel()
	select {
	case vid := <-ch:
		if vid.String() != hugeStr {
			t.Fatalf("view string truncated or corrupted: expected %s, got %s", hugeStr, vid.String())
		}
		if !vid.Equal(hugeView) {
			t.Fatal("view equality check failed")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timeout channel did not fire for huge view")
	}
}

func TestPacemakerViewIDLeaderSelector(t *testing.T) {
	validators := []uint64{10, 20, 30}
	pm := NewPacemaker(validators, 1000)

	pm.SetViewIDLeaderSelector(func(v types.ViewID) uint64 {
		if v.String() == "18446744073709551616" {
			return 777
		}
		return 888
	})

	maxSucc := types.ViewIDFromUint64(math.MaxUint64).Succ()
	if l := pm.GetLeaderID(maxSucc); l != 777 {
		t.Fatalf("expected custom view ID selector leader 777, got %d", l)
	}
	if l := pm.GetLeader(uint64(5)); l != 888 {
		t.Fatalf("expected custom view ID selector leader 888, got %d", l)
	}

	// Reverting by setting nil reverts to round-robin
	pm.SetViewIDLeaderSelector(nil)
	if l := pm.GetLeader(uint64(1)); l != validators[0] {
		t.Fatalf("expected round robin leader %d, got %d", validators[0], l)
	}
}

func TestPacemakerSmoothProgressionAcrossUint64Boundary(t *testing.T) {
	validators := []uint64{1, 2, 3, 4}
	pm := NewPacemaker(validators, 1000)

	// Step smoothly across math.MaxUint64 - 2 to math.MaxUint64 + 3
	base := uint64(math.MaxUint64) - 2
	ok := pm.AdvanceView(base)
	if !ok {
		t.Fatalf("failed to advance to base view")
	}

	// Now currentView is base + 1 = math.MaxUint64 - 1
	for step := 0; step < 5; step++ {
		cur := pm.GetCurrentViewID()
		ok := pm.AdvanceViewID(cur)
		if !ok {
			t.Fatalf("failed at step %d from view %s", step, cur.String())
		}
	}

	expectedStr := "18446744073709551619" // 2^64 + 3
	if pm.GetCurrentViewID().String() != expectedStr {
		t.Fatalf("expected view %s, got %s", expectedStr, pm.GetCurrentViewID().String())
	}
}

func TestPacemakerConcurrentBoundaryProgression(t *testing.T) {
	validators := []uint64{1, 2, 3, 4, 5}
	startView := types.ViewIDFromUint64(math.MaxUint64 - 50)
	pm := NewPacemakerWithView(validators, 1000, 2, startView)

	const numAdvancers = 4
	const stepsPerAdvancer = 30
	var wg sync.WaitGroup
	wg.Add(numAdvancers)

	for a := 0; a < numAdvancers; a++ {
		go func() {
			defer wg.Done()
			for s := 0; s < stepsPerAdvancer; s++ {
				cur := pm.GetCurrentViewID()
				pm.AdvanceViewID(cur)
				_ = pm.GetCurrentView()
				_ = pm.GetLeaderID(cur)
			}
		}()
	}

	// Concurrent readers
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				_ = pm.GetCurrentViewID()
				_ = pm.GetCurrentView()
				_ = pm.GetLeader(uint64(math.MaxUint64))
			}
		}
	}()

	wg.Wait()
	close(stop)

	// Final view must be strictly greater than math.MaxUint64
	maxViewID := types.ViewIDFromUint64(math.MaxUint64)
	if pm.GetCurrentViewID().Cmp(maxViewID) <= 0 {
		t.Fatalf("expected view to advance past math.MaxUint64, got %s", pm.GetCurrentViewID().String())
	}
}
