// Copyright 2026 Evolv-BFT Project
// Adversarial stress test suite for Pacemaker and arbitrary precision ViewID.

package pacemaker

import (
	"bytes"
	"crypto/rand"
	"encoding/gob"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"sync"
	"testing"
	"time"

	"evolvbft/evolvbft/types"
)

// TestPacemakerAdversarialInputsExceeding2to64 tests views far exceeding 2^64:
// 2^64 + 10^18, 10^50, 10^100, 2^256-1, 2^256.
func TestPacemakerAdversarialInputsExceeding2to64(t *testing.T) {
	validators := []uint64{101, 202, 303, 404, 505, 606, 707}
	n := uint64(len(validators))
	const laneID = uint64(3)

	twoTo64 := new(big.Int).Lsh(big.NewInt(1), 64)
	tenTo18 := new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)
	two64Plus1018 := new(big.Int).Add(twoTo64, tenTo18)

	tenTo50 := new(big.Int).Exp(big.NewInt(10), big.NewInt(50), nil)
	tenTo100 := new(big.Int).Exp(big.NewInt(10), big.NewInt(100), nil)

	twoTo256Minus1 := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	twoTo256 := new(big.Int).Lsh(big.NewInt(1), 256)

	testCases := []struct {
		name string
		val  *big.Int
	}{
		{"2^64 + 10^18", two64Plus1018},
		{"10^50", tenTo50},
		{"10^100", tenTo100},
		{"2^256 - 1", twoTo256Minus1},
		{"2^256", twoTo256},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			strVal := tc.val.String()
			var vid types.ViewID
			if err := vid.UnmarshalText([]byte(strVal)); err != nil {
				t.Fatalf("failed to unmarshal ViewID for %s: %v", tc.name, err)
			}

			// Verify string equality
			if vid.String() != strVal {
				t.Fatalf("mismatch string: got %s, want %s", vid.String(), strVal)
			}

			// Instantiate pacemaker with this view
			pm := NewPacemakerWithView(validators, 1000, laneID, vid)

			// 1. GetCurrentViewID
			curID := pm.GetCurrentViewID()
			if !curID.Equal(vid) {
				t.Fatalf("GetCurrentViewID mismatch: got %s, want %s", curID.String(), vid.String())
			}

			// 2. Legacy GetCurrentView must clamp to math.MaxUint64 without panic
			legacyView := pm.GetCurrentView()
			if legacyView != math.MaxUint64 {
				t.Fatalf("legacy view should clamp to math.MaxUint64 (%d), got %d", uint64(math.MaxUint64), legacyView)
			}

			// 3. Checked GetCurrentViewUint64 must return error without panic
			if _, err := pm.GetCurrentViewUint64(); err == nil {
				t.Fatalf("expected error from GetCurrentViewUint64 for value > 2^64")
			}

			// 4. Deterministic leader election verification against manual big.Int modulo oracle
			vMod := new(big.Int).Mod(tc.val, big.NewInt(int64(n))).Uint64()
			expectedIndex := ((vMod + n - 1)%n + laneID%n) % n
			expectedLeader := validators[expectedIndex]

			leaderID := pm.GetLeaderID(vid)
			if leaderID != expectedLeader {
				t.Fatalf("GetLeaderID(%s) = %d, expected %d", strVal, leaderID, expectedLeader)
			}

			leaderViaStr := pm.GetLeader(strVal)
			if leaderViaStr != expectedLeader {
				t.Fatalf("GetLeader(string %s) = %d, expected %d", strVal, leaderViaStr, expectedLeader)
			}

			// 5. Advance view using ViewID
			succVal := new(big.Int).Add(tc.val, big.NewInt(1))
			ok := pm.AdvanceViewID(vid)
			if !ok {
				t.Fatalf("AdvanceViewID failed for %s", tc.name)
			}
			newCur := pm.GetCurrentViewID()
			if newCur.String() != succVal.String() {
				t.Fatalf("advanced view mismatch: got %s, want %s", newCur.String(), succVal.String())
			}

			// 6. Advance view again using string
			succVal2 := new(big.Int).Add(succVal, big.NewInt(1))
			ok = pm.AdvanceView(newCur.String())
			if !ok {
				t.Fatalf("AdvanceView string failed for %s", tc.name)
			}
			if pm.GetCurrentViewID().String() != succVal2.String() {
				t.Fatalf("advanced view 2 mismatch: got %s, want %s", pm.GetCurrentViewID().String(), succVal2.String())
			}
		})
	}
}

// TestPacemakerAdversarialInvalidInputs tests malformed, boundary, and negative inputs.
func TestPacemakerAdversarialInvalidInputs(t *testing.T) {
	validators := []uint64{1, 2, 3}
	pm := NewPacemaker(validators, 1000)

	invalidInputs := []any{
		-1,
		-999999999,
		int64(-1),
		int32(-5),
		int16(-10),
		int8(-1),
		"",
		"   ",
		"invalid_string",
		"12.345",
		"-100",
		"0123", // Non-canonical leading zero
		"00",
		nil,
		(*types.ViewID)(nil),
		struct{ X int }{X: 1},
		[]byte{1, 2, 3},
		math.NaN(),
	}

	for _, input := range invalidInputs {
		t.Run(fmt.Sprintf("%v", input), func(t *testing.T) {
			// Must return false, not panic
			ok := pm.AdvanceView(input)
			if ok {
				t.Errorf("AdvanceView unexpectedly accepted invalid input: %v", input)
			}

			// GetLeader must return 0, not panic
			leader := pm.GetLeader(input)
			if leader != 0 {
				t.Errorf("GetLeader unexpectedly returned %d for invalid input: %v", leader, input)
			}
		})
	}
}

// TestPacemakerConcurrentViewAdvancementStress stress-tests concurrent view advancements
// racing across the 2^64 threshold.
func TestPacemakerConcurrentBoundaryProgressionStress(t *testing.T) {
	validators := []uint64{10, 20, 30, 40, 50}
	twoTo64 := new(big.Int).Lsh(big.NewInt(1), 64)
	startVal := new(big.Int).Sub(twoTo64, big.NewInt(200)) // start 200 before 2^64

	var startView types.ViewID
	if err := startView.UnmarshalText([]byte(startVal.String())); err != nil {
		t.Fatalf("failed to unmarshal startView: %v", err)
	}

	pm := NewPacemakerWithView(validators, 50, 1, startView)
	pm.Start()

	const numAdvancers = 10
	const stepsPerAdvancer = 40
	var wg sync.WaitGroup
	wg.Add(numAdvancers)

	for a := 0; a < numAdvancers; a++ {
		workerID := a
		go func() {
			defer wg.Done()
			for s := 0; s < stepsPerAdvancer; s++ {
				cur := pm.GetCurrentViewID()
				if workerID%2 == 0 {
					pm.AdvanceViewID(cur)
				} else {
					pm.AdvanceView(cur.String())
				}

				_ = pm.GetCurrentView()
				_ = pm.GetLeaderID(cur)
				_ = pm.GetLeader(cur.String())

				if s%10 == 0 {
					pm.SetTimeout(time.Duration(30+s) * time.Millisecond)
				}
			}
		}()
	}

	// Concurrent timeout channel drainer
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			case vid := <-pm.TimeoutChanID():
				_ = vid.String()
			case u := <-pm.TimeoutChan():
				_ = u
			}
		}
	}()

	wg.Wait()
	close(done)

	// Final view must be strictly greater than 2^64
	two64ID := types.ViewIDFromUint64(math.MaxUint64).Succ()
	finalView := pm.GetCurrentViewID()
	if finalView.Cmp(two64ID) <= 0 {
		t.Fatalf("final view %s did not advance beyond 2^64 (%s)", finalView.String(), two64ID.String())
	}
}

// TestPacemakerHighMagnitudeConcurrentStress stress-tests at 10^50 with multiple goroutines.
func TestPacemakerHighMagnitudeConcurrentStress(t *testing.T) {
	validators := []uint64{1, 2, 3, 4, 5, 6, 7}
	tenTo50 := new(big.Int).Exp(big.NewInt(10), big.NewInt(50), nil)

	var startView types.ViewID
	if err := startView.UnmarshalText([]byte(tenTo50.String())); err != nil {
		t.Fatalf("failed to unmarshal startView: %v", err)
	}

	pm := NewPacemakerWithView(validators, 100, 2, startView)

	const workers = 8
	const ops = 50
	var wg sync.WaitGroup
	wg.Add(workers)

	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for i := 0; i < ops; i++ {
				cur := pm.GetCurrentViewID()
				pm.AdvanceViewID(cur)
				_ = pm.GetLeaderID(cur)
				_ = pm.GetCurrentView()
			}
		}()
	}

	wg.Wait()

	finalView := pm.GetCurrentViewID()
	if finalView.Cmp(startView) <= 0 {
		t.Fatalf("view did not advance at 10^50: start %s, final %s", startView.String(), finalView.String())
	}
}

// TestPacemakerModUint64OracleDifferential differential tests ViewID.ModUint64 against math/big.
func TestPacemakerModUint64OracleDifferential(t *testing.T) {
	divisors := []uint64{1, 2, 3, 4, 7, 10, 16, 100, 256, 1024, 65535, 65536,
		uint64(math.MaxUint32), uint64(math.MaxUint32) + 1,
		uint64(math.MaxUint64 - 1), uint64(math.MaxUint64)}

	// Test deterministic fixed boundary values
	fixedValues := []*big.Int{
		big.NewInt(0),
		big.NewInt(1),
		big.NewInt(255),
		big.NewInt(256),
		new(big.Int).Lsh(big.NewInt(1), 64),                                  // 2^64
		new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 64), big.NewInt(1)), // 2^64 + 1
		new(big.Int).Exp(big.NewInt(10), big.NewInt(50), nil),                // 10^50
		new(big.Int).Exp(big.NewInt(10), big.NewInt(100), nil),               // 10^100
	}

	for _, val := range fixedValues {
		var vid types.ViewID
		if val.Sign() > 0 {
			if err := vid.UnmarshalText([]byte(val.String())); err != nil {
				t.Fatalf("unmarshal error: %v", err)
			}
		}
		for _, d := range divisors {
			expected := new(big.Int).Mod(val, new(big.Int).SetUint64(d)).Uint64()
			actual, err := vid.ModUint64(d)
			if err != nil {
				t.Fatalf("ModUint64(%d) returned error: %v", d, err)
			}
			if actual != expected {
				t.Fatalf("ModUint64 mismatch for %s %% %d: got %d, want %d", val.String(), d, actual, expected)
			}
		}
	}

	// Randomized testing: 500 random large numbers up to 512 bits
	for i := 0; i < 500; i++ {
		randVal, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 512))
		if err != nil {
			t.Fatalf("rand failed: %v", err)
		}
		var vid types.ViewID
		if randVal.Sign() > 0 {
			if err := vid.UnmarshalText([]byte(randVal.String())); err != nil {
				t.Fatalf("unmarshal error: %v", err)
			}
		}

		for _, d := range divisors {
			expected := new(big.Int).Mod(randVal, new(big.Int).SetUint64(d)).Uint64()
			actual, err := vid.ModUint64(d)
			if err != nil {
				t.Fatalf("ModUint64(%d) returned error: %v", d, err)
			}
			if actual != expected {
				t.Fatalf("ModUint64 random mismatch for %s %% %d: got %d, want %d", randVal.String(), d, actual, expected)
			}
		}
	}
}

// TestPacemakerJSONAndGobSerialization ensures arbitrary large ViewIDs serialize/deserialize exactly.
func TestPacemakerJSONAndGobSerialization(t *testing.T) {
	testStrings := []string{
		"0",
		"1",
		"18446744073709551615", // 2^64 - 1
		"18446744073709551616", // 2^64
		"19446744073709551616", // 2^64 + 10^18
		"100000000000000000000000000000000000000000000000000", // 10^50
	}

	for _, s := range testStrings {
		t.Run("JSON_"+s, func(t *testing.T) {
			var vid types.ViewID
			if err := vid.UnmarshalText([]byte(s)); err != nil {
				t.Fatalf("UnmarshalText failed: %v", err)
			}

			// JSON marshal
			data, err := json.Marshal(vid)
			if err != nil {
				t.Fatalf("MarshalJSON failed: %v", err)
			}
			if string(data) != s {
				t.Fatalf("JSON mismatch: got %s, want %s", string(data), s)
			}

			// JSON unmarshal
			var unmarshaled types.ViewID
			if err := json.Unmarshal(data, &unmarshaled); err != nil {
				t.Fatalf("UnmarshalJSON failed: %v", err)
			}
			if !unmarshaled.Equal(vid) {
				t.Fatalf("unmarshaled mismatch: got %s, want %s", unmarshaled.String(), vid.String())
			}
		})

		t.Run("Gob_"+s, func(t *testing.T) {
			var vid types.ViewID
			if err := vid.UnmarshalText([]byte(s)); err != nil {
				t.Fatalf("UnmarshalText failed: %v", err)
			}

			var buf bytes.Buffer
			enc := gob.NewEncoder(&buf)
			if err := enc.Encode(vid); err != nil {
				t.Fatalf("Gob encode failed: %v", err)
			}

			var decoded types.ViewID
			dec := gob.NewDecoder(&buf)
			if err := dec.Decode(&decoded); err != nil {
				t.Fatalf("Gob decode failed: %v", err)
			}
			if !decoded.Equal(vid) {
				t.Fatalf("Gob decoded mismatch: got %s, want %s", decoded.String(), vid.String())
			}
		})
	}
}
