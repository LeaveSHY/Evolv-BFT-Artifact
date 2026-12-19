// Copyright 2026 Evolv-BFT Project
// Independent adversarial challenge and stress harness for Go consensus runtime.
// Validates extreme ViewID boundaries (2^64-1, 2^64, 2^128), proposal validation,
// collector keys, leader rotation, timeout channel dispatch, and concurrency.

package hotstuff

import (
	"crypto/sha256"
	"fmt"
	"math"
	"math/big"
	"sync"
	"testing"
	"time"

	"evolvbft/evolvbft/consensus/pacemaker"
	octcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

// Helper to create big.Int ViewID from string
func viewIDFromBigStr(t *testing.T, s string) types.ViewID {
	t.Helper()
	var vid types.ViewID
	if err := vid.UnmarshalText([]byte(s)); err != nil {
		t.Fatalf("failed to unmarshal ViewID from string %q: %v", s, err)
	}
	return vid
}

func mustSubUint64(t *testing.T, v types.ViewID, delta uint64) types.ViewID {
	t.Helper()
	res, err := v.SubUint64(delta)
	if err != nil {
		t.Fatalf("SubUint64(%d) failed on %s: %v", delta, v, err)
	}
	return res
}

// 1. Extreme ViewID Values: Arithmetic, Comparisons, and Oracles
func TestAdversarialViewIDExtremeBoundariesArithmeticAndOracles(t *testing.T) {
	v0 := types.ViewIDFromUint64(0)
	v1 := types.ViewIDFromUint64(1)

	// 2^64 - 1
	v64Minus1 := types.ViewIDFromUint64(math.MaxUint64)

	// 2^64
	twoTo64 := new(big.Int).Lsh(big.NewInt(1), 64)
	v64 := viewIDFromBigStr(t, twoTo64.String())

	// 2^64 + 1
	twoTo64Plus1 := new(big.Int).Add(twoTo64, big.NewInt(1))
	v64Plus1 := viewIDFromBigStr(t, twoTo64Plus1.String())

	// 2^128 - 1
	twoTo128Minus1 := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))
	v128Minus1 := viewIDFromBigStr(t, twoTo128Minus1.String())

	// 2^128
	twoTo128 := new(big.Int).Lsh(big.NewInt(1), 128)
	v128 := viewIDFromBigStr(t, twoTo128.String())

	// 2^128 + 1
	twoTo128Plus1 := new(big.Int).Add(twoTo128, big.NewInt(1))
	v128Plus1 := viewIDFromBigStr(t, twoTo128Plus1.String())

	// 2^256
	twoTo256 := new(big.Int).Lsh(big.NewInt(1), 256)
	v256 := viewIDFromBigStr(t, twoTo256.String())

	// A. Strict Transitivity of Cmp
	ordered := []types.ViewID{v0, v1, v64Minus1, v64, v64Plus1, v128Minus1, v128, v128Plus1, v256}
	for i := 0; i < len(ordered); i++ {
		for j := 0; j < len(ordered); j++ {
			cmp := ordered[i].Cmp(ordered[j])
			if i < j && cmp >= 0 {
				t.Fatalf("expected ordered[%d] < ordered[%d], got cmp=%d", i, j, cmp)
			}
			if i == j && cmp != 0 {
				t.Fatalf("expected ordered[%d] == ordered[%d], got cmp=%d", i, j, cmp)
			}
			if i > j && cmp <= 0 {
				t.Fatalf("expected ordered[%d] > ordered[%d], got cmp=%d", i, j, cmp)
			}
		}
	}

	// B. Successor (Succ) Boundary Jumps
	if !v64Minus1.Succ().Equal(v64) {
		t.Fatalf("(2^64 - 1).Succ() != 2^64, got %s", v64Minus1.Succ())
	}
	if !v64.Succ().Equal(v64Plus1) {
		t.Fatalf("(2^64).Succ() != 2^64 + 1, got %s", v64.Succ())
	}
	if !v128Minus1.Succ().Equal(v128) {
		t.Fatalf("(2^128 - 1).Succ() != 2^128, got %s", v128Minus1.Succ())
	}
	if !v128.Succ().Equal(v128Plus1) {
		t.Fatalf("(2^128).Succ() != 2^128 + 1, got %s", v128.Succ())
	}

	// C. Subtraction (SubUint64) & Underflow Protection
	sub64_1, err := v64.SubUint64(1)
	if err != nil || !sub64_1.Equal(v64Minus1) {
		t.Fatalf("2^64 - 1 via SubUint64 failed: err=%v, got=%s, want=%s", err, sub64_1, v64Minus1)
	}

	sub64p1_1, err := v64Plus1.SubUint64(1)
	if err != nil || !sub64p1_1.Equal(v64) {
		t.Fatalf("(2^64 + 1) - 1 via SubUint64 failed: err=%v, got=%s, want=%s", err, sub64p1_1, v64)
	}

	sub64p1_2, err := v64Plus1.SubUint64(2)
	if err != nil || !sub64p1_2.Equal(v64Minus1) {
		t.Fatalf("(2^64 + 1) - 2 via SubUint64 failed: err=%v, got=%s, want=%s", err, sub64p1_2, v64Minus1)
	}

	sub128_1, err := v128.SubUint64(1)
	if err != nil || !sub128_1.Equal(v128Minus1) {
		t.Fatalf("2^128 - 1 via SubUint64 failed: err=%v, got=%s, want=%s", err, sub128_1, v128Minus1)
	}

	// Underflow tests
	if _, err := v0.SubUint64(1); err == nil {
		t.Fatalf("expected underflow error for 0 - 1")
	}
	if _, err := v1.SubUint64(2); err == nil {
		t.Fatalf("expected underflow error for 1 - 2")
	}

	// D. Addition (AddUint64)
	if add64_1 := v64Minus1.AddUint64(1); !add64_1.Equal(v64) {
		t.Fatalf("(2^64 - 1) + 1 via AddUint64 failed: got=%s, want=%s", add64_1, v64)
	}
	if add64_2 := v64Minus1.AddUint64(2); !add64_2.Equal(v64Plus1) {
		t.Fatalf("(2^64 - 1) + 2 via AddUint64 failed: got=%s, want=%s", add64_2, v64Plus1)
	}
	if add128_1 := v128Minus1.AddUint64(1); !add128_1.Equal(v128) {
		t.Fatalf("(2^128 - 1) + 1 via AddUint64 failed: got=%s, want=%s", add128_1, v128)
	}

	// E. CanonicalBytes Invariants
	cb64m1 := v64Minus1.CanonicalBytes()
	cb64 := v64.CanonicalBytes()
	cb128 := v128.CanonicalBytes()
	if len(cb64m1) != 8 {
		t.Fatalf("canonical bytes for 2^64-1 must be 8 bytes, got %d", len(cb64m1))
	}
	if len(cb64) != 9 {
		t.Fatalf("canonical bytes for 2^64 must be 9 bytes, got %d", len(cb64))
	}
	if len(cb128) != 17 {
		t.Fatalf("canonical bytes for 2^128 must be 17 bytes, got %d", len(cb128))
	}
}

// 2. Collector Key Collision Resistance across Extreme Views
func TestAdversarialCollectorKeyCollisionResistance(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)

	// Views covering 0, 1, 2^64-1, 2^64, 2^64+1, 2^128, 2^256
	views := []any{
		uint64(0),
		uint64(1),
		types.ViewIDFromUint64(0),
		types.ViewIDFromUint64(1),
		types.ViewIDFromUint64(math.MaxUint64),
		types.ViewIDFromUint64(math.MaxUint64).Succ(),
		types.ViewIDFromUint64(math.MaxUint64).Succ().Succ(),
		viewIDFromBigStr(t, new(big.Int).Lsh(big.NewInt(1), 128).String()),
		viewIDFromBigStr(t, new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1)).String()),
		viewIDFromBigStr(t, new(big.Int).Lsh(big.NewInt(1), 256).String()),
	}

	epochs := []uint64{0, 1, 2, math.MaxUint64}
	configs := []uint64{0, 1, 5, math.MaxUint64}
	lanes := []uint64{0, 1, 3}
	hashes := [][]byte{
		make([]byte, 32),
		sha256.New().Sum([]byte("blockA")),
		sha256.New().Sum([]byte("blockB")),
	}

	seenKeys := make(map[string]string)
	totalTuples := 0

	for _, v := range views {
		vid, _ := types.ToViewID(v)
		for _, ep := range epochs {
			for _, cfg := range configs {
				for _, lane := range lanes {
					for _, h := range hashes {
						key := engine.collectorKey(v, ep, cfg, lane, h)
						tupleDesc := fmt.Sprintf("View=%s,Epoch=%d,Config=%d,Lane=%d,Hash=%x", vid.String(), ep, cfg, lane, h[:4])

						if prevTuple, exists := seenKeys[key]; exists {
							if prevTuple != tupleDesc {
								t.Fatalf("FATAL COLLISION in collectorKey!\nKey: %s\nTuple 1: %s\nTuple 2: %s", key, prevTuple, tupleDesc)
							}
						} else {
							seenKeys[key] = tupleDesc
							totalTuples++
						}
					}
				}
			}
		}
	}

	t.Logf("Verified %d distinct collector keys with 0 collisions across boundary views", totalTuples)
}

// 3. Proposal Validation (validateProposalConstraint) at Extreme View Boundaries
func TestAdversarialProposalValidationAtExtremeViewBoundaries(t *testing.T) {
	engine, keypairs := buildEngineVoteHarness(t)

	twoTo64 := new(big.Int).Lsh(big.NewInt(1), 64)
	twoTo128 := new(big.Int).Lsh(big.NewInt(1), 128)

	v64Minus1 := types.ViewIDFromUint64(math.MaxUint64)
	v64 := viewIDFromBigStr(t, twoTo64.String())
	v64Plus1 := v64.Succ()
	v64Plus2 := v64Plus1.Succ()

	v128Minus1 := mustSubUint64(t, viewIDFromBigStr(t, twoTo128.String()), 1)
	v128 := viewIDFromBigStr(t, twoTo128.String())
	v128Plus1 := v128.Succ()
	v128Plus2 := v128Plus1.Succ()

	// Helper to make a syntactically valid block with given ViewID
	makeBlockForView := func(view types.ViewID, leaderID uint64, justifyQC *types.QuorumCertificate) *types.Block {
		blockHash := sha256.Sum256([]byte(fmt.Sprintf("block-at-%s", view.String())))
		parentHash := make([]byte, 32)
		if justifyQC != nil {
			parentHash = justifyQC.BlockHash
		}
		var viewUint uint64 = math.MaxUint64
		if u, err := view.Uint64(); err == nil {
			viewUint = u
		}
		blk := &types.Block{
			Height:            2,
			View:              viewUint,
			ViewID:            view,
			Hash:              blockHash[:],
			Parent:            parentHash,
			LeaderID:          leaderID,
			Epoch:             1,
			DeploymentVersion: 1,
			ConfigID:          1,
			LaneID:            0,
			Justify:           justifyQC,
		}
		blk.Hash = blk.ComputeHash()
		return blk
	}

	makeJustifyQC := func(qcView types.ViewID, blockHash []byte) *types.QuorumCertificate {
		var qcViewUint uint64 = math.MaxUint64
		if u, err := qcView.Uint64(); err == nil {
			qcViewUint = u
		}
		qc := &types.QuorumCertificate{
			BlockHash:         blockHash,
			View:              qcViewUint,
			ViewID:            qcView,
			DeploymentVersion: 1,
			Epoch:             1,
			ConfigID:          1,
			Lane:              0,
			Phase:             types.PhasePrepare,
			Signatures:        make(map[uint64][]byte, 3),
			NumSignatures:     3,
		}
		domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
		payload, err := types.QCSigningBytesForDomain(blockHash, qcView, domain)
		if err != nil {
			t.Fatalf("failed to get QC signing bytes: %v", err)
		}
		for _, id := range []uint64{0, 1, 2} {
			qc.Signatures[id] = octcrypto.Sign(payload, keypairs[id].PrivateKey)
		}
		qc.AggregatedSig = qc.CanonicalBeaconDigest()
		return qc
	}

	parentHash := make([]byte, 32)
	copy(parentHash, []byte("parent-block-hash"))

	// --- Case A: Engine at View 2^64 - 1 ---
	v64Minus2 := mustSubUint64(t, v64Minus1, 1)
	engine.pacemaker.AdvanceView(v64Minus2) // advance so currentView == v64Minus1
	if !engine.pacemaker.GetCurrentViewID().Equal(v64Minus1) {
		t.Fatalf("expected current view %s, got %s", v64Minus1, engine.pacemaker.GetCurrentViewID())
	}

	// 1. Proposal at currentView (2^64-1) with valid Justify at 2^64-2
	qc64m2 := makeJustifyQC(v64Minus2, parentHash)
	leader64m1 := engine.pacemaker.GetLeaderID(v64Minus1)
	bCurrent := makeBlockForView(v64Minus1, leader64m1, qc64m2)
	if ok, reason := engine.validateProposalConstraint(bCurrent); !ok {
		t.Fatalf("proposal at current view 2^64-1 falsely rejected: %s", reason)
	}

	// 2. Proposal at currentView.Succ() (2^64) with valid Justify at 2^64-1
	qc64m1 := makeJustifyQC(v64Minus1, parentHash)
	leader64 := engine.pacemaker.GetLeaderID(v64)
	bSucc := makeBlockForView(v64, leader64, qc64m1)
	if ok, reason := engine.validateProposalConstraint(bSucc); !ok {
		t.Fatalf("proposal at 2^64 (currentView.Succ()) falsely rejected: %s", reason)
	}

	// 3. Stale proposal at 2^64-3: blockView.Succ() = 2^64-2 < currentView (2^64-1)
	v64Minus3 := mustSubUint64(t, v64Minus1, 2)
	qc64m3 := makeJustifyQC(v64Minus3, parentHash)
	bStale := makeBlockForView(v64Minus3, engine.pacemaker.GetLeaderID(v64Minus3), qc64m3)
	if ok, reason := engine.validateProposalConstraint(bStale); ok || reason != "proposal_stale_view" {
		t.Fatalf("expected proposal_stale_view for view 2^64-3, got ok=%v, reason=%s", ok, reason)
	}

	// 4. Future proposal at 2^64+1: should be rejected with proposal_future_view
	bFuture := makeBlockForView(v64Plus1, engine.pacemaker.GetLeaderID(v64Plus1), qc64m1)
	if ok, reason := engine.validateProposalConstraint(bFuture); ok || reason != "proposal_future_view" {
		t.Fatalf("expected proposal_future_view for 2^64+1, got ok=%v, reason=%s", ok, reason)
	}

	// --- Case B: Engine at View 2^64 ---
	engine.pacemaker.AdvanceView(v64Minus1) // moves currentView to 2^64
	if !engine.pacemaker.GetCurrentViewID().Equal(v64) {
		t.Fatalf("expected current view 2^64, got %s", engine.pacemaker.GetCurrentViewID())
	}

	// Proposal at 2^64: must pass
	if ok, reason := engine.validateProposalConstraint(bSucc); !ok {
		t.Fatalf("proposal at view 2^64 falsely rejected when engine at 2^64: %s", reason)
	}

	// Proposal at 2^64+1: must pass (next view proposal)
	leader64p1 := engine.pacemaker.GetLeaderID(v64Plus1)
	qc64 := makeJustifyQC(v64, parentHash)
	b64p1 := makeBlockForView(v64Plus1, leader64p1, qc64)
	if ok, reason := engine.validateProposalConstraint(b64p1); !ok {
		t.Fatalf("proposal at 2^64+1 falsely rejected when engine at 2^64: %s", reason)
	}

	// Future proposal at 2^64+2: must be rejected
	b64p2 := makeBlockForView(v64Plus2, engine.pacemaker.GetLeaderID(v64Plus2), qc64)
	if ok, reason := engine.validateProposalConstraint(b64p2); ok || reason != "proposal_future_view" {
		t.Fatalf("expected proposal_future_view for 2^64+2, got ok=%v, reason=%s", ok, reason)
	}

	// --- Case C: Engine at View 2^128 ---
	engine.pacemaker.AdvanceView(v128Minus1) // moves currentView to 2^128
	if !engine.pacemaker.GetCurrentViewID().Equal(v128) {
		t.Fatalf("expected current view 2^128, got %s", engine.pacemaker.GetCurrentViewID())
	}

	qc128m1 := makeJustifyQC(v128Minus1, parentHash)
	leader128 := engine.pacemaker.GetLeaderID(v128)
	b128 := makeBlockForView(v128, leader128, qc128m1)
	if ok, reason := engine.validateProposalConstraint(b128); !ok {
		t.Fatalf("proposal at 2^128 falsely rejected when engine at 2^128: %s", reason)
	}

	leader128p1 := engine.pacemaker.GetLeaderID(v128Plus1)
	qc128 := makeJustifyQC(v128, parentHash)
	b128p1 := makeBlockForView(v128Plus1, leader128p1, qc128)
	if ok, reason := engine.validateProposalConstraint(b128p1); !ok {
		t.Fatalf("proposal at 2^128+1 falsely rejected when engine at 2^128: %s", reason)
	}

	b128p2 := makeBlockForView(v128Plus2, engine.pacemaker.GetLeaderID(v128Plus2), qc128)
	if ok, reason := engine.validateProposalConstraint(b128p2); ok || reason != "proposal_future_view" {
		t.Fatalf("expected proposal_future_view for 2^128+2, got ok=%v, reason=%s", ok, reason)
	}
}

// 4. Leader Rotation Uniformity and 0 Mis-Penalization across Extreme Views
func TestAdversarialLeaderRotationUniformityAndZeroMispenalization(t *testing.T) {
	validatorSets := [][]uint64{
		{0, 1, 2, 3},
		{10, 20, 30, 40, 50, 60, 70},
		{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11},
	}

	twoTo64 := new(big.Int).Lsh(big.NewInt(1), 64)
	twoTo128 := new(big.Int).Lsh(big.NewInt(1), 128)

	for _, vals := range validatorSets {
		n := uint64(len(vals))
		pm := pacemaker.NewPacemaker(vals, 100)

		// Check consecutive sequence of 50 views crossing 2^64-1 -> 2^64
		startBig := new(big.Int).Sub(twoTo64, big.NewInt(25))
		leaderCounts := make(map[uint64]int)

		for i := int64(0); i < 50; i++ {
			curBig := new(big.Int).Add(startBig, big.NewInt(i))
			var vid types.ViewID
			_ = vid.UnmarshalText([]byte(curBig.String()))

			leader := pm.GetLeaderID(vid)

			// Oracle verification
			vMod := new(big.Int).Mod(curBig, big.NewInt(int64(n))).Uint64()
			expectedIdx := ((vMod + n - 1) % n) % n
			expectedLeader := vals[expectedIdx]

			if leader != expectedLeader {
				t.Fatalf("leader mismatch for n=%d, view=%s: got %d, expected %d", n, curBig.String(), leader, expectedLeader)
			}
			leaderCounts[leader]++
		}

		// Verify every validator was elected as leader (no leader starved or mis-penalized)
		for _, val := range vals {
			if leaderCounts[val] == 0 {
				t.Fatalf("validator %d was never elected leader in 50 consecutive views around 2^64 (n=%d)", val, n)
			}
		}

		// Check at 2^128 boundary as well
		start128 := new(big.Int).Sub(twoTo128, big.NewInt(10))
		for i := int64(0); i < 20; i++ {
			curBig := new(big.Int).Add(start128, big.NewInt(i))
			var vid types.ViewID
			_ = vid.UnmarshalText([]byte(curBig.String()))

			leader := pm.GetLeaderID(vid)
			vMod := new(big.Int).Mod(curBig, big.NewInt(int64(n))).Uint64()
			expectedIdx := ((vMod + n - 1) % n) % n
			expectedLeader := vals[expectedIdx]

			if leader != expectedLeader {
				t.Fatalf("leader mismatch at 2^128 for n=%d, view=%s: got %d, expected %d", n, curBig.String(), leader, expectedLeader)
			}
		}
	}
}

// 5. Pacemaker Timeout Channel Delivery Extreme Views
func TestAdversarialPacemakerTimeoutChannelDeliveryExtremeViews(t *testing.T) {
	validators := []uint64{1, 2, 3, 4}
	viewsToTest := []string{
		"18446744073709551615", // 2^64 - 1
		"18446744073709551616", // 2^64
		"18446744073709551617", // 2^64 + 1
		"340282366920938463463374607431768211456", // 2^128
	}

	for _, vStr := range viewsToTest {
		t.Run("Timeout_View_"+vStr[:min(10, len(vStr))], func(t *testing.T) {
			vid := viewIDFromBigStr(t, vStr)
			pm := pacemaker.NewPacemakerWithView(validators, 25, 0, vid)
			pm.Start()

			// Primary unbounded ViewID channel
			timeoutChan := pm.GetTimeoutViewIDChannel()

			select {
			case received := <-timeoutChan:
				if !received.Equal(vid) {
					t.Fatalf("mismatched timeout view: got %s, want %s", received, vid)
				}
				if received.String() != vStr {
					t.Fatalf("mismatched string representation: got %s, want %s", received.String(), vStr)
				}
			case <-time.After(500 * time.Millisecond):
				t.Fatalf("timeout event did not fire within 500ms for view %s", vStr)
			}

			// Verify legacy channel behavior
			select {
			case legacyVal := <-pm.TimeoutChan():
				if u, err := vid.Uint64(); err == nil {
					if legacyVal != u {
						t.Fatalf("legacy timeout value mismatch: got %d, want %d", legacyVal, u)
					}
				} else {
					if legacyVal != math.MaxUint64 {
						t.Fatalf("legacy timeout expected math.MaxUint64 (%d), got %d", uint64(math.MaxUint64), legacyVal)
					}
				}
			default:
				// non-blocking if already drained or buffered
			}
		})
	}
}

// 6. Multi-Goroutine High-Concurrency Stress Test Across 2^64-1 -> 2^64 -> 2^128
func TestAdversarialConcurrentConsensusStateStress(t *testing.T) {
	engine, keypairs := buildEngineVoteHarness(t)

	twoTo64 := new(big.Int).Lsh(big.NewInt(1), 64)
	startVal := new(big.Int).Sub(twoTo64, big.NewInt(50)) // 50 before 2^64

	startView := viewIDFromBigStr(t, startVal.String())
	engine.pacemaker.AdvanceView(startView)

	const numWorkers = 20
	const opsPerWorker = 30
	var wg sync.WaitGroup
	wg.Add(numWorkers)

	errChan := make(chan error, numWorkers*opsPerWorker)

	for w := 0; w < numWorkers; w++ {
		workerID := w
		go func() {
			defer wg.Done()
			for op := 0; op < opsPerWorker; op++ {
				// 1. Advance view
				cur := engine.pacemaker.GetCurrentViewID()
				engine.pacemaker.AdvanceView(cur)

				// 2. Query leader
				leader := engine.pacemaker.GetLeaderID(cur)
				if leader > 3 {
					errChan <- fmt.Errorf("invalid leader %d returned for view %s", leader, cur)
					return
				}

				// 3. Collector Key generation and map insertion under concurrent access
				blockHash := sha256.Sum256([]byte(fmt.Sprintf("w%d-op%d-%s", workerID, op, cur.String())))
				ck := engine.collectorKey(cur, 1, 1, 0, blockHash[:])
				if len(ck) == 0 {
					errChan <- fmt.Errorf("empty collector key for view %s", cur)
					return
				}

				// 4. Concurrently submit votes
				signerID := uint64(workerID % 4)
				var blockID types.Hash
				copy(blockID[:], blockHash[:])
				vote, err := types.NewVoteWithIdentity(blockID, cur, 1, 1, 0, keypairs[signerID].PublicKey, keypairs[signerID].PrivateKey, nil)
				if err == nil {
					engine.handleVote(vote)
				}
			}
		}()
	}

	wg.Wait()
	close(errChan)

	for err := range errChan {
		t.Fatalf("concurrency stress failure: %v", err)
	}

	finalView := engine.pacemaker.GetCurrentViewID()
	if finalView.Cmp(viewIDFromBigStr(t, twoTo64.String())) <= 0 {
		t.Fatalf("expected view to advance well past 2^64, got %s", finalView)
	}
	t.Logf("Stress test passed: advanced concurrently from 2^64-50 to %s with 0 race panics, 0 deadlocks", finalView.String())
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
