package hotstuff

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"evolvbft/evolvbft/types"
)

// TestG4TechnicalRankEnumeration checks the mixed-local-coordinate mapping
// exhaustively for small lane counts.  Every valid (lane,height) coordinate
// must have one rank, and changing the rank by one or by a lane stride must be
// rejected rather than interpreted as a different local output.
func TestG4TechnicalRankEnumeration(t *testing.T) {
	for numInstances := uint64(1); numInstances <= 8; numInstances++ {
		t.Run("instances="+formatG4Uint(numInstances), func(t *testing.T) {
			type coordinate struct {
				lane   uint64
				height uint64
			}
			seen := make(map[uint64]coordinate)
			for lane := uint64(0); lane < numInstances; lane++ {
				ranks := NewRankState(lane, numInstances)
				for height := uint64(0); height <= 16; height++ {
					rank := ranks.ExpectedRank(height)
					if prior, exists := seen[rank]; exists {
						t.Fatalf("rank collision: rank=%d prior=%+v current={lane:%d height:%d}", rank, prior, lane, height)
					}
					seen[rank] = coordinate{lane: lane, height: height}
					if !ranks.VerifyRank(height, int64(rank)) {
						t.Fatalf("valid rank rejected lane=%d height=%d rank=%d", lane, height, rank)
					}
					for _, forged := range []uint64{rank + 1, rank + numInstances} {
						if ranks.VerifyRank(height, int64(forged)) {
							t.Fatalf("nearby forged rank accepted lane=%d height=%d got=%d want=%d", lane, height, forged, rank)
						}
					}
					if rank > 0 && ranks.VerifyRank(height, int64(rank-1)) {
						t.Fatalf("lower forged rank accepted lane=%d height=%d got=%d want=%d", lane, height, rank-1, rank)
					}
				}
			}
		})
	}
}

// formatG4Uint keeps subtest names stable without importing fmt just for a
// decimal conversion in this small property harness.
func formatG4Uint(value uint64) string {
	if value == 0 {
		return "0"
	}
	var digits [20]byte
	index := len(digits)
	for value > 0 {
		index--
		digits[index] = byte('0' + value%10)
		value /= 10
	}
	return string(digits[index:])
}

// TestG4TechnicalSameRankHashConflictFailsClosed checks that an equivocation
// at one global rank cannot be hidden by a later submission.  Once two
// different hashes name one rank, the orderer remains fail-closed.
func TestG4TechnicalSameRankHashConflictFailsClosed(t *testing.T) {
	// A two-lane orderer reserves ranks [0, 1] for the per-lane genesis
	// positions; the first committed local height is rank 2.
	for rank := uint64(2); rank < 10; rank++ {
		o := NewGlobalOrderer(2, time.Millisecond)
		left := InstanceOutput{InstanceID: rank % 2, LocalHeight: rank / 2, Rank: rank, BlockHash: []byte{0x10, byte(rank)}}
		right := left
		right.BlockHash = []byte{0x20, byte(rank)}
		if err := o.SubmitCommitted(left); err != nil {
			t.Fatalf("rank=%d initial submission: %v", rank, err)
		}
		if err := o.SubmitCommitted(right); !errors.Is(err, ErrGlobalOrdererConflict) {
			t.Fatalf("rank=%d conflicting submission err=%v, want %v", rank, err, ErrGlobalOrdererConflict)
		}
		if _, err := o.NextDelivery(context.Background()); !errors.Is(err, ErrGlobalOrdererConflict) {
			t.Fatalf("rank=%d orderer left conflict state: %v", rank, err)
		}
	}
}

// TestG4TechnicalConflictingSuccessorSetEnumeration enumerates all small
// equal-epoch membership mutations.  Restart recovery may accept an exact
// durable successor, but it must reject every distinct validator-set image at
// that epoch instead of silently choosing one local view.
func TestG4TechnicalConflictingSuccessorSetEnumeration(t *testing.T) {
	initial := types.NewValidatorSet(10, map[uint64]*types.Validator{
		0: {ID: 0, Power: 1, IsActive: true},
		1: {ID: 1, Power: 1, IsActive: true},
		2: {ID: 2, Power: 1, IsActive: true},
		3: {ID: 3, Power: 1, IsActive: true},
	})
	for mask := uint64(0); mask < 1<<4; mask++ {
		candidate := initial.Copy()
		for identityID := uint64(0); identityID < 4; identityID++ {
			candidate.Validators[identityID].IsActive = mask&(uint64(1)<<identityID) != 0
		}
		executor := NewExecutor(initial)
		err := executor.RestoreInstalledValidatorSet(candidate)
		if mask == 1<<4-1 {
			if err != nil {
				t.Fatalf("exact equal-epoch state was rejected: %v", err)
			}
			continue
		}
		if err == nil {
			t.Fatalf("equal-epoch conflicting successor mask=%b was accepted", mask)
		}
		got := executor.GetCurrentValidatorSet()
		if got == nil || got.Hash() == nil || !bytes.Equal(got.Hash(), initial.Hash()) {
			t.Fatalf("rejected equal-epoch conflict changed installed validator set: mask=%b got=%+v", mask, got)
		}
	}
}

// TestG4TechnicalCertifiedInstallCrashCutDetectsMixedLocalView injects a
// durable successor-anchor conflict into the second lane after the first lane
// has passed validation.  The activation API is expected to be all-or-nothing:
// an error must not leave one local lane on the successor while another stays
// on the predecessor.  If this test fails, the failure is a production gap;
// the test intentionally does not repair production wiring.
func TestG4TechnicalCertifiedInstallCrashCutDetectsMixedLocalView(t *testing.T) {
	left := buildFullEngine(t, 0, 2)
	right := buildFullEngine(t, 1, 2)
	for _, engine := range []*Engine{left, right} {
		engine.deploymentVersion = 23
		engine.allowLegacyExperimentKeys = false
		engine.committeeSize = 0
	}

	nextValidators := make(map[uint64]*types.Validator, len(left.valSet.Validators))
	for identityID := range left.valSet.Validators {
		nextValidators[identityID] = &types.Validator{ID: identityID, Power: 1, IsActive: true}
	}
	next := types.NewValidatorSet(left.valSet.Epoch+1, nextValidators)
	authorityPublic, authorityPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	contexts := map[uint64]SuccessorSecurityContext{
		left.instanceID:  certifiedLaneContextForTest(t, left, next, authorityPublic, authorityPrivate),
		right.instanceID: certifiedLaneContextForTest(t, right, next, authorityPublic, authorityPrivate),
	}

	// Make only the second lane's durable safety journal remember a different
	// anchor for the same successor domain.  ValidateCertifiedWithVRFKeys does
	// not touch this journal; the conflict is reached during the apply phase.
	oldDomain := right.signingDomain(right.currentEpoch, right.valSet.Epoch, right.instanceID)
	safetyStore := NewMemoryConsensusSafetyStore()
	genesis, err := safetyStore.InitializeGenesis(right.nodeID, oldDomain)
	if err != nil {
		t.Fatal(err)
	}
	if err := right.blockTree.AttachConsensusSafetyStore(safetyStore, right.nodeID, *genesis); err != nil {
		t.Fatal(err)
	}
	conflictingAnchor := bytes.Repeat([]byte{0x91}, 32)
	if _, err := safetyStore.InstallCertifiedDomain(right.nodeID, contexts[right.instanceID].Domain, conflictingAnchor, contexts[right.instanceID].AnchorHeight); err != nil {
		t.Fatal(err)
	}

	oldLeftEpoch := left.currentEpoch
	oldLeftDomain := left.blockTree.domain
	barrier, err := BeginValidatorSetInstallation([]*Engine{left, right})
	if err != nil {
		t.Fatal(err)
	}
	if err := applyCertifiedWithVRFKeysForTest(barrier, next, nil, contexts); err == nil {
		barrier.Abort()
		t.Fatal("conflicting successor anchor was accepted by both lanes")
	}
	barrier.Abort()

	if left.currentEpoch != oldLeftEpoch || !left.blockTree.domain.Equal(oldLeftDomain) {
		t.Fatalf("P1 mixed-local-install crash cut: first lane advanced despite second-lane rejection: epoch=%d domain=%+v", left.currentEpoch, left.blockTree.domain)
	}
}
