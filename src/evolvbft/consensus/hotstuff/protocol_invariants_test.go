package hotstuff

import (
	"fmt"
	"testing"
	"time"

	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

func assertProtocolInvariants(orderLog []InstanceOutput, bt *BlockTree, numInstances uint64) error {
	if numInstances == 0 {
		return fmt.Errorf("numInstances must be > 0")
	}
	if len(orderLog) == 0 {
		return fmt.Errorf("order log must be non-empty")
	}
	prevRank := orderLog[0].Rank
	for i, entry := range orderLog {
		if i > 0 && entry.Rank != prevRank+1 {
			return fmt.Errorf("rank continuity violated at index %d: prev=%d curr=%d", i, prevRank, entry.Rank)
		}
		if entry.Rank%numInstances != entry.InstanceID {
			return fmt.Errorf("instance/rank mapping violated at rank %d", entry.Rank)
		}
		if !entry.IsNil {
			if entry.Block == nil {
				return fmt.Errorf("non-nil entry missing block at rank %d", entry.Rank)
			}
			expected := entry.Block.Height*numInstances + entry.InstanceID
			if expected != entry.Rank {
				return fmt.Errorf("block rank mismatch at rank %d: expected %d", entry.Rank, expected)
			}
			for _, transition := range entry.EpochTransitions {
				if transition == nil {
					return fmt.Errorf("nil epoch transition at rank %d", entry.Rank)
				}
				if transition.ActivationRank != entry.Rank {
					return fmt.Errorf("epoch transition rank mismatch at rank %d", entry.Rank)
				}
			}
		}
		prevRank = entry.Rank
	}
	if bt == nil {
		return nil
	}
	high := bt.GetHighQC()
	locked := bt.GetLockedQC()
	commit := bt.GetCommitQC()
	if !qcAtLeast(high, locked) {
		return fmt.Errorf("highQC must be >= lockedQC")
	}
	if !qcAtLeast(locked, commit) {
		return fmt.Errorf("lockedQC must be >= commitQC")
	}
	return nil
}

func qcAtLeast(a, b *types.QuorumCertificate) bool {
	if a == nil {
		return false
	}
	if b == nil {
		return true
	}
	if a.Epoch != b.Epoch {
		return a.Epoch > b.Epoch
	}
	return a.View >= b.View
}

func TestProtocolInvariants_MissingRankWaitsForCertifiedOutput(t *testing.T) {
	in := make(chan InstanceOutput, 16)
	orderer := NewGlobalOrderer(2, 20*time.Millisecond)
	out := orderer.Start(in)

	in <- InstanceOutput{
		InstanceID:  0,
		LocalHeight: 1,
		Rank:        2,
		Block:       types.NewBlock(1, nil, []byte("a"), 1, 1, 0, 2, types.NewQuorumCertificate(nil, 0, 0, types.PhaseDecide), nil),
	}
	in <- InstanceOutput{
		InstanceID:  0,
		LocalHeight: 2,
		Rank:        4,
		Block:       types.NewBlock(2, nil, []byte("b"), 2, 1, 0, 4, types.NewQuorumCertificate(nil, 1, 1, types.PhasePrepare), nil),
	}

	collected := []InstanceOutput{<-out}
	select {
	case unexpected := <-out:
		t.Fatalf("rank 4 bypassed missing rank 3 without a certified output: %+v", unexpected)
	case <-time.After(60 * time.Millisecond):
	}
	in <- InstanceOutput{
		InstanceID:  1,
		LocalHeight: 1,
		Rank:        3,
		Block:       types.NewBlock(1, nil, []byte("certified-rank-3"), 1, 1, 1, 3, types.NewQuorumCertificate(nil, 0, 0, types.PhaseDecide), nil),
	}
	timeout := time.After(500 * time.Millisecond)
	for len(collected) < 3 {
		select {
		case entry := <-out:
			collected = append(collected, entry)
		case <-timeout:
			t.Fatalf("timed out collecting certified ordered outputs")
		}
	}
	orderer.Stop()

	if collected[1].IsNil || collected[1].Rank != 3 || collected[1].InstanceID != 1 || collected[1].LocalHeight != 1 {
		t.Fatalf("expected real certified rank 3 before rank 4, got %+v", collected[1])
	}

	if err := assertProtocolInvariants(collected, nil, 2); err != nil {
		t.Fatalf("protocol invariants failed for certified sequence: %v", err)
	}
}
func TestProtocolInvariants_DelayedOutputAcceptedWithoutLocalNilFill(t *testing.T) {
	in := make(chan InstanceOutput, 16)
	orderer := NewGlobalOrderer(2, 20*time.Millisecond)
	out := orderer.Start(in)

	in <- InstanceOutput{
		InstanceID:  0,
		LocalHeight: 1,
		Rank:        2,
		Block:       types.NewBlock(1, nil, []byte("a"), 1, 1, 0, 2, types.NewQuorumCertificate(nil, 0, 0, types.PhaseDecide), nil),
	}
	in <- InstanceOutput{
		InstanceID:  0,
		LocalHeight: 2,
		Rank:        4,
		Block:       types.NewBlock(2, nil, []byte("b"), 2, 1, 0, 4, types.NewQuorumCertificate(nil, 1, 1, types.PhasePrepare), nil),
	}

	collected := []InstanceOutput{<-out}
	select {
	case unexpected := <-out:
		t.Fatalf("orderer emitted an uncertified substitute for delayed rank 3: %+v", unexpected)
	case <-time.After(60 * time.Millisecond):
	}

	in <- InstanceOutput{
		InstanceID:  1,
		LocalHeight: 1,
		Rank:        3,
		Block:       types.NewBlock(1, nil, []byte("late"), 1, 1, 1, 3, types.NewQuorumCertificate(nil, 0, 0, types.PhaseDecide), nil),
	}
	in <- InstanceOutput{
		InstanceID:  1,
		LocalHeight: 2,
		Rank:        5,
		Block:       types.NewBlock(2, nil, []byte("c"), 2, 1, 1, 5, types.NewQuorumCertificate(nil, 1, 1, types.PhasePrepare), nil),
	}

	timeout := time.After(500 * time.Millisecond)
	for len(collected) < 4 {
		select {
		case entry := <-out:
			collected = append(collected, entry)
		case <-timeout:
			t.Fatalf("timed out collecting outputs after delayed rank arrived")
		}
	}
	orderer.Stop()

	if collected[1].IsNil || collected[1].Rank != 3 {
		t.Fatalf("expected delayed real rank 3 to be retained, got %+v", collected[1])
	}
	if err := assertProtocolInvariants(collected, nil, 2); err != nil {
		t.Fatalf("protocol invariants failed after late output arrival: %v", err)
	}

	emitted, nilled, late := orderer.Stats()
	if emitted != 4 {
		t.Fatalf("expected four certified emissions recorded, got %d", emitted)
	}
	if nilled != 0 {
		t.Fatalf("expected no local nil fill, got %d", nilled)
	}
	if late != 0 {
		t.Fatalf("delayed-but-not-passed output must not be classified as late, got %d", late)
	}
}
func TestProtocolInvariants_AutomatedCheck(t *testing.T) {
	in := make(chan InstanceOutput, 16)
	orderer := NewGlobalOrderer(2, 20*time.Millisecond)
	out := orderer.Start(in)

	in <- InstanceOutput{
		InstanceID:  0,
		LocalHeight: 1,
		Rank:        2,
		Block:       types.NewBlock(1, nil, []byte("a"), 1, 1, 0, 2, types.NewQuorumCertificate(nil, 0, 0, types.PhaseDecide), nil),
	}
	in <- InstanceOutput{
		InstanceID:  1,
		LocalHeight: 1,
		Rank:        3,
		Block:       types.NewBlock(1, nil, []byte("b"), 1, 1, 1, 3, types.NewQuorumCertificate(nil, 0, 0, types.PhaseDecide), nil),
	}
	in <- InstanceOutput{
		InstanceID:  1,
		LocalHeight: 2,
		Rank:        5,
		Block:       types.NewBlock(2, nil, []byte("c"), 2, 1, 1, 5, types.NewQuorumCertificate(nil, 1, 1, types.PhasePrepare), nil),
	}
	in <- InstanceOutput{
		InstanceID:  0,
		LocalHeight: 2,
		Rank:        4,
		Block:       types.NewBlock(2, nil, []byte("d"), 2, 1, 0, 4, types.NewQuorumCertificate(nil, 1, 1, types.PhasePrepare), nil),
	}

	collected := make([]InstanceOutput, 0, 4)
	timeout := time.After(500 * time.Millisecond)
	for len(collected) < 4 {
		select {
		case entry := <-out:
			collected = append(collected, entry)
		case <-timeout:
			t.Fatalf("timed out collecting ordered outputs")
		}
	}
	orderer.Stop()

	validators := map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: []byte("v0"), Power: 1, IsActive: true},
		1: {ID: 1, PublicKey: []byte("v1"), Power: 1, IsActive: true},
		2: {ID: 2, PublicKey: []byte("v2"), Power: 1, IsActive: true},
		3: {ID: 3, PublicKey: []byte("v3"), Power: 1, IsActive: true},
	}
	valSet := types.NewValidatorSet(1, validators)
	bt := NewBlockTree(storage.NewStorageManager(0), NewExecutor(valSet))
	installSyntheticQCVerifierForTests(bt)

	b1 := types.NewBlock(1, make([]byte, 32), []byte("b1"), 1, 1, 0, 0, syntheticGenesisQCForTest(bt), nil)
	qc1 := types.NewQuorumCertificate(b1.Hash, 1, 1, types.PhasePrepare)
	b2 := types.NewBlock(2, b1.Hash, []byte("b2"), 2, 1, 1, 0, qc1, nil)
	qc2 := types.NewQuorumCertificate(b2.Hash, 2, 1, types.PhasePrepare)
	b3 := types.NewBlock(3, b2.Hash, []byte("b3"), 3, 1, 0, 0, qc2, nil)
	qc3 := types.NewQuorumCertificate(b3.Hash, 3, 1, types.PhasePrepare)
	b4 := types.NewBlock(4, b3.Hash, []byte("b4"), 4, 1, 1, 0, qc3, nil)

	if err := processBlockForTest(bt, b1); err != nil {
		t.Fatalf("process b1 failed: %v", err)
	}
	if err := processBlockForTest(bt, b2); err != nil {
		t.Fatalf("process b2 failed: %v", err)
	}
	if err := processBlockForTest(bt, b3); err != nil {
		t.Fatalf("process b3 failed: %v", err)
	}
	if err := processBlockForTest(bt, b4); err != nil {
		t.Fatalf("process b4 failed: %v", err)
	}

	if err := assertProtocolInvariants(collected, bt, 2); err != nil {
		t.Fatalf("protocol invariants failed: %v", err)
	}
}
