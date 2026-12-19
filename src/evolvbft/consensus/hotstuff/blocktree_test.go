package hotstuff

import (
	"testing"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

func TestBlockTreeCommitCallbackAndQCUpdate(t *testing.T) {
	validators := map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: []byte("v0"), Power: 1, IsActive: true},
		1: {ID: 1, PublicKey: []byte("v1"), Power: 1, IsActive: true},
		2: {ID: 2, PublicKey: []byte("v2"), Power: 1, IsActive: true},
		3: {ID: 3, PublicKey: []byte("v3"), Power: 1, IsActive: true},
	}
	valSet := types.NewValidatorSet(1, validators)
	store := storage.NewStorageManager(0)
	exec := NewExecutor(valSet)
	bt := NewBlockTree(store, exec)
	installSyntheticQCVerifierForTests(bt)

	var committed uint64
	bt.SetCommitCallback(func(block *types.Block) {
		committed = block.Height
	})

	b1 := types.NewBlock(1, make([]byte, 32), []byte("b1"), 1, 1, 0, 0, syntheticGenesisQCForTest(bt), nil)
	qc1 := types.NewQuorumCertificate(b1.Hash, 1, 1, types.PhasePrepare)
	b2 := types.NewBlock(2, b1.Hash, []byte("b2"), 2, 1, 0, 0, qc1, nil)
	qc2 := types.NewQuorumCertificate(b2.Hash, 2, 1, types.PhasePrepare)
	b3 := types.NewBlock(3, b2.Hash, []byte("b3"), 3, 1, 0, 0, qc2, nil)
	qc3 := types.NewQuorumCertificate(b3.Hash, 3, 1, types.PhasePrepare)
	b4 := types.NewBlock(4, b3.Hash, []byte("b4"), 4, 1, 0, 0, qc3, nil)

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
	if committed != 1 {
		t.Fatalf("expected committed height 1, got %d", committed)
	}

	if err := applyQCForTest(bt, types.NewQuorumCertificate(b4.Hash, 4, 1, types.PhasePrepare)); err != nil {
		t.Fatalf("apply high QC failed: %v", err)
	}
	if bt.GetHighQC().View != 4 {
		t.Fatalf("expected highQC view 4, got %d", bt.GetHighQC().View)
	}
}

func TestSafeNodeRejectsConflictingProposal(t *testing.T) {
	validators := map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: []byte("v0"), Power: 1, IsActive: true},
		1: {ID: 1, PublicKey: []byte("v1"), Power: 1, IsActive: true},
		2: {ID: 2, PublicKey: []byte("v2"), Power: 1, IsActive: true},
		3: {ID: 3, PublicKey: []byte("v3"), Power: 1, IsActive: true},
	}
	valSet := types.NewValidatorSet(1, validators)
	store := storage.NewStorageManager(0)
	exec := NewExecutor(valSet)
	bt := NewBlockTree(store, exec)
	installSyntheticQCVerifierForTests(bt)

	b1 := types.NewBlock(1, make([]byte, 32), []byte("b1"), 1, 1, 0, 0, syntheticGenesisQCForTest(bt), nil)
	qc1 := types.NewQuorumCertificate(b1.Hash, 1, 1, types.PhasePrepare)
	b2 := types.NewBlock(2, b1.Hash, []byte("b2"), 2, 1, 0, 0, qc1, nil)
	qc2 := types.NewQuorumCertificate(b2.Hash, 2, 1, types.PhasePrepare)
	b3 := types.NewBlock(3, b2.Hash, []byte("b3"), 3, 1, 0, 0, qc2, nil)
	qc3 := types.NewQuorumCertificate(b3.Hash, 3, 1, types.PhasePrepare)
	b4 := types.NewBlock(4, b3.Hash, []byte("b4"), 4, 1, 0, 0, qc3, nil)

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

	// Keep the fork at the same height as b2 while satisfying the strict
	// parent-height contract (branch1 is a sibling of b2).
	branch1 := types.NewBlock(2, b1.Hash, []byte("branch1"), 5, 1, 0, 0, qc1, nil)
	// The branch intentionally conflicts with the durable lock, so it must not
	// cross the production mutation gate. Store it only as a structural fixture
	// for the diagnostic SafeNode negative check; no safety pointer is advanced.
	if err := store.PutBlock(branch1); err != nil {
		t.Fatalf("store conflicting branch fixture: %v", err)
	}
	conflictQC := types.NewQuorumCertificate(branch1.Hash, 1, 1, types.PhasePrepare)
	conflict := types.NewBlock(3, branch1.Hash, []byte("conflict"), 100, 1, 0, 0, conflictQC, nil)

	if bt.SafeNode(conflict) {
		t.Fatalf("expected conflicting proposal to be rejected by SafeNode")
	}
}

func TestSafeNodeDoesNotUnlockMalformedParent(t *testing.T) {
	validators := map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: []byte("v0"), Power: 1, IsActive: true},
		1: {ID: 1, PublicKey: []byte("v1"), Power: 1, IsActive: true},
		2: {ID: 2, PublicKey: []byte("v2"), Power: 1, IsActive: true},
		3: {ID: 3, PublicKey: []byte("v3"), Power: 1, IsActive: true},
	}
	bt := NewBlockTree(storage.NewStorageManager(0), NewExecutor(types.NewValidatorSet(1, validators)))
	installSyntheticQCVerifierForTests(bt)
	genesisQC := syntheticGenesisQCForTest(bt)
	parent := types.NewBlock(1, make([]byte, 32), []byte("parent"), 1, 1, 0, 0, genesisQC, nil)
	if err := processBlockForTest(bt, parent); err != nil {
		t.Fatalf("process parent: %v", err)
	}
	// A higher-view justify QC must not make a missing-parent block safe.  This
	// models a direct SafeNode caller bypassing the network proposal parser.
	qc := types.NewQuorumCertificate([]byte("missing-parent-hash-which-is-not-32"), 99, 1, types.PhasePrepare)
	malformed := types.NewBlock(2, qc.BlockHash, []byte("malformed"), 100, 1, 0, 0, qc, nil)
	if bt.SafeNode(malformed) {
		t.Fatal("SafeNode accepted a higher-view block whose parent is not durable")
	}
}

func TestBlockTreeInvariantChecksForLockAndCommit(t *testing.T) {
	validators := map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: []byte("v0"), Power: 1, IsActive: true},
		1: {ID: 1, PublicKey: []byte("v1"), Power: 1, IsActive: true},
		2: {ID: 2, PublicKey: []byte("v2"), Power: 1, IsActive: true},
		3: {ID: 3, PublicKey: []byte("v3"), Power: 1, IsActive: true},
	}
	valSet := types.NewValidatorSet(1, validators)
	store := storage.NewStorageManager(0)
	exec := NewExecutor(valSet)
	bt := NewBlockTree(store, exec)
	installSyntheticQCVerifierForTests(bt)

	var committed uint64
	bt.SetCommitCallback(func(block *types.Block) {
		committed = block.Height
	})

	b1 := types.NewBlock(1, make([]byte, 32), []byte("b1"), 1, 1, 0, 0, syntheticGenesisQCForTest(bt), nil)
	qc1 := types.NewQuorumCertificate(b1.Hash, 1, 1, types.PhasePrepare)
	b2 := types.NewBlock(2, b1.Hash, []byte("b2"), 2, 1, 0, 0, qc1, nil)
	qc2 := types.NewQuorumCertificate(b2.Hash, 2, 1, types.PhasePrepare)
	b3 := types.NewBlock(3, b2.Hash, []byte("b3"), 3, 1, 0, 0, qc2, nil)
	qc3 := types.NewQuorumCertificate(b3.Hash, 3, 1, types.PhasePrepare)
	b4 := types.NewBlock(4, b3.Hash, []byte("b4"), 4, 1, 0, 0, qc3, nil)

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

	if committed != 1 {
		t.Fatalf("expected committed height 1, got %d", committed)
	}
	lockedViewBefore := bt.GetLockedQC().View

	// Preserve a structurally valid sibling fork while checking that one
	// lower-chain disclosure cannot regress the durable lock/commit state.
	bad1 := types.NewBlock(3, b2.Hash, []byte("bad1"), 3, 1, 0, 0, qc2, nil)
	if err := processBlockForTest(bt, bad1); err != nil {
		t.Fatalf("process bad1 failed: %v", err)
	}

	if bt.GetLockedQC().View != lockedViewBefore {
		t.Fatalf("expected lockedQC view to remain %d, got %d", lockedViewBefore, bt.GetLockedQC().View)
	}
	if committed != 1 {
		t.Fatalf("expected committed height to remain 1, got %d", committed)
	}
}

func TestBlockTreeOnVoteQCBoundaryAcrossEpoch(t *testing.T) {
	validators := map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: []byte("v0"), Power: 1, IsActive: true},
		1: {ID: 1, PublicKey: []byte("v1"), Power: 1, IsActive: true},
		2: {ID: 2, PublicKey: []byte("v2"), Power: 1, IsActive: true},
		3: {ID: 3, PublicKey: []byte("v3"), Power: 1, IsActive: true},
	}
	valSet := types.NewValidatorSet(1, validators)
	store := storage.NewStorageManager(0)
	bt := NewBlockTree(store, NewExecutor(valSet))
	installSyntheticQCVerifierForTests(bt)

	if err := applyQCForTest(bt, types.NewQuorumCertificate(syntheticHashForTest("e1-v7"), 7, 1, types.PhasePrepare)); err != nil {
		t.Fatalf("expected same-domain synthetic QC to be accepted: %v", err)
	}
	if bt.GetHighQC().Epoch != 1 || bt.GetHighQC().View != 7 {
		t.Fatalf("expected highQC to move to epoch 1 view 7, got epoch=%d view=%d", bt.GetHighQC().Epoch, bt.GetHighQC().View)
	}

	if err := bt.OnVoteQC(types.NewQuorumCertificate(syntheticHashForTest("e0-v99"), 99, 0, types.PhasePrepare)); err == nil {
		t.Fatal("expected stale-domain QC to be rejected")
	}
	if bt.GetHighQC().Epoch != 1 || bt.GetHighQC().View != 7 {
		t.Fatalf("expected stale-epoch qc ignored, got epoch=%d view=%d", bt.GetHighQC().Epoch, bt.GetHighQC().View)
	}

	if err := bt.OnVoteQC(types.NewQuorumCertificate(syntheticHashForTest("e2-v1"), 1, 2, types.PhasePrepare)); err == nil {
		t.Fatal("expected uninstalled successor-domain QC to be rejected")
	}
	if bt.GetHighQC().Epoch != 1 || bt.GetHighQC().View != 7 {
		t.Fatalf("cross-domain QCs changed highQC, got epoch=%d view=%d", bt.GetHighQC().Epoch, bt.GetHighQC().View)
	}
}

func TestEngineWithheldQCTwoChainCannotCommitConflictingBranches(t *testing.T) {
	validators := map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: []byte("v0"), Power: 1, IsActive: true},
		1: {ID: 1, PublicKey: []byte("v1"), Power: 1, IsActive: true},
		2: {ID: 2, PublicKey: []byte("v2"), Power: 1, IsActive: true},
		3: {ID: 3, PublicKey: []byte("v3"), Power: 1, IsActive: true},
	}
	valSet := types.NewValidatorSet(1, validators)
	newEngine := func(nodeID uint64) *Engine {
		keypair, err := ebcrypto.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		return NewEngine(nodeID, (*types.Keypair)(keypair), valSet, nil, storage.NewStorageManager(nodeID))
	}
	type branch struct {
		engine    *Engine
		blocks    []*types.Block
		committed uint64
	}
	newBranch := func(nodeID uint64, label string) *branch {
		candidate := &branch{engine: newEngine(nodeID)}
		installSyntheticQCVerifierForTests(candidate.engine.blockTree)
		candidate.engine.blockTree.SetCommitCallback(func(block *types.Block) {
			candidate.committed = block.Height
		})
		b1 := types.NewBlock(1, make([]byte, 32), []byte(label+"-b1"), 1, 1, 0, 1, types.NewQuorumCertificate(nil, 0, 1, types.PhaseDecide), nil)
		qc1 := types.NewQuorumCertificate(b1.Hash, 1, 1, types.PhasePrepare)
		qc1.NumSignatures = 3
		b2 := types.NewBlock(2, b1.Hash, []byte(label+"-b2"), 2, 1, 0, 2, qc1, nil)
		qc2 := types.NewQuorumCertificate(b2.Hash, 2, 1, types.PhasePrepare)
		qc2.NumSignatures = 3
		b3 := types.NewBlock(3, b2.Hash, []byte(label+"-b3"), 3, 1, 0, 3, qc2, nil)
		qc3 := types.NewQuorumCertificate(b3.Hash, 3, 1, types.PhasePrepare)
		qc3.NumSignatures = 3
		b4 := types.NewBlock(4, b3.Hash, []byte(label+"-b4"), 4, 1, 0, 4, qc3, nil)
		candidate.blocks = []*types.Block{b1, b2, b3, b4}
		return candidate
	}

	// The adversary withholds each branch's QCs from the other replica. Under
	// the former default 2-chain rule, n=4 made the fast threshold equal to the
	// ordinary quorum (3), so both local trees committed their conflicting b1.
	left := newBranch(0, "left")
	right := newBranch(1, "right")
	for _, candidate := range []*branch{left, right} {
		for _, block := range candidate.blocks[:3] {
			if err := processBlockForTest(candidate.engine.blockTree, block); err != nil {
				t.Fatal(err)
			}
		}
		if candidate.committed != 0 {
			t.Fatalf("two-chain QC disclosure committed conflicting branch at height %d", candidate.committed)
		}
	}

	// The normal 3-chain rule remains live once the next certified descendant
	// is available.
	if err := processBlockForTest(left.engine.blockTree, left.blocks[3]); err != nil {
		t.Fatal(err)
	}
	if left.committed != 1 {
		t.Fatalf("proved 3-chain path did not commit height 1: got %d", left.committed)
	}
}
