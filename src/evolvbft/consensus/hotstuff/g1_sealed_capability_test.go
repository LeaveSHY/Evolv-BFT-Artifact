package hotstuff

import (
	"bytes"
	"testing"

	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

func TestG1UnboundExportedProcessBlockCannotMutateDirectTree(t *testing.T) {
	domain := g1HotstuffDomain(0)
	store := storage.NewStorageManagerWithDomain(0, domain)
	bt := NewBlockTreeWithDomain(store, nil, domain)
	genesisQC := types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide)
	block := g1HotstuffBlock(domain, 1, make([]byte, 32), 1, "g1-unbound-exported", genesisQC)

	if err := bt.ProcessBlock(block); err == nil {
		t.Fatal("unbound exported ProcessBlock mutated a direct BlockTree")
	}
	if store.HasBlock(block.Hash) {
		t.Fatal("unbound exported ProcessBlock stored a block")
	}
}

func TestG1RawExportedProcessBlockCannotAuthorizeVerifiedQC(t *testing.T) {
	engine, keypairs, domain := newP2Engine(t)
	genesisQC := types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide)
	parent := types.NewBlockForDomain(1, make([]byte, 32), []byte("g1-sealed-parent"), 1, domain, 0, 1, genesisQC, nil)
	if err := processBlockForTest(engine.blockTree, parent); err != nil {
		t.Fatalf("process trusted genesis child: %v", err)
	}

	qc := newDomainSignedQCForTest(t, keypairs, parent.Hash, 1, domain)
	child := types.NewBlockForDomain(2, parent.Hash, []byte("g1-sealed-child"), 2, domain, 0, 2, qc, nil)
	beforeHigh := engine.blockTree.GetHighQC()
	beforeLocked := engine.blockTree.GetLockedQC()
	beforeCommit := engine.blockTree.GetCommitQC()
	beforeHeight := engine.blockTree.GetLastCommittedHeight()

	if err := engine.blockTree.ProcessBlock(child); err == nil {
		t.Fatal("raw exported ProcessBlock authorized a cryptographically valid QC")
	}
	if engine.storage.HasBlock(child.Hash) {
		t.Fatal("raw exported ProcessBlock stored a proposal after the capability check failed")
	}
	if got := engine.blockTree.GetHighQC(); got.View != beforeHigh.View || !bytes.Equal(got.BlockHash, beforeHigh.BlockHash) {
		t.Fatalf("raw exported ProcessBlock changed HighQC: got=%+v before=%+v", got, beforeHigh)
	}
	if got := engine.blockTree.GetLockedQC(); got.View != beforeLocked.View || !bytes.Equal(got.BlockHash, beforeLocked.BlockHash) {
		t.Fatalf("raw exported ProcessBlock changed locked QC: got=%+v before=%+v", got, beforeLocked)
	}
	if got := engine.blockTree.GetCommitQC(); got.View != beforeCommit.View || !bytes.Equal(got.BlockHash, beforeCommit.BlockHash) {
		t.Fatalf("raw exported ProcessBlock changed commit QC: got=%+v before=%+v", got, beforeCommit)
	}
	if got := engine.blockTree.GetLastCommittedHeight(); got != beforeHeight {
		t.Fatalf("raw exported ProcessBlock changed committed height: got=%d before=%d", got, beforeHeight)
	}
}

func TestG1RawExportedOnVoteQCCannotAdvanceHighQC(t *testing.T) {
	engine, keypairs, domain := newP2Engine(t)
	qc := newSignedQCForTest(t, keypairs, []byte("g1-sealed-vote-qc"), 1, domain.Epoch, domain.ConfigID, domain.Lane)
	before := engine.blockTree.GetHighQC()

	if err := engine.blockTree.OnVoteQC(qc); err == nil {
		t.Fatal("raw exported OnVoteQC authorized a cryptographically valid QC")
	}
	if got := engine.blockTree.GetHighQC(); got.View != before.View || !bytes.Equal(got.BlockHash, before.BlockHash) {
		t.Fatalf("raw exported OnVoteQC changed HighQC: got=%+v before=%+v", got, before)
	}
}

func TestG1ProcessVerifiedBlockAcceptsSealedJustify(t *testing.T) {
	engine, keypairs, domain := newP2Engine(t)
	genesisQC := types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide)
	parent := types.NewBlockForDomain(1, make([]byte, 32), []byte("g1-sealed-green-parent"), 1, domain, 0, 1, genesisQC, nil)
	if err := processBlockForTest(engine.blockTree, parent); err != nil {
		t.Fatalf("process trusted genesis child: %v", err)
	}

	qc := newDomainSignedQCForTest(t, keypairs, parent.Hash, 1, domain)
	child := types.NewBlockForDomain(2, parent.Hash, []byte("g1-sealed-green-child"), 2, domain, 0, 2, qc, nil)
	proof := engine.verifyJustify(qc)
	if proof == nil {
		t.Fatal("valid signed QC did not produce a sealed capability")
	}
	if err := engine.blockTree.processVerifiedBlock(child, proof); err != nil {
		t.Fatalf("sealed capability did not authorize the verified child: %v", err)
	}
	if got := engine.blockTree.GetHighQC(); got == nil || got.View != qc.View || !bytes.Equal(got.BlockHash, qc.BlockHash) {
		t.Fatalf("verified child did not advance HighQC: got=%+v want=%+v", got, qc)
	}
}

func TestG1ProcessVerifiedBlockAcceptsLockedDescendant(t *testing.T) {
	engine, keypairs, domain := newP2Engine(t)
	genesisQC := types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide)
	locked := types.NewBlockForDomain(1, make([]byte, 32), []byte("g1-sealed-locked"), 1, domain, 0, 1, genesisQC, nil)
	if err := processBlockForTest(engine.blockTree, locked); err != nil {
		t.Fatalf("process locked genesis child: %v", err)
	}
	lockedQC := newDomainSignedQCForTest(t, keypairs, locked.Hash, 1, domain)
	engine.blockTree.lockedQC = lockedQC.Clone()

	descendant := types.NewBlockForDomain(2, locked.Hash, []byte("g1-sealed-descendant"), 2, domain, 0, 2, lockedQC, nil)
	proof := engine.verifyJustify(lockedQC)
	if proof == nil {
		t.Fatal("valid locked-parent QC did not produce a sealed capability")
	}
	if !engine.blockTree.safeNode(descendant, proof) {
		t.Fatal("a descendant of the durable lock was rejected by SafeNode")
	}
	if err := engine.blockTree.processVerifiedBlock(descendant, proof); err != nil {
		t.Fatalf("sealed capability did not authorize locked descendant: %v", err)
	}
}
