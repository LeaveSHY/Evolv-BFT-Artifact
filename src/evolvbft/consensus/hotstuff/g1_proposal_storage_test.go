package hotstuff

import (
	"bytes"
	"testing"

	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

func g1HotstuffDomain(lane uint64) types.SigningDomain {
	return types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: lane}
}

func g1HotstuffTree(t *testing.T, lane uint64) (*BlockTree, *storage.StorageManager, types.SigningDomain) {
	t.Helper()
	domain := g1HotstuffDomain(lane)
	validators := map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: []byte("v0"), Power: 1, IsActive: true},
		1: {ID: 1, PublicKey: []byte("v1"), Power: 1, IsActive: true},
		2: {ID: 2, PublicKey: []byte("v2"), Power: 1, IsActive: true},
	}
	store := storage.NewStorageManagerWithDomain(0, domain)
	bt := NewBlockTreeWithDomain(store, NewExecutor(types.NewValidatorSet(1, validators)), domain)
	installSyntheticQCVerifierForTests(bt)
	return bt, store, domain
}

func g1HotstuffBlock(domain types.SigningDomain, height uint64, parent []byte, view uint64, data string, qc *types.QuorumCertificate) *types.Block {
	return types.NewBlockForDomain(height, parent, []byte(data), view, domain, 0, int64(height), qc, nil)
}

func g1GenesisQC(domain types.SigningDomain) *types.QuorumCertificate {
	return types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide)
}

func TestG1ProcessBlockRejectsMissingParentWithoutStoragePollution(t *testing.T) {
	bt, store, domain := g1HotstuffTree(t, 0)
	parentHash := bytes.Repeat([]byte{0xA1}, 32)
	qc := types.NewQuorumCertificateForDomain(parentHash, 1, domain, types.PhasePrepare)
	block := g1HotstuffBlock(domain, 2, parentHash, 2, "missing-parent", qc)
	if err := bt.ProcessBlock(block); err == nil {
		t.Fatal("direct ProcessBlock accepted a proposal whose parent was not stored")
	}
	if store.HasBlock(block.Hash) {
		t.Fatal("rejected missing-parent block polluted storage")
	}
}

func TestG1ProcessBlockRejectsParentHeightAndDomainLaneMismatch(t *testing.T) {
	bt, store, domain := g1HotstuffTree(t, 0)
	genesis := g1HotstuffBlock(domain, 1, bytes.Repeat([]byte{0}, 32), 1, "genesis-child", g1GenesisQC(domain))
	if err := processBlockForTest(bt, genesis); err != nil {
		t.Fatal(err)
	}
	wrongHeightQC := types.NewQuorumCertificateForDomain(genesis.Hash, 1, domain, types.PhasePrepare)
	wrongHeight := g1HotstuffBlock(domain, 3, genesis.Hash, 2, "height-gap", wrongHeightQC)
	if err := bt.ProcessBlock(wrongHeight); err == nil {
		t.Fatal("parent height gap was accepted")
	}

	// A parent from another lane/configuration is never a valid successor. It
	// is inserted before the tree binds the storage to the expected domain so
	// the failure exercises BlockTree's parent-domain check rather than a
	// caller-side construction check.
	wrongDomain := g1HotstuffDomain(1)
	wrongParent := g1HotstuffBlock(wrongDomain, 1, bytes.Repeat([]byte{0}, 32), 1, "wrong-lane", g1GenesisQC(wrongDomain))
	legacyStore := storage.NewStorageManager(11)
	if err := legacyStore.PutBlock(wrongParent); err != nil {
		t.Fatal(err)
	}
	wrongTree := NewBlockTreeWithDomain(legacyStore, NewExecutor(types.NewValidatorSet(1, map[uint64]*types.Validator{0: {ID: 0, Power: 1, IsActive: true}})), domain)
	wrongParentQC := types.NewQuorumCertificateForDomain(wrongParent.Hash, 1, domain, types.PhasePrepare)
	wrongParentChild := g1HotstuffBlock(domain, 2, wrongParent.Hash, 2, "wrong-parent-domain", wrongParentQC)
	if err := wrongTree.ProcessBlock(wrongParentChild); err == nil {
		t.Fatal("cross-lane parent was accepted")
	}
	if store.HasBlock(wrongHeight.Hash) {
		t.Fatal("rejected height-gap block polluted storage")
	}
}

func TestG1ProcessBlockRejectsJustifyConfigOrLaneMismatch(t *testing.T) {
	bt, store, domain := g1HotstuffTree(t, 0)
	genesis := g1HotstuffBlock(domain, 1, bytes.Repeat([]byte{0}, 32), 1, "genesis-child", g1GenesisQC(domain))
	if err := processBlockForTest(bt, genesis); err != nil {
		t.Fatal(err)
	}
	for name, qc := range map[string]*types.QuorumCertificate{
		"config": types.NewQuorumCertificateForDomain(genesis.Hash, 1, types.SigningDomain{DeploymentVersion: 1, ConfigID: 2, Epoch: 1, Lane: 0}, types.PhasePrepare),
		"lane":   types.NewQuorumCertificateForDomain(genesis.Hash, 1, types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 1}, types.PhasePrepare),
	} {
		block := g1HotstuffBlock(domain, 2, genesis.Hash, 2, name, qc)
		if err := bt.ProcessBlock(block); err == nil {
			t.Fatalf("justify %s mismatch was accepted", name)
		}
		if store.HasBlock(block.Hash) {
			t.Fatalf("rejected %s mismatch polluted storage", name)
		}
	}
}

func TestG1VerifiedHighQCAndCertifiedAnchorSelectParent(t *testing.T) {
	bt, _, domain := g1HotstuffTree(t, 0)
	genesis := g1HotstuffBlock(domain, 1, bytes.Repeat([]byte{0}, 32), 1, "genesis-child", g1GenesisQC(domain))
	if err := processBlockForTest(bt, genesis); err != nil {
		t.Fatal(err)
	}
	qc := types.NewQuorumCertificateForDomain(genesis.Hash, 1, domain, types.PhasePrepare)
	if err := applyQCForTest(bt, qc); err != nil {
		t.Fatal(err)
	}
	parentHash, parentHeight, gotQC, err := bt.VerifiedProposalParent()
	if err != nil || !bytes.Equal(parentHash, genesis.Hash) || parentHeight != genesis.Height || gotQC == nil || gotQC.View != 1 {
		t.Fatalf("verified HighQC parent mismatch: hash=%x height=%d qc=%v err=%v", parentHash, parentHeight, gotQC, err)
	}

	anchorDigest := bytes.Repeat([]byte{0xCD}, 32)
	anchorHeight := uint64(10)
	if err := bt.InstallCertifiedAnchor(anchorDigest, anchorHeight, domain); err != nil {
		t.Fatal(err)
	}
	parentHash, parentHeight, gotQC, err = bt.VerifiedProposalParent()
	if err != nil || !bytes.Equal(parentHash, anchorDigest) || parentHeight != anchorHeight || gotQC == nil || gotQC.View != 0 {
		t.Fatalf("certified anchor parent mismatch: hash=%x height=%d qc=%v err=%v", parentHash, parentHeight, gotQC, err)
	}
}

func TestG1CertifiedAnchorIsAcceptedAsDurableParent(t *testing.T) {
	bt, _, domain := g1HotstuffTree(t, 0)
	anchorDigest := bytes.Repeat([]byte{0xA7}, 32)
	anchorHeight := uint64(10)
	if err := bt.InstallCertifiedAnchor(anchorDigest, anchorHeight, domain); err != nil {
		t.Fatal(err)
	}
	qc := types.NewQuorumCertificateForDomain(anchorDigest, 0, domain, types.PhaseDecide)
	child := g1HotstuffBlock(domain, anchorHeight+1, anchorDigest, 1, "successor-child", qc)
	if err := processBlockForTest(bt, child); err != nil {
		t.Fatalf("certified anchor parent was rejected: %v", err)
	}
	bad := g1HotstuffBlock(domain, anchorHeight+2, anchorDigest, 2, "anchor-height-jump", qc)
	if err := bt.ProcessBlock(bad); err == nil {
		t.Fatal("anchor child with non-contiguous height was accepted")
	}
}

func TestG1ParentHeightResolvesStoredBlockAndCertifiedAnchor(t *testing.T) {
	bt, _, domain := g1HotstuffTree(t, 0)
	genesis := g1HotstuffBlock(domain, 1, bytes.Repeat([]byte{0}, 32), 1, "genesis-child", g1GenesisQC(domain))
	if err := processBlockForTest(bt, genesis); err != nil {
		t.Fatal(err)
	}
	if got, err := bt.ParentHeight(genesis.Hash); err != nil || got != genesis.Height {
		t.Fatalf("stored parent height mismatch: got %d err=%v", got, err)
	}
	if _, err := bt.ParentHeight(bytes.Repeat([]byte{0xEE}, 32)); err == nil {
		t.Fatal("missing parent height lookup succeeded")
	}

	anchorDigest := bytes.Repeat([]byte{0xD4}, 32)
	const anchorHeight = 10
	if err := bt.InstallCertifiedAnchor(anchorDigest, anchorHeight, domain); err != nil {
		t.Fatal(err)
	}
	if got, err := bt.ParentHeight(anchorDigest); err != nil || got != anchorHeight {
		t.Fatalf("certified anchor height mismatch: got %d err=%v", got, err)
	}
}

func TestG1SpeculativeBlockCannotPolluteProposalHeightOrRank(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	domain := g1HotstuffDomain(0)
	speculative := types.NewBlockForDomain(99, bytes.Repeat([]byte{0}, 32), []byte("speculative"), 1, domain, 0, 99, g1GenesisQC(domain), nil)
	if err := engine.storage.PutBlock(speculative); err != nil {
		t.Fatal(err)
	}
	proposal := engine.buildProposalBlock(nil)
	if proposal.Height != 1 {
		t.Fatalf("speculative storage height polluted proposal height: got %d want 1", proposal.Height)
	}
	if proposal.Rank != int64(engine.rankState.ExpectedRank(1)) {
		t.Fatalf("speculative storage height polluted proposal rank: got %d want %d", proposal.Rank, engine.rankState.ExpectedRank(1))
	}
	if engine.rankState.HighestLocalHeight() != 0 {
		t.Fatalf("speculative block advanced committed rank state to %d", engine.rankState.HighestLocalHeight())
	}
}
