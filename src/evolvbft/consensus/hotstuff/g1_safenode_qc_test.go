package hotstuff

import (
	"testing"

	"evolvbft/evolvbft/types"
)

func TestG1VerifyQCRejectsNonPreparePhase(t *testing.T) {
	engine, keypairs := buildEngineVoteHarness(t)
	qc := newSignedQCForTest(t, keypairs, []byte("g1-non-prepare-qc"), 1, 1, 1, 0)
	qc.Phase = types.PhaseCommit

	if engine.verifyQC(qc) {
		t.Fatal("production QC verifier accepted a non-Prepare wire phase")
	}
}

func TestG1VerifyJustifyRejectsNonCanonicalBlockHash(t *testing.T) {
	engine, keypairs := buildEngineVoteHarness(t)
	qc := newSignedQCForTest(t, keypairs, []byte("g1-short-block-hash"), 1, 1, 1, 0)
	// The shared signed-QC fixture canonicalizes symbolic labels so valid-QC
	// tests satisfy the production 32-byte wire contract. Restore the malformed
	// input explicitly for this negative test.
	qc.BlockHash = []byte("g1-short-block-hash")

	if engine.verifyJustify(qc) != nil {
		t.Fatal("production justify verifier accepted a signed QC with a non-canonical block hash")
	}
}

func TestG1VerifyJustifyRejectsUnsignedForgedAndWrongDomain(t *testing.T) {
	engine, keypairs := buildEngineVoteHarness(t)
	blockHash := make([]byte, 32)
	copy(blockHash, []byte("g1-justify"))

	unsigned := types.NewQuorumCertificateWithIdentity(blockHash, 1, 1, 1, 0, types.PhasePrepare)
	if proof := engine.verifyJustify(unsigned); proof != nil {
		t.Fatal("unsigned justify QC produced a verification capability")
	}

	forged := newSignedQCForTest(t, keypairs, blockHash, 1, 1, 1, 0)
	forged.Signatures[1][0] ^= 0xff
	if proof := engine.verifyJustify(forged); proof != nil {
		t.Fatal("forged justify QC produced a verification capability")
	}

	wrongDomain := newSignedQCForTest(t, keypairs, blockHash, 1, 1, 1, 0)
	wrongDomain.ConfigID++
	if proof := engine.verifyJustify(wrongDomain); proof != nil {
		t.Fatal("wrong-domain justify QC produced a verification capability")
	}
}

func TestG1SafeNodeUnlockRequiresVerifiedHigherViewJustify(t *testing.T) {
	engine, keypairs := buildEngineVoteHarness(t)
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	genesisQC := types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide)
	genesisParent := make([]byte, 32)
	lockedBlock := types.NewBlockForDomain(1, genesisParent, []byte("g1-locked"), 1, domain, 0, 0, genesisQC, nil)
	if err := processBlockForTest(engine.blockTree, lockedBlock); err != nil {
		t.Fatalf("process locked block: %v", err)
	}
	lockedQC := newSignedQCForTest(t, keypairs, lockedBlock.Hash, 1, 1, 1, 0)
	engine.blockTree.lockedQC = lockedQC

	// A sibling branch is structurally valid but does not extend the lock.
	sibling := types.NewBlockForDomain(1, genesisParent, []byte("g1-sibling"), 2, domain, 0, 0, genesisQC, nil)
	if err := processBlockForTest(engine.blockTree, sibling); err != nil {
		t.Fatalf("process sibling block: %v", err)
	}

	higherQC := newSignedQCForTest(t, keypairs, sibling.Hash, 2, 1, 1, 0)
	higherCandidate := types.NewBlockForDomain(2, sibling.Hash, []byte("g1-higher"), 3, domain, 0, 0, higherQC, nil)
	proof := engine.verifyJustify(higherQC)
	if proof == nil || !engine.blockTree.safeNode(higherCandidate, proof) {
		t.Fatal("verified higher-view justify QC did not unlock a valid conflicting branch")
	}
	forgedProof := *proof
	forgedProof.seal = nil
	if engine.blockTree.safeNode(higherCandidate, &forgedProof) {
		t.Fatal("copied QC fields without the verifier seal unlocked a conflicting branch")
	}
	if engine.blockTree.SafeNode(higherCandidate) {
		t.Fatal("exported diagnostic SafeNode unexpectedly granted cryptographic unlock")
	}

	// Raising only the candidate view must not unlock the same conflicting
	// branch when its justify QC is at or below the durable lock view.
	sameViewQC := newSignedQCForTest(t, keypairs, sibling.Hash, 1, 1, 1, 0)
	candidateViewOnly := types.NewBlockForDomain(2, sibling.Hash, []byte("g1-candidate-view"), 99, domain, 0, 0, sameViewQC, nil)
	sameViewProof := engine.verifyJustify(sameViewQC)
	if sameViewProof == nil {
		t.Fatal("valid same-view justify QC was not verified")
	}
	if engine.blockTree.safeNode(candidateViewOnly, sameViewProof) {
		t.Fatal("candidate view alone unlocked a conflicting branch")
	}
}

func TestG1ExportedSafeNodeRejectsUnverifiedQCOnLockedBranch(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	genesisQC := types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide)
	locked := types.NewBlockForDomain(1, make([]byte, 32), []byte("g1-exported-locked"), 1, domain, 0, 0, genesisQC, nil)
	if err := processBlockForTest(engine.blockTree, locked); err != nil {
		t.Fatalf("process locked block: %v", err)
	}
	engine.blockTree.lockedQC = types.NewQuorumCertificateForDomain(locked.Hash, 1, domain, types.PhasePrepare)

	// A public SafeNode result must not authorize a proposal whose QC was not
	// cryptographically verified. Both an unsigned Prepare QC and a non-Prepare
	// QC name the locked parent, so the old exported helper incorrectly returned
	// true for either one.
	for _, phase := range []types.Phase{types.PhasePrepare, types.PhaseCommit} {
		forgedQC := types.NewQuorumCertificateForDomain(locked.Hash, 2, domain, phase)
		candidate := types.NewBlockForDomain(2, locked.Hash, []byte("g1-exported-forged"), 3, domain, 0, 0, forgedQC, nil)
		if engine.blockTree.SafeNode(candidate) {
			t.Fatalf("exported SafeNode authorized a proposal with an unverified phase %s QC", phase)
		}
	}
}

func TestG1SafeNodeRejectsUnverifiedQCOnLockedBranch(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	genesisQC := types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide)
	locked := types.NewBlockForDomain(1, make([]byte, 32), []byte("g1-internal-locked"), 1, domain, 0, 0, genesisQC, nil)
	if err := processBlockForTest(engine.blockTree, locked); err != nil {
		t.Fatalf("process locked block: %v", err)
	}
	engine.blockTree.lockedQC = types.NewQuorumCertificateForDomain(locked.Hash, 1, domain, types.PhasePrepare)
	forgedQC := types.NewQuorumCertificateForDomain(locked.Hash, 2, domain, types.PhasePrepare)
	candidate := types.NewBlockForDomain(2, locked.Hash, []byte("g1-internal-forged"), 3, domain, 0, 0, forgedQC, nil)
	if engine.blockTree.safeNode(candidate, nil) {
		t.Fatal("internal SafeNode accepted a QC-bearing proposal without a verifier capability")
	}
}

func TestG1SafeNodeRejectsJustifyAtOrAboveCandidateView(t *testing.T) {
	engine, keypairs := buildEngineVoteHarness(t)
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	genesisQC := types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide)
	locked := types.NewBlockForDomain(1, make([]byte, 32), []byte("g1-view-locked"), 1, domain, 0, 0, genesisQC, nil)
	if err := processBlockForTest(engine.blockTree, locked); err != nil {
		t.Fatalf("process locked block: %v", err)
	}
	engine.blockTree.lockedQC = newSignedQCForTest(t, keypairs, locked.Hash, 1, 1, 1, 0)
	qc := newSignedQCForTest(t, keypairs, locked.Hash, 2, 1, 1, 0)
	candidate := types.NewBlockForDomain(2, locked.Hash, []byte("g1-view-equal"), 2, domain, 0, 0, qc, nil)
	proof := engine.verifyJustify(qc)
	if proof == nil {
		t.Fatal("valid test QC was not verified")
	}
	if engine.blockTree.safeNode(candidate, proof) {
		t.Fatal("SafeNode accepted a proposal whose justify QC is not from a prior view")
	}
}
