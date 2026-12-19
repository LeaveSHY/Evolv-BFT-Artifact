package hotstuff

import (
	"bytes"
	"testing"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

func newP2Engine(t *testing.T) (*Engine, map[uint64]*types.Keypair, types.SigningDomain) {
	t.Helper()
	keypairs := make(map[uint64]*types.Keypair, 4)
	validators := make(map[uint64]*types.Validator, 4)
	for id := uint64(0); id < 4; id++ {
		keypair, err := ebcrypto.GenerateKeyPair()
		if err != nil {
			t.Fatalf("generate keypair %d: %v", id, err)
		}
		keypairs[id] = &types.Keypair{PublicKey: keypair.PublicKey, PrivateKey: keypair.PrivateKey}
		validators[id] = &types.Validator{ID: id, PublicKey: keypair.PublicKey, Power: 1, IsActive: true}
	}
	valSet := types.NewValidatorSet(1, validators)
	store := storage.NewStorageManager(0)
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	registry := ebcrypto.NewKeyRegistry(nil)
	for id, keypair := range keypairs {
		if err := registry.InstallGenesis(id, domain, keypair.PublicKey); err != nil {
			t.Fatalf("install genesis key %d: %v", id, err)
		}
	}
	signer, err := ebcrypto.NewEd25519ConsensusSigner(0, domain, keypairs[0].PrivateKey)
	if err != nil {
		t.Fatalf("build identity-zero consensus signer: %v", err)
	}
	options := DefaultEngineOptions()
	options.ConsensusSigner = signer
	options.KeyRegistry = registry
	engine := NewEngineWithInstanceAndOptions(0, keypairs[0], valSet, nil, store, 0, 1, "p2", nil, options)
	return engine, keypairs, domain
}

// newDomainSignedQCForTest mirrors the production domain-bound vote
// transcript. newSignedQCForTest intentionally signs the raw QC payload for
// legacy verifier fixtures, whereas a strict engine's KeyRegistry verifies
// DomainSigningBytes(payload, SigningPurposeVote).
func newDomainSignedQCForTest(t *testing.T, keypairs map[uint64]*types.Keypair, blockHash []byte, view uint64, domain types.SigningDomain) *types.QuorumCertificate {
	t.Helper()
	qc := newSignedQCForTest(t, keypairs, blockHash, view, domain.Epoch, domain.ConfigID, domain.Lane)
	payload, err := types.QCSigningBytesForDomain(qc.BlockHash, qc.View, domain)
	if err != nil {
		t.Fatalf("build domain-bound QC payload: %v", err)
	}
	domainPayload, err := types.DomainSigningBytes(domain, types.SigningPurposeVote, payload)
	if err != nil {
		t.Fatalf("build domain-bound QC transcript: %v", err)
	}
	for validatorID := range qc.Signatures {
		qc.Signatures[validatorID] = ebcrypto.Sign(domainPayload, keypairs[validatorID].PrivateKey)
	}
	return qc
}

func TestG1ExportedSafeNodeRejectsNonInitialNoQCView(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	block := types.NewBlockForDomain(1, make([]byte, 32), []byte("g1-non-initial-no-qc"), 7, domain, 0, 1, nil, nil)

	if engine.blockTree.SafeNode(block) {
		t.Fatal("exported SafeNode accepted a non-initial no-QC proposal")
	}
}

func TestG1ExportedSafeNodeRejectsArbitraryCanonicalViewZeroNoQC(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	block := types.NewBlockForDomain(1, make([]byte, 32), []byte("g1-arbitrary-view-zero"), 0, domain, 0, 1, nil, nil)

	if engine.blockTree.SafeNode(block) {
		t.Fatal("exported SafeNode treated an arbitrary canonical view-zero block as trusted bootstrap")
	}
}

func TestG1VerifyQCRejectsBlockHashLengthMutation(t *testing.T) {
	engine, keypairs := buildEngineVoteHarness(t)
	canonicalHash := bytes.Repeat([]byte{0x41}, 32)
	qc := newSignedQCForTest(t, keypairs, canonicalHash, 1, 1, 1, 0)
	qc.BlockHash = append(qc.BlockHash, 0x42)
	qc.AggregatedSig = nil

	if engine.verifyQC(qc) {
		t.Fatal("verifyQC accepted a signed QC whose block hash was longer than SHA-256")
	}
}

func TestG1ExportedOnVoteQCRejectsNonPreparePhase(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	qc := types.NewQuorumCertificateForDomain(bytes.Repeat([]byte{0x43}, 32), 1, domain, types.PhaseCommit)

	if err := engine.blockTree.OnVoteQC(qc); err == nil {
		t.Fatal("exported OnVoteQC accepted a non-Prepare QC")
	}
}

func TestG1ProcessBlockRejectsNonPrepareJustify(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	genesis := types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide)
	parent := types.NewBlockForDomain(1, make([]byte, 32), []byte("g1-prepare-parent"), 1, domain, 0, 1, genesis, nil)
	if err := processBlockForTest(engine.blockTree, parent); err != nil {
		t.Fatalf("process parent: %v", err)
	}
	nonPrepare := types.NewQuorumCertificateForDomain(parent.Hash, 1, domain, types.PhaseCommit)
	child := types.NewBlockForDomain(2, parent.Hash, []byte("g1-non-prepare-child"), 2, domain, 0, 2, nonPrepare, nil)

	if err := engine.blockTree.ProcessBlock(child); err == nil {
		t.Fatal("exported ProcessBlock accepted a non-Prepare justify QC")
	}
}

func TestG1ProcessBlockRejectsUnverifiedJustifyQCAtLowLevel(t *testing.T) {
	engine, _, domain := newP2Engine(t)
	genesis := types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide)
	parent := types.NewBlockForDomain(1, make([]byte, 32), []byte("p2-parent"), 1, domain, 0, 1, genesis, nil)
	if err := processBlockForTest(engine.blockTree, parent); err != nil {
		t.Fatalf("process parent: %v", err)
	}
	unsigned := types.NewQuorumCertificateForDomain(parent.Hash, 1, domain, types.PhasePrepare)
	child := types.NewBlockForDomain(2, parent.Hash, []byte("p2-unverified"), 2, domain, 0, 2, unsigned, nil)
	if err := engine.blockTree.ProcessBlock(child); err == nil {
		t.Fatal("low-level ProcessBlock accepted an unverified justify QC")
	}
	if engine.storage.HasBlock(child.Hash) {
		t.Fatal("rejected unverified proposal polluted storage")
	}
}

func TestG1OnVoteQCRejectsUnverifiedQCAtLowLevel(t *testing.T) {
	engine, _, domain := newP2Engine(t)
	qc := types.NewQuorumCertificateForDomain(bytes.Repeat([]byte{0x51}, 32), 1, domain, types.PhasePrepare)
	if err := engine.blockTree.OnVoteQC(qc); err == nil {
		t.Fatal("low-level OnVoteQC accepted an unverified QC")
	}
	if got := engine.blockTree.GetHighQC(); got == nil || got.View != 0 {
		t.Fatalf("rejected QC changed HighQC: %+v", got)
	}
}

func TestG1ProcessBlockRequiresJustifyViewBelowBlockAndEqualParent(t *testing.T) {
	engine, keypairs, domain := newP2Engine(t)
	genesis := types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide)
	parent := types.NewBlockForDomain(1, make([]byte, 32), []byte("p2-view-parent"), 1, domain, 0, 1, genesis, nil)
	if err := processBlockForTest(engine.blockTree, parent); err != nil {
		t.Fatalf("process parent: %v", err)
	}

	equalBlockView := newSignedQCForTest(t, keypairs, parent.Hash, 1, 1, 1, 0)
	equalBlock := types.NewBlockForDomain(2, parent.Hash, []byte("p2-equal-block-view"), 1, domain, 0, 2, equalBlockView, nil)
	if err := engine.blockTree.ProcessBlock(equalBlock); err == nil {
		t.Fatal("ProcessBlock accepted a justify QC at the proposal view")
	}

	notParentView := newSignedQCForTest(t, keypairs, parent.Hash, 0, 1, 1, 0)
	notParent := types.NewBlockForDomain(2, parent.Hash, []byte("p2-parent-view-mismatch"), 2, domain, 0, 2, notParentView, nil)
	if err := engine.blockTree.ProcessBlock(notParent); err == nil {
		t.Fatal("ProcessBlock accepted a justify QC from a view other than the parent view")
	}
}

func TestG1ZeroDomainGenesisWildcardIsNotTrustedForInstalledDomain(t *testing.T) {
	engine, _, domain := newP2Engine(t)
	legacyZeroDomain := types.NewQuorumCertificate(nil, 0, 0, types.PhaseDecide)
	if engine.blockTree.IsTrustedGenesisOrAnchorQC(legacyZeroDomain, domain) {
		t.Fatal("zero-domain legacy genesis wildcard was trusted for a non-zero installed domain")
	}
}
