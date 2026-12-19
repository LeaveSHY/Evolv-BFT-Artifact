package hotstuff

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"sync"
	"testing"
	"time"

	ebcrypto "evolvbft/evolvbft/crypto"
	ebnet "evolvbft/evolvbft/network/libp2p"
	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

func nativeExtendedViewQC(t *testing.T, keys map[uint64]*types.Keypair, hash []byte, view types.ViewID, domain types.SigningDomain) *types.QuorumCertificate {
	t.Helper()
	qc := types.NewQuorumCertificateForDomain(hash, view, domain, types.PhasePrepare)
	payload, err := types.QCSigningBytesForDomain(hash, view, domain)
	if err != nil {
		t.Fatal(err)
	}
	input, err := types.DomainSigningBytes(domain, types.SigningPurposeVote, payload)
	if err != nil {
		t.Fatal(err)
	}
	for _, actor := range []uint64{0, 1, 2} {
		qc.Signatures[actor] = ebcrypto.Sign(input, keys[actor].PrivateKey)
	}
	qc.NumSignatures = len(qc.Signatures)
	return qc
}

func TestNativeExtendedViewTreeAcceptsVerifiedParentAndFourthTrigger(t *testing.T) {
	engine, keys, domain := newP2Engine(t)
	view := types.ViewIDFromUint64(math.MaxUint64).Succ()
	genesis := types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide)
	parent := types.NewBlockForDomain(1, make([]byte, 32), []byte("extended-tree-1"), view, domain, 0, 1, genesis, nil)
	proof, err := engine.verifyProposalJustify(parent)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.blockTree.processVerifiedBlock(parent, &proof); err != nil {
		t.Fatalf("verified initial parent rejected: %v", err)
	}
	var first = parent
	for height := uint64(2); height <= 4; height++ {
		qc := nativeExtendedViewQC(t, keys, parent.Hash, view, domain)
		if !engine.verifyQC(qc) {
			t.Fatal("fixture has no real valid parent certificate")
		}
		view = view.Succ()
		child := types.NewBlockForDomain(height, parent.Hash, []byte("extended-tree-child"), view, domain, 0, int64(height), qc, nil)
		proof, err := engine.verifyProposalJustify(child)
		if err != nil {
			t.Fatalf("native certificate rejected at height %d: %v", height, err)
		}
		if err := engine.blockTree.processVerifiedBlock(child, &proof); err != nil {
			t.Fatalf("full-view certified child rejected at height %d: %v", height, err)
		}
		if height < 4 && engine.blockTree.GetLastCommittedHeight() != 0 {
			t.Fatal("tree decided before processing the independent fourth trigger")
		}
		parent = child
	}
	if engine.blockTree.GetLastCommittedHeight() != first.Height ||
		!bytes.Equal(engine.blockTree.GetCommitQC().BlockHash, first.Hash) {
		t.Fatal("independent fourth trigger did not decide the original extended-view block")
	}
}

// Gapped authenticated parent links are valid candidates, but they do not
// form an adjacent three-certificate decision window.
func TestNativeNonAdjacentCertificateViewsDoNotDecideAfterFourthTrigger(t *testing.T) {
	engine, keys, domain := newP2Engine(t)
	view := types.ViewIDFromUint64(1)
	genesis := types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide)
	parent := types.NewBlockForDomain(1, make([]byte, 32), []byte("non-adjacent-first"), view, domain, 0, 1, genesis, nil)
	proof, err := engine.verifyProposalJustify(parent)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.blockTree.processVerifiedBlock(parent, &proof); err != nil {
		t.Fatal(err)
	}
	for height := uint64(2); height <= 4; height++ {
		qc := nativeExtendedViewQC(t, keys, parent.Hash, view, domain)
		view = view.AddUint64(2)
		block := types.NewBlockForDomain(height, parent.Hash, []byte("non-adjacent-child"), view, domain, 0, int64(height), qc, nil)
		proof, err := engine.verifyProposalJustify(block)
		if err != nil {
			t.Fatal(err)
		}
		if err := engine.blockTree.processVerifiedBlock(block, &proof); err != nil {
			t.Fatal(err)
		}
		parent = block
	}
	if engine.blockTree.GetLastCommittedHeight() != 0 {
		t.Fatal("gapped certificate views created a decision without an adjacent window")
	}
	t.Log("views 1, 3, 5, 7 remain accepted candidates without a decision")
}

func TestNativeAdjacentCertificateViewsDecideAfterNonAdjacentFourthTrigger(t *testing.T) {
	engine, keys, domain := newP2Engine(t)
	views := []types.ViewID{
		types.ViewIDFromUint64(math.MaxUint64),
		types.ViewIDFromUint64(math.MaxUint64).Succ(),
		types.ViewIDFromUint64(math.MaxUint64).AddUint64(2),
		types.ViewIDFromUint64(math.MaxUint64).AddUint64(7),
	}
	genesis := types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide)
	parent := types.NewBlockForDomain(1, make([]byte, 32), []byte("adjacent-first"), views[0], domain, 0, 1, genesis, nil)
	proof, err := engine.verifyProposalJustify(parent)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.blockTree.processVerifiedBlock(parent, &proof); err != nil {
		t.Fatal(err)
	}
	first := parent
	for height := uint64(2); height <= 4; height++ {
		qc := nativeExtendedViewQC(t, keys, parent.Hash, parent.GetViewID(), domain)
		block := types.NewBlockForDomain(height, parent.Hash, []byte("adjacent-child"), views[height-1], domain, 0, int64(height), qc, nil)
		proof, err := engine.verifyProposalJustify(block)
		if err != nil {
			t.Fatal(err)
		}
		if err := engine.blockTree.processVerifiedBlock(block, &proof); err != nil {
			t.Fatal(err)
		}
		if height < 4 && engine.blockTree.GetLastCommittedHeight() != 0 {
			t.Fatal("adjacent window decided without the independent fourth trigger")
		}
		parent = block
	}
	if engine.blockTree.GetLastCommittedHeight() != first.Height ||
		!bytes.Equal(engine.blockTree.GetCommitQC().BlockHash, first.Hash) {
		t.Fatal("adjacent certificates did not decide after a later independent trigger")
	}
}

func TestNativeExtendedCapabilityBindsFullViewAfterVerification(t *testing.T) {
	engine, keys, domain := newP2Engine(t)
	view := types.ViewIDFromUint64(math.MaxUint64).Succ()
	qc := nativeExtendedViewQC(t, keys, bytes.Repeat([]byte{0x72}, 32), view, domain)
	proof := engine.verifyJustify(qc)
	if proof == nil || !proof.matches(qc) {
		t.Fatal("real extended-view certificate did not yield its complete verification capability")
	}
	changed := qc.Clone()
	changed.SetViewID(view.Succ())
	if proof.matches(changed) {
		t.Fatal("capability accepted a different complete view with the same legacy cache value")
	}
	if !proof.getViewID().Equal(view) {
		t.Fatal("capability did not retain the verified full view")
	}
}

// A stored candidate is not a decision. A fresh view may retain another
// candidate at the same valid rank while the finalized prefix stays empty.
func TestNativeUncertifiedStoredRankAcceptsFreshViewProposal(t *testing.T) {
	engine, _, domain := newP2Engine(t)
	if err := engine.blockTree.SetRankLayout(0, 1); err != nil {
		t.Fatal(err)
	}
	genesis := types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide)
	first := types.NewBlockForDomain(1, make([]byte, 32), []byte("same-business-value"), 1, domain, 0, 1, genesis, nil)
	proof, err := engine.verifyProposalJustify(first)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.blockTree.processVerifiedBlock(first, &proof); err != nil {
		t.Fatal(err)
	}
	if engine.blockTree.GetHighQC().GetViewID().IsZero() == false || engine.blockTree.GetLastCommittedHeight() != 0 {
		t.Fatal("first proposal unexpectedly obtained a certificate or a decision")
	}
	retry := types.NewBlockForDomain(1, make([]byte, 32), []byte("same-business-value"), 2, domain, 1, 1, genesis, nil)
	if _, err := engine.verifyProposalJustify(retry); err != nil {
		t.Fatalf("new view lost its independently verified genesis justification: %v", err)
	}
	if err := engine.blockTree.ValidateProposalStructure(retry); err != nil {
		t.Fatalf("undecided rank prevented a fresh-view proposal: %v", err)
	}
	proof, err = engine.verifyProposalJustify(retry)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.blockTree.processVerifiedBlock(retry, &proof); err != nil {
		t.Fatalf("fresh-view proposal did not pass the real mutation boundary: %v", err)
	}
	candidates, err := engine.storage.GetBlocksByHeight(1)
	if err != nil || len(candidates) != 2 {
		t.Fatalf("candidate store did not retain both views: count=%d error=%v", len(candidates), err)
	}
	if engine.blockTree.GetLastCommittedHeight() != 0 {
		t.Fatal("retaining a second candidate created a decision")
	}
}

func TestNativeCandidateDecisionBoundarySurvivesRestart(t *testing.T) {
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	path := filepath.Join(t.TempDir(), "candidate-prefix.wal")
	store, err := storage.NewDurableStorageManager(0, path, domain)
	if err != nil {
		t.Fatal(err)
	}
	genesis := types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide)
	left := types.NewBlockForDomain(1, make([]byte, 32), []byte("candidate-left"), 1, domain, 0, 1, genesis, nil)
	right := types.NewBlockForDomain(1, make([]byte, 32), []byte("candidate-right"), 2, domain, 1, 1, genesis, nil)
	for _, block := range []*types.Block{left, right} {
		if err := store.PutBlock(block); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.MarkCommitted(left); err != nil {
		t.Fatal(err)
	}
	if err := store.ValidateCandidatePrefix(right); !errors.Is(err, storage.ErrCommittedFork) {
		t.Fatalf("candidate substituted a decided result: %v", err)
	}
	if err := store.MarkCommitted(right); !errors.Is(err, storage.ErrCommittedFork) {
		t.Fatalf("commit substituted a decided result: %v", err)
	}
	// The branch conflict can be below the candidate's own height.
	forkChild := types.NewBlockForDomain(2, right.Hash, nil, 3, domain, 2, 2,
		types.NewQuorumCertificateForDomain(right.Hash, 2, domain, types.PhasePrepare), nil)
	if err := store.ValidateCandidatePrefix(forkChild); !errors.Is(err, storage.ErrCommittedFork) {
		t.Fatalf("higher candidate bypassed the decided parent branch: %v", err)
	}
	child := types.NewBlockForDomain(2, left.Hash, nil, 3, domain, 2, 2,
		types.NewQuorumCertificateForDomain(left.Hash, 1, domain, types.PhasePrepare), nil)
	if err := store.PutBlock(child); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkCommitted(child); err != nil {
		t.Fatal(err)
	}
	otherAtOldHeight := types.NewBlockForDomain(1, make([]byte, 32), []byte("old-height-replacement"), 4, domain, 3, 1, genesis, nil)
	if err := store.PutBlock(otherAtOldHeight); !errors.Is(err, storage.ErrCommittedFork) {
		t.Fatalf("older decided height accepted a new hash after the tip advanced: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := storage.NewDurableStorageManager(0, path, domain)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	candidates, err := reopened.GetBlocksByHeight(1)
	if err != nil || len(candidates) != 2 {
		t.Fatalf("restart confused retained candidates with a decided result: candidates=%d error=%v", len(candidates), err)
	}
	prefix, err := reopened.GetCommittedBlocksForDomain(domain)
	if err != nil || len(prefix) != 2 || !bytes.Equal(prefix[0].Hash, left.Hash) || !bytes.Equal(prefix[1].Hash, child.Hash) {
		t.Fatalf("restart did not recover the exact decided prefix: %v", err)
	}
	if err := reopened.ValidateCandidatePrefix(forkChild); !errors.Is(err, storage.ErrCommittedFork) {
		t.Fatalf("restart lost decided ancestry protection: %v", err)
	}
}

// These engines use the real startup decision/permit, key registry, signer,
// and write-before-sign store. The trace below supplies delivery order;
// it does not replace signing with fixture-generated signatures.
func nativeCandidateVotingEngines(t *testing.T, recordings ...*[]*nativeRecordedConsensusSigner) ([]*Engine, types.SigningDomain) {
	t.Helper()
	_, keys, domain := newP2Engine(t)
	registry := ebcrypto.NewKeyRegistry(nil)
	validators := make(map[uint64]*types.Validator)
	for id, key := range keys {
		if err := registry.InstallGenesis(id, domain, key.PublicKey); err != nil {
			t.Fatal(err)
		}
		validators[id] = &types.Validator{ID: id, PublicKey: key.PublicKey, Power: 1, IsActive: true}
	}
	valSet := types.NewValidatorSet(domain.Epoch, validators)
	var engines []*Engine
	for id := uint64(0); id < 4; id++ {
		signer, err := ebcrypto.NewEd25519ConsensusSigner(id, domain, keys[id].PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		var network *ebnet.P2PNetwork
		var signingBoundary ebcrypto.ConsensusSigner = signer
		if len(recordings) != 0 {
			recorder := &nativeRecordedConsensusSigner{Ed25519ConsensusSigner: signer}
			*recordings[0] = append(*recordings[0], recorder)
			signingBoundary = recorder
			network, err = ebnet.NewInProcessNetwork(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(network.Host.Network().ListenAddresses()) != 0 || len(network.Host.Network().Peers()) != 0 {
				t.Fatal("in-process verification unexpectedly opened a network listener or connection")
			}
			t.Cleanup(func() { _ = network.Close() })
		}
		group := NewCertifiedVotingGroup()
		var safety ConsensusSafetyStore = NewMemoryConsensusSafetyStore()
		if len(recordings) != 0 {
			safety, err = NewFileConsensusSafetyStore(filepath.Join(t.TempDir(), "candidate-safety.wal"))
			if err != nil {
				t.Fatal(err)
			}
		}
		opts := DefaultEngineOptions()
		opts.DeploymentVersion = domain.DeploymentVersion
		opts.ConsensusSigner = signingBoundary
		opts.KeyRegistry = registry
		opts.ConsensusSafetyStore = safety
		opts.VotingGroup = group
		store := storage.NewStorageManagerWithDomain(id, domain)
		engine := NewEngineWithInstanceAndOptions(id, keys[id], valSet, network, store, 0, 1, "native-candidate-check", nil, opts)
		vector := applicationBoundStartupVector(t)
		state, err := safety.Load()
		if err != nil || state == nil {
			t.Fatalf("candidate voter has no real genesis safety state: %v", err)
		}
		vector.SafetyStates = []ConsensusSafetyState{*state}
		decision := ReconcileCertifiedStartup(vector)
		if !decision.Ready {
			t.Fatalf("candidate voter startup is not ready: %+v", decision)
		}
		record, err := NewStartupDecisionRecordV2(vector, decision)
		if err != nil {
			t.Fatal(err)
		}
		decisionStore, err := NewFileStartupDecisionStore(filepath.Join(t.TempDir(), "candidate-startup.wal"))
		if err != nil {
			t.Fatal(err)
		}
		if err := decisionStore.AppendV2(record); err != nil {
			t.Fatal(err)
		}
		permit, err := NewStartupReleasePermit(decisionStore, vector)
		if err != nil {
			t.Fatal(err)
		}
		if err := engine.SealStartupConfiguration(permit); err != nil {
			t.Fatal(err)
		}
		plan, err := PreflightCertifiedStartupRelease([]*Engine{engine}, permit)
		if err != nil {
			t.Fatal(err)
		}
		if err := CommitCertifiedStartupRelease(plan); err != nil {
			t.Fatal(err)
		}
		if engine.VotingFenced() || !engine.ConsensusSafetyReady() {
			t.Fatal("candidate voter still has a real startup or durability fence")
		}
		engines = append(engines, engine)
	}
	return engines, domain
}

func TestNativeCandidateViewChangeKeepsPerViewVoteReservation(t *testing.T) {
	engines, domain := nativeCandidateVotingEngines(t)
	voter := engines[0]
	genesis := types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide)
	first := types.NewBlockForDomain(1, make([]byte, 32), []byte("first-candidate"), 1, domain, 0, 1, genesis, nil)
	next := types.NewBlockForDomain(1, make([]byte, 32), []byte("next-view-candidate"), 2, domain, 1, 1, genesis, nil)
	for _, block := range []*types.Block{first, next} {
		proof, err := voter.verifyProposalJustify(block)
		if err != nil {
			t.Fatal(err)
		}
		if err := voter.blockTree.processVerifiedBlock(block, &proof); err != nil {
			t.Fatal(err)
		}
		var hash types.Hash
		copy(hash[:], block.Hash)
		if _, err := voter.newConsensusVote(hash, block.GetViewID(), domain, nil); err != nil {
			t.Fatal(err)
		}
	}
	conflict := types.NewBlockForDomain(1, make([]byte, 32), []byte("conflict-in-the-same-view"),
		next.GetViewID(), domain, 1, 1, genesis, nil)
	var hash types.Hash
	copy(hash[:], conflict.Hash)
	if _, err := voter.newConsensusVote(hash, next.GetViewID(), domain, nil); err == nil {
		t.Fatal("retaining candidates erased the existing per-view signing reservation")
	}
}

// Joint safety test. Leaders build from their own delivered highest QC,
// and every certificate is collected from actual reserved native votes.
// Only the final trigger messages have different recipients.
// This is a controlled core-state-machine trace, without socket scheduling.
func TestNativeNonAdjacentCandidateBranchesCannotDecideConflictingBlocks(t *testing.T) {
	engines, domain := nativeCandidateVotingEngines(t)
	certificates := make(map[uint64]*types.QuorumCertificate)
	blocks := make(map[uint64]*types.Block)
	parents := map[uint64]uint64{1: 0, 2: 0, 3: 1, 4: 2, 5: 3, 6: 4, 7: 5, 8: 6}
	for view := uint64(1); view <= 8; view++ {
		leaderID := (view - 1) % 4
		leader := engines[leaderID]
		if view == 8 {
			// Three current-view timeout statements use the actual stored
			// highest QCs. Their native signatures form a real TC whose
			// highest certificate is on the even-view branch.
			var tc *types.TimeoutCertificate
			for _, actor := range []uint64{1, 2, 3} {
				voter := engines[actor]
				if !voter.pacemaker.GetCurrentViewID().Equal(types.ViewIDFromUint64(7)) {
					t.Fatal("timeout signer is not in the actual current view")
				}
				payload, err := types.TimeoutSigningBytesForDomain(types.ViewIDFromUint64(7), domain)
				if err != nil {
					t.Fatal(err)
				}
				if err := voter.reserveConsensusStatement(types.SigningPurposeTimeout, domain, 7, payload); err != nil {
					t.Fatal(err)
				}
				signature, err := voter.signConsensusPayload(types.SigningPurposeTimeout, domain, payload)
				if err != nil {
					t.Fatal(err)
				}
				tv := &types.TimeoutVote{
					View: 7, ViewID: types.ViewIDFromUint64(7), DeploymentVersion: domain.DeploymentVersion,
					Epoch: domain.Epoch, ConfigID: domain.ConfigID, Lane: domain.Lane,
					VoterID: actor, HighestQC: voter.timeoutVoteHighestQC(), Signature: signature,
				}
				tc = leader.vcm.HandleTimeoutVote(tv)
			}
			if tc == nil || !leader.verifyTC(tc) || tc.HighestQC == nil ||
				!tc.HighestQC.GetViewID().Equal(types.ViewIDFromUint64(6)) {
				t.Fatal("real timeout certificate did not retain the even branch's highest certificate")
			}
			message := leader.newTCBackedNewViewMessage(tc)
			if message == nil {
				t.Fatal("real timeout certificate has no native NewView message")
			}
			if err := leader.signConsensusMessage(message); err != nil {
				t.Fatal(err)
			}
			for _, actor := range []uint64{1, 3} {
				engines[actor].handleMessage(message)
			}
			if !leader.pacemaker.GetCurrentViewID().Equal(types.ViewIDFromUint64(8)) {
				t.Fatal("verified NewView message did not establish the eighth native view")
			}
		}
		parentView := parents[view]
		if parentView != 0 {
			qc := certificates[parentView]
			proof := leader.verifyJustify(qc)
			if proof == nil {
				t.Fatalf("leader lacks a real delivered parent certificate at view %d", view)
			}
			if err := leader.blockTree.applyVerifiedQC(qc, proof); err != nil {
				t.Fatal(err)
			}
		}
		// View eight may be entered after the timeout at view seven.
		// The timer/transport schedule is outside this core trace.
		if leader.pacemaker.GetCurrentViewID().Cmp(types.ViewIDFromUint64(view)) < 0 {
			leader.pacemaker.AdvanceViewID(types.ViewIDFromUint64(view - 1))
		}
		if !leader.pacemaker.GetCurrentViewID().Equal(types.ViewIDFromUint64(view)) ||
			leader.pacemaker.GetLeaderID(types.ViewIDFromUint64(view)) != leaderID {
			t.Fatalf("native leader/view is inconsistent at view %d", view)
		}
		block := leader.buildProposalBlock(nil)
		if parentView != 0 && !bytes.Equal(block.Parent, blocks[parentView].Hash) {
			t.Fatalf("native proposal builder did not use its delivered highest QC at view %d", view)
		}
		blocks[view] = block
		recipients := []uint64{0, 1, 2, 3}
		if view == 7 {
			recipients = []uint64{0, 2} // Includes the actual proposer.
		}
		if view == 8 {
			recipients = []uint64{1, 3}
		}
		for _, actor := range recipients {
			voter := engines[actor]
			if allowed, reason := voter.validateProposalConstraint(block); !allowed {
				t.Fatalf("native proposal guard rejected view %d at actor %d: %s", view, actor, reason)
			}
			proof, err := voter.verifyProposalJustify(block)
			if err != nil {
				t.Fatal(err)
			}
			if !voter.blockTree.safeNode(block, &proof) {
				t.Fatalf("native lock blocked view %d at actor %d", view, actor)
			}
			if err := voter.blockTree.processVerifiedBlock(block, &proof); err != nil {
				t.Fatalf("native processing blocked view %d at actor %d: %v", view, actor, err)
			}
			if actor != leaderID {
				voter.pacemaker.AdvanceViewID(block.GetViewID())
			}
			if view > 6 {
				continue
			}
			var blockID types.Hash
			copy(blockID[:], block.Hash)
			vote, err := voter.newConsensusVote(blockID, block.GetViewID(), domain, nil)
			if err != nil {
				t.Fatal(err)
			}
			leader.handleVote(vote)
		}
		if view <= 6 {
			key := leader.collectorKey(types.ViewIDFromUint64(view), domain.Epoch, domain.ConfigID, domain.Lane, block.Hash)
			collector := leader.voteCollectors[key]
			if collector == nil || !collector.done || !leader.verifyQC(collector.qc) {
				t.Fatalf("actual native votes did not form the certificate at view %d", view)
			}
			certificates[view] = collector.qc.Clone()
			// The native collector advances its local proposer only at QC.
			if !leader.pacemaker.GetCurrentViewID().Equal(types.ViewIDFromUint64(view + 1)) {
				t.Fatal("native QC collector did not advance its proposer view")
			}
		}
	}
	left, err := engines[0].storage.GetCommittedBlocksForDomain(domain)
	if err != nil {
		t.Fatal(err)
	}
	right, err := engines[3].storage.GetCommittedBlocksForDomain(domain)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 && len(right) != 0 && !bytes.Equal(left[0].Hash, right[0].Hash) {
		t.Fatalf("native nonadjacent branches produced conflicting decisions at height 1: left view=%s hash=%x right view=%s hash=%x",
			left[0].GetViewID(), left[0].Hash, right[0].GetViewID(), right[0].Hash)
	}
	if len(left) != 0 || len(right) != 0 {
		t.Fatal("an interleaved gapped branch was accepted as an adjacent decision window")
	}
}

type nativeRecordedSignature struct {
	payload   []byte
	signature []byte
}

// Instrument the actual signer without granting additional signing authority.
// Other signer methods, including the durable handoff fence, are unchanged.
type nativeRecordedConsensusSigner struct {
	*ebcrypto.Ed25519ConsensusSigner
	mu     sync.Mutex
	events []nativeRecordedSignature
}

func (s *nativeRecordedConsensusSigner) Sign(purpose types.SigningPurpose, payload []byte) (types.DomainSignature, error) {
	signature, err := s.Ed25519ConsensusSigner.Sign(purpose, payload)
	if err == nil {
		s.mu.Lock()
		s.events = append(s.events, nativeRecordedSignature{
			payload: append([]byte(nil), payload...), signature: append([]byte(nil), signature.Signature...),
		})
		s.mu.Unlock()
	}
	return signature, err
}

// Recover the message from the actual JSON signing input and its actual
// signature, then exercise the production Gob transport in both directions.
func (s *nativeRecordedConsensusSigner) message(t *testing.T, kind types.MessageType, view uint64) *types.Message {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for index := len(s.events) - 1; index >= 0; index-- {
		event := s.events[index]
		var message types.Message
		if json.Unmarshal(event.payload, &message) != nil || message.Type != kind ||
			!message.GetViewID().Equal(types.ViewIDFromUint64(view)) {
			continue
		}
		message.Signature = append([]byte(nil), event.signature...)
		encoded, err := types.EncodeMessage(&message)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := types.DecodeMessage(encoded)
		if err != nil {
			t.Fatal(err)
		}
		input, err := decoded.SigningBytes()
		if err != nil || !bytes.Equal(input, event.payload) {
			t.Fatal("transport changed the actual signed message input")
		}
		return decoded
	}
	t.Fatalf("no actual signed message of type %d in view %d", kind, view)
	return nil
}

// Obtain the original vertex and certificate from the actual mempool. A
// certificate alone is insufficient to construct the full proposal carrier.
// This finite test still does not assert a formal mempool refinement.
func nativeCandidateAuthorCertificate(t *testing.T, author *Engine, round uint64, parent *types.VertexCertificate) *types.VertexCertificate {
	t.Helper()
	author.mempool.Start()
	tx := &types.Transaction{Payload: []byte(fmt.Sprintf("candidate-input-%d-%d", author.nodeID, round))}
	if err := author.mempool.SubmitTransaction(tx); err != nil {
		t.Fatal(err)
	}
	select {
	case certificates := <-author.mempool.GetProposalChan():
		if len(certificates) != 1 {
			t.Fatal("expected one original mempool vertex")
		}
		certificate := certificates[0]
		vertex := author.mempool.GetVertex(certificate.VertexHash)
		if vertex == nil || vertex.Epoch != author.currentEpoch || vertex.Round != round ||
			len(vertex.Txs) != 1 || !bytes.Equal(vertex.Txs[0].Payload, tx.Payload) ||
			!ed25519.Verify(author.keypair.PublicKey, vertex.Hash[:], vertex.Signature) {
			t.Fatal("mempool did not preserve the actual original input and author signature")
		}
		if parent != nil && (len(vertex.Parents) != 1 || vertex.Parents[0] != parent.VertexHash) {
			t.Fatal("mempool input lost its original parent")
		}
		return certificate
	case <-time.After(time.Second):
		t.Fatal("actual mempool did not produce an original input certificate")
		return nil
	}
}

// One Byzantine relay (node 1) may forward already valid certificates. The
// other nodes run real local proposal generation, signing and message handlers.
// Local networks publish successfully but are not connected. Delivery remains
// controlled; no socket schedule or complete infinite behavior is claimed.
// Actual collector announcements drive all subsequent proposals. Inputs are
// buffered before certificate delivery, exercising readiness and notification
// wakeup without a Byzantine relay. Delivery is controlled, with no listeners.
func TestNativeAuthenticatedCertificateNotificationsDriveAdjacentSuffix(t *testing.T) {
	var recordings []*nativeRecordedConsensusSigner
	engines, domain := nativeCandidateVotingEngines(t, &recordings)
	inputs := make(map[uint64]*types.VertexCertificate)
	for view := uint64(1); view <= 12; view++ {
		leaderID := (view - 1) % 4
		leader := engines[leaderID]
		if view == 1 {
			input := nativeCandidateAuthorCertificate(t, leader, 1, nil)
			inputs[leaderID] = input
			leader.handleMempoolProposal([]*types.VertexCertificate{input})
		}
		proposal := recordings[leaderID].message(t, types.MsgProposal, view)
		if view < 12 {
			nextID := view % 4
			next := engines[nextID]
			input := nativeCandidateAuthorCertificate(t, next, (view+4)/4, inputs[nextID])
			inputs[nextID] = input
			next.handleMempoolProposal([]*types.VertexCertificate{input})
		}
		for _, actor := range []uint64{0, 1, 2, 3} {
			if actor == leaderID {
				continue
			}
			engines[actor].handleMessage(proposal)
			leader.handleMessage(recordings[actor].message(t, types.MsgVote, view))
		}
		key := leader.collectorKey(proposal.Block.GetViewID(), domain.Epoch, domain.ConfigID, domain.Lane, proposal.Block.Hash)
		collector := leader.voteCollectors[key]
		if collector == nil || !collector.done || !leader.verifyQC(collector.qc) {
			t.Fatalf("actual certificate was not formed in view %d", view)
		}
		entry := recordings[leaderID].message(t, types.MsgNewView, view+1)
		if entry.QC == nil || entry.TC != nil || !bytes.Equal(entry.QC.BlockHash, proposal.Block.Hash) {
			t.Fatal("actual announcement does not carry the formed certificate")
		}
		for _, actor := range []uint64{0, 1, 2, 3} {
			engines[actor].handleMessage(entry)
		}
		if view < 12 && !engines[view%4].lastProposedViewID.Equal(types.ViewIDFromUint64(view+1)) {
			t.Fatal("retained pending input was not proposed when its current-view certificate arrived")
		}
	}
	var decidedHash []byte
	for _, engine := range engines {
		decided, err := engine.storage.GetCommittedBlocksForDomain(domain)
		if err != nil || len(decided) < 9 {
			t.Fatalf("native notifications did not produce repeated actual decisions: %v", err)
		}
		if decidedHash == nil {
			decidedHash = decided[0].Hash
		} else if !bytes.Equal(decidedHash, decided[0].Hash) {
			t.Fatal("correct nodes disagree after the notification-driven suffix")
		}
	}
}

func TestNativeCommittedCheckpointHistoryReadDoesNotCompareFirstRecordAgainstTip(t *testing.T) {
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	path := filepath.Join(t.TempDir(), "checkpoint-history.wal")
	store, err := storage.NewDurableStorageManager(0, path, domain)
	if err != nil {
		t.Fatal(err)
	}
	var blocks []*types.Block
	parent := make([]byte, 32)
	for height := uint64(1); height <= 5; height++ {
		block := types.NewBlockForDomain(height, parent, nil, height, domain, 0, int64(height), nil, nil)
		if err := store.PutBlock(block); err != nil {
			t.Fatal(err)
		}
		blocks = append(blocks, block)
		parent = block.Hash
	}
	for _, block := range blocks[3:] {
		if err := store.MarkCommitted(block); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := storage.NewDurableStorageManager(0, path, domain)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	history, err := reopened.GetCommittedBlocksForDomain(domain)
	if err != nil || len(history) != 2 || history[0].Height != 4 || history[1].Height != 5 ||
		!bytes.Equal(history[0].Hash, blocks[3].Hash) || !bytes.Equal(history[1].Hash, blocks[4].Hash) {
		t.Fatalf("exact commit-frame history was compared against the later tip: %v", err)
	}
}
