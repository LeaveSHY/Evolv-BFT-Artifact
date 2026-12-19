// Copyright 2024 Evolv-BFT Project
// Licensed under Apache License 2.0

package hotstuff

import (
	"bytes"
	"errors"
	"fmt"
	"sync"

	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

var logger = struct {
	Info  func(format string, args ...interface{})
	Error func(format string, args ...interface{})
}{
	Info:  func(format string, args ...interface{}) { fmt.Printf(format+"\n", args...) },
	Error: func(format string, args ...interface{}) { fmt.Printf("ERROR: "+format+"\n", args...) },
}

// BlockTree manages the block DAG and QC state
type BlockTree struct {
	mu sync.RWMutex

	storage  *storage.StorageManager
	executor *Executor
	onCommit func(*types.Block)

	// HotStuff Chain State
	highQC    *types.QuorumCertificate // Highest QC known
	genericQC *types.QuorumCertificate // QC for the current view
	lockedQC  *types.QuorumCertificate // Highest 2-chain QC
	commitQC  *types.QuorumCertificate // Highest 3-chain QC
	domain    types.SigningDomain

	// safetyStore is the write-before-publish crash-safety authority for QC,
	// lock and committed-prefix state. It is nil only in explicitly legacy
	// in-process experiments.
	safetyStore         ConsensusSafetyStore
	safetyNodeID        uint64
	lastCommittedHeight uint64

	// rankLayout is attached by production Engine construction.  Legacy
	// in-process BlockTree tests intentionally leave it unset because they use
	// synthetic ranks; once attached, every proposal must bind its exact
	// (height,lane) rank. Undecided candidates remain distinct by hash;
	// only the decided prefix binds a position to one result.
	rankLayoutSet  bool
	rankInstanceID uint64
	rankInstances  uint64

	// certifiedAnchor is the logical predecessor block installed by a
	// reconfiguration certificate. It is not an independently signed data-plane
	// block; its exact digest/domain is trusted only through the durable
	// activation authority and replaces all predecessor-domain QC state.
	certifiedAnchor *types.Block
	initErr         error
}

// NewBlockTree creates a new block tree
func NewBlockTree(storage *storage.StorageManager, executor *Executor) *BlockTree {
	genesisEpoch := uint64(0)
	if executor != nil {
		if valSet := executor.GetCurrentValidatorSet(); valSet != nil {
			genesisEpoch = valSet.Epoch
		}
	}
	return NewBlockTreeWithEpoch(storage, executor, genesisEpoch)
}

// NewBlockTreeWithEpoch creates a new block tree with an explicit genesis epoch
func NewBlockTreeWithEpoch(storage *storage.StorageManager, executor *Executor, genesisEpoch uint64) *BlockTree {
	return NewBlockTreeWithDomain(storage, executor, types.SigningDomain{DeploymentVersion: 1, ConfigID: genesisEpoch, Epoch: genesisEpoch, Lane: 0})
}

// NewBlockTreeWithDomain binds even the unsigned constructor genesis to the
// complete deployment/configuration/epoch/lane domain.
func NewBlockTreeWithDomain(storage *storage.StorageManager, executor *Executor, domain types.SigningDomain) *BlockTree {
	genesisQC := types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide)
	var initErr error
	if storage != nil {
		// The manager retains predecessor blocks but rejects new blocks from an
		// uninstalled configuration/lane. Constructor errors are impossible for
		// a validated engine domain and are intentionally ignored for the legacy
		// in-process constructor.
		initErr = storage.SetDomain(domain)
	}

	return &BlockTree{
		storage:   storage,
		executor:  executor,
		highQC:    genesisQC,
		genericQC: genesisQC,
		lockedQC:  genesisQC,
		commitQC:  genesisQC,
		domain:    domain,
		initErr:   initErr,
	}
}

// InitializationError exposes a constructor-time durable-state failure to the
// owning Engine. A tree with this error must remain fenced and cannot silently
// proceed with an unusable storage journal.
func (bt *BlockTree) InitializationError() error {
	if bt == nil {
		return errors.New("hotstuff: block tree is nil")
	}
	return bt.initErr
}

// SetRankLayout binds the deterministic cross-lane rank mapping to this tree.
// It is intentionally separate from the legacy constructors so old isolated
// tests cannot silently turn arbitrary synthetic ranks into production input.
func (bt *BlockTree) SetRankLayout(instanceID, numInstances uint64) error {
	if bt == nil {
		return errors.New("hotstuff: block tree is nil")
	}
	if numInstances == 0 {
		return errors.New("hotstuff: rank layout has zero instances")
	}
	if instanceID >= numInstances {
		return fmt.Errorf("hotstuff: rank lane %d is outside %d instances", instanceID, numInstances)
	}
	bt.mu.Lock()
	defer bt.mu.Unlock()
	bt.rankLayoutSet = true
	bt.rankInstanceID = instanceID
	bt.rankInstances = numInstances
	return nil
}

// AttachConsensusSafetyStore restores one exact historical domain and makes
// every subsequent lock/QC advance durable before it becomes visible in
// memory.  Activation recovery may attach the genesis-domain snapshot even
// when the journal already contains later domains; voting remains fenced until
// the coordinator replays the installed activation history.
func (bt *BlockTree) AttachConsensusSafetyStore(store ConsensusSafetyStore, nodeID uint64, state ConsensusSafetyState) error {
	if bt == nil || store == nil {
		return errors.New("hotstuff: consensus safety store is unavailable")
	}
	if state.NodeID != nodeID {
		return errors.New("hotstuff: consensus safety state belongs to another node")
	}
	if err := validateConsensusSafetyState(state); err != nil {
		return err
	}
	bt.mu.Lock()
	defer bt.mu.Unlock()
	bt.safetyStore = store
	bt.safetyNodeID = nodeID
	return bt.restoreConsensusSafetyStateLocked(state)
}

func (bt *BlockTree) restoreConsensusSafetyStateLocked(state ConsensusSafetyState) error {
	if err := validateConsensusSafetyState(state); err != nil {
		return err
	}
	bt.domain = state.Domain
	bt.highQC = state.HighQC.Clone()
	bt.genericQC = state.HighQC.Clone()
	bt.lockedQC = state.LockedQC.Clone()
	bt.commitQC = state.CommitQC.Clone()
	bt.lastCommittedHeight = state.LastCommittedHeight
	if len(state.CertifiedAnchorDigest) == 0 {
		bt.certifiedAnchor = nil
	} else {
		bt.certifiedAnchor = &types.Block{
			Height:            state.CertifiedAnchorHeight,
			Hash:              append([]byte(nil), state.CertifiedAnchorDigest...),
			View:              0,
			Phase:             types.PhaseDecide,
			DeploymentVersion: state.Domain.DeploymentVersion,
			Epoch:             state.Domain.Epoch,
			ConfigID:          state.Domain.ConfigID,
			LaneID:            state.Domain.Lane,
		}
	}
	return nil
}

// ProcessBlock is retained only as a compatibility/diagnostic boundary.
//
// A block that carries a QC can change storage, HighQC, the durable lock, and
// the commit prefix.  Those effects must be reached only through the
// package-private processVerifiedBlock path with an Engine-produced sealed
// capability.  Keeping this exported method fail-closed prevents a caller
// from treating structural validation (or the installed qcVerifier callback)
// as cryptographic authorization.
func (bt *BlockTree) ProcessBlock(block *types.Block) error {
	if bt == nil {
		return errors.New("hotstuff: block tree is nil")
	}
	return errors.New("hotstuff: ProcessBlock requires an Engine-verified capability")
}

// processBootstrapBlock is the package-private path for the exact unsigned
// constructor genesis child. It is intentionally separate from the signed-QC
// path: no remote/exported API can turn a view-one/zero-parent shape into a
// production authorization token. The capability is issued only by Engine
// after it constructs the local proposal.
func (bt *BlockTree) processBootstrapBlock(block *types.Block, capability *bootstrapCapability) error {
	if bt == nil {
		return errors.New("hotstuff: block tree is nil")
	}
	if bt.initErr != nil {
		return fmt.Errorf("hotstuff: block tree initialization failed: %w", bt.initErr)
	}
	bt.mu.Lock()
	defer bt.mu.Unlock()
	if err := bt.validateBlockLocked(block); err != nil {
		return err
	}
	if !capability.matches(block, bt.domain) {
		return errors.New("hotstuff: bootstrap block lacks an Engine-issued capability")
	}
	if !block.GetViewID().Equal(types.ViewIDFromUint64(1)) || !isZeroParent(block.Parent) || block.Height != 1 || bt.certifiedAnchor != nil {
		return errors.New("hotstuff: unsigned bootstrap block is not the initial genesis child")
	}
	return bt.processBlockLocked(block)
}

// processVerifiedBlock processes a proposal only after the Engine has
// authenticated its justify QC (or issued the sealed bootstrap capability for
// the exact constructor genesis).  The capability is checked before the
// first storage write and again under the tree lock, so a rejected proposal
// cannot partially update the DAG or any safety pointer.
func (bt *BlockTree) processVerifiedBlock(block *types.Block, verified *verifiedJustify) error {
	if bt == nil {
		return errors.New("hotstuff: block tree is nil")
	}
	if bt.initErr != nil {
		return fmt.Errorf("hotstuff: block tree initialization failed: %w", bt.initErr)
	}
	bt.mu.Lock()
	defer bt.mu.Unlock()

	if err := bt.validateBlockLocked(block); err != nil {
		return err
	}
	if !bt.authorizesBlockLocked(block, verified) {
		return errors.New("hotstuff: proposal lacks an Engine-verified capability")
	}
	if err := bt.validateVerifiedJustifyLocked(block, verified); err != nil {
		return err
	}
	if !bt.safeNodeLocked(block, verified) {
		return errors.New("hotstuff: proposal violates the locked-chain safety rule")
	}
	return bt.processBlockLocked(block)
}

// processBlockLocked applies one already-authorized block.  All callers must
// hold bt.mu and must complete their capability/structural checks first.
func (bt *BlockTree) processBlockLocked(block *types.Block) error {
	if err := bt.storage.PutBlock(block); err != nil {
		return err
	}

	newHighQC := bt.highQC
	newGenericQC := bt.genericQC
	newLockedQC := bt.lockedQC
	newCommitQC := bt.commitQC
	newCommittedHeight := bt.lastCommittedHeight
	var commitBlock *types.Block
	justification := block.Justify.Clone()

	if justification != nil && isQCNewer(justification, newHighQC) {
		newHighQC = justification
	}

	if justification != nil && len(justification.BlockHash) > 0 {
		genericBlock, genericErr := bt.blockByHash(justification.BlockHash)
		if genericErr == nil {
			newGenericQC = justification
			if genericBlock.Justify != nil && len(genericBlock.Justify.BlockHash) > 0 {
				lockedBlock, lockedErr := bt.blockByHash(genericBlock.Justify.BlockHash)
				if lockedErr == nil {
					lockCandidate := genericBlock.Justify
					if lockCandidate.GetViewID().Cmp(lockedBlock.GetViewID()) >= 0 &&
						genericBlock.GetViewID().Cmp(lockedBlock.GetViewID()) > 0 &&
						(newLockedQC == nil || lockCandidate.GetViewID().Cmp(newLockedQC.GetViewID()) > 0) {
						newLockedQC = lockCandidate
					}
					if lockedBlock.Justify != nil && len(lockedBlock.Justify.BlockHash) > 0 {
						candidateBlock, commitErr := bt.blockByHash(lockedBlock.Justify.BlockHash)
						if commitErr == nil {
							commitCandidate := lockedBlock.Justify
							// Only the three certified blocks need adjacent views.
							// The independently verified trigger may be later.
							if commitCandidate.GetViewID().Cmp(candidateBlock.GetViewID()) >= 0 &&
								lockedBlock.GetViewID().Cmp(candidateBlock.GetViewID()) > 0 &&
								lockedBlock.GetViewID().Equal(candidateBlock.GetViewID().Succ()) &&
								genericBlock.GetViewID().Equal(lockedBlock.GetViewID().Succ()) &&
								(newCommitQC == nil || commitCandidate.GetViewID().Cmp(newCommitQC.GetViewID()) > 0) {
								newCommitQC = commitCandidate
								commitBlock = candidateBlock
								if candidateBlock.Height > newCommittedHeight {
									newCommittedHeight = candidateBlock.Height
								}
							}
						}
					}
				}
			}
		}
	}

	// No in-memory lock, QC or commit callback becomes visible until the
	// monotone safety journal is durable.
	if bt.safetyStore != nil {
		if err := bt.safetyStore.AdvanceQCs(bt.domain, newHighQC, newLockedQC, newCommitQC, newCommittedHeight); err != nil {
			return fmt.Errorf("hotstuff: persist consensus safety advance: %w", err)
		}
	}
	if commitBlock != nil {
		if err := bt.storage.MarkCommitted(commitBlock); err != nil {
			return fmt.Errorf("hotstuff: persist committed block: %w", err)
		}
	}
	bt.highQC = newHighQC
	bt.genericQC = newGenericQC
	bt.lockedQC = newLockedQC
	bt.commitQC = newCommitQC
	bt.lastCommittedHeight = newCommittedHeight
	if commitBlock != nil {
		bt.commit(commitBlock)
	}

	return nil
}

// ValidateProposalStructure exposes the non-mutating structural contract to
// the network proposal handler.  It deliberately excludes signature/QC
// cryptography and any DAG mutation, but it does require the durable parent,
// exact domain/lane continuity, justify-QC binding, and height continuity.
// Calling this before seen-proposal bookkeeping prevents a malformed proposal
// from poisoning the equivocation detector against a later valid proposal.
func (bt *BlockTree) ValidateProposalStructure(block *types.Block) error {
	if bt == nil {
		return errors.New("hotstuff: block tree is nil")
	}
	bt.mu.RLock()
	defer bt.mu.RUnlock()
	return bt.validateBlockLocked(block)
}

// validateBlockLocked is the structural boundary shared by network proposals,
// local proposals, and direct ProcessBlock callers. Cryptographic QC
// verification remains in Engine.handleProposal; this function ensures that
// an already-verified certificate cannot be attached to a missing, forked, or
// cross-domain parent by bypassing that path.
func (bt *BlockTree) validateBlockLocked(block *types.Block) error {
	if block == nil {
		return errors.New("hotstuff: nil block")
	}
	if bt.storage == nil {
		return errors.New("hotstuff: block storage is unavailable")
	}
	if len(block.Hash) != 32 || !block.HasCanonicalHash() {
		return errors.New("hotstuff: block hash is invalid")
	}
	blockDomain := types.SigningDomain{
		DeploymentVersion: block.DeploymentVersion,
		ConfigID:          block.ConfigID,
		Epoch:             block.Epoch,
		Lane:              block.LaneID,
	}
	if err := blockDomain.Validate(); err != nil {
		return fmt.Errorf("hotstuff: block domain: %w", err)
	}
	if !blockDomain.Equal(bt.domain) {
		return fmt.Errorf("hotstuff: block domain mismatch: got %+v want %+v", blockDomain, bt.domain)
	}
	if bt.rankLayoutSet {
		if block.Rank < 0 {
			return errors.New("hotstuff: block rank is negative")
		}
		if err := types.ValidateGlobalRank(uint64(block.Rank), block.Height, bt.rankInstanceID, bt.rankInstances); err != nil {
			return fmt.Errorf("hotstuff: block rank %d does not match height %d lane %d in %d-instance layout: %w", block.Rank, block.Height, bt.rankInstanceID, bt.rankInstances, err)
		}
		if err := bt.storage.ValidateCandidatePrefix(block); err != nil {
			return fmt.Errorf("hotstuff: proposal conflicts with decided prefix: %w", err)
		}
	}

	qc := block.Justify
	if qc != nil {
		if qc.GetViewID().Cmp(block.GetViewID()) >= 0 {
			return errors.New("hotstuff: justify QC view must be below block view")
		}
		trustedGenesis := qc.GetViewID().IsZero() && bt.isTrustedGenesisOrAnchorQCLocked(qc, bt.domain)
		if !trustedGenesis {
			if qc.Phase != types.PhasePrepare {
				return errors.New("hotstuff: non-genesis justify QC must be in Prepare phase")
			}
			if err := validateJustifyDomain(qc, bt.domain); err != nil {
				return err
			}
		}
	}

	parentHash := append([]byte(nil), block.Parent...)
	if len(parentHash) != 0 && len(parentHash) != 32 {
		return errors.New("hotstuff: parent hash has invalid length")
	}
	if qc != nil && len(qc.BlockHash) > 0 {
		if len(qc.BlockHash) != 32 {
			return errors.New("hotstuff: justify QC block hash has invalid length")
		}
		if !bytes.Equal(parentHash, qc.BlockHash) {
			return errors.New("hotstuff: parent does not match justify QC")
		}
	}
	if qc == nil && !isZeroParent(parentHash) {
		return errors.New("hotstuff: non-genesis block is missing a justify QC")
	}

	if isZeroParent(parentHash) {
		if qc != nil && !bt.isTrustedGenesisOrAnchorQCLocked(qc, bt.domain) {
			return errors.New("hotstuff: unsigned parent is not the installed genesis or certified anchor")
		}
		expectedHeight := uint64(1)
		if bt.certifiedAnchor != nil {
			return errors.New("hotstuff: successor block must name its certified anchor parent")
		}
		if block.Height != expectedHeight {
			return fmt.Errorf("hotstuff: genesis parent requires block height %d, got %d", expectedHeight, block.Height)
		}
		return nil
	}
	// A certified successor starts from a logical anchor that is durable in
	// the activation record but is intentionally not reinserted into the
	// predecessor-domain block WAL.  Treat that exact anchor as the parent
	// while retaining the same domain and height-continuity checks used for
	// ordinary blocks.
	if bt.certifiedAnchor != nil && bytes.Equal(parentHash, bt.certifiedAnchor.Hash) {
		anchorDomain := types.SigningDomain{
			DeploymentVersion: bt.certifiedAnchor.DeploymentVersion,
			ConfigID:          bt.certifiedAnchor.ConfigID,
			Epoch:             bt.certifiedAnchor.Epoch,
			Lane:              bt.certifiedAnchor.LaneID,
		}
		if !anchorDomain.Equal(blockDomain) {
			return fmt.Errorf("hotstuff: certified anchor domain mismatch: got %+v want %+v", anchorDomain, blockDomain)
		}
		if bt.certifiedAnchor.Height == ^uint64(0) || block.Height != bt.certifiedAnchor.Height+1 {
			return fmt.Errorf("hotstuff: certified anchor height %d does not precede block height %d", bt.certifiedAnchor.Height, block.Height)
		}
		if qc == nil || !qc.GetViewID().Equal(bt.certifiedAnchor.GetViewID()) {
			return fmt.Errorf("hotstuff: justify QC view %d does not match certified anchor view %d", func() uint64 {
				if qc == nil {
					return 0
				}
				return qc.View
			}(), bt.certifiedAnchor.View)
		}
		return nil
	}

	parent, err := bt.blockByHash(parentHash)
	if err != nil || parent == nil {
		return fmt.Errorf("hotstuff: missing parent %x", parentHash)
	}
	parentDomain := types.SigningDomain{
		DeploymentVersion: parent.DeploymentVersion,
		ConfigID:          parent.ConfigID,
		Epoch:             parent.Epoch,
		Lane:              parent.LaneID,
	}
	if !parentDomain.Equal(bt.domain) {
		return fmt.Errorf("hotstuff: parent domain mismatch: got %+v want %+v", parentDomain, bt.domain)
	}
	if parent.Height == ^uint64(0) || block.Height != parent.Height+1 {
		return fmt.Errorf("hotstuff: parent height %d does not precede block height %d", parent.Height, block.Height)
	}
	if qc == nil || len(qc.BlockHash) == 0 {
		return errors.New("hotstuff: non-genesis parent requires a non-empty justify QC")
	}
	if !qc.GetViewID().Equal(parent.GetViewID()) {
		return fmt.Errorf("hotstuff: justify QC view %s does not match parent view %s", qc.GetViewID(), parent.GetViewID())
	}
	return nil
}

func validateJustifyDomain(qc *types.QuorumCertificate, domain types.SigningDomain) error {
	if qc == nil {
		return nil
	}
	if qc.DeploymentVersion != domain.DeploymentVersion {
		return fmt.Errorf("hotstuff: justify QC deployment mismatch: got %d want %d", qc.DeploymentVersion, domain.DeploymentVersion)
	}
	if qc.ConfigID != domain.ConfigID {
		return fmt.Errorf("hotstuff: justify QC config mismatch: got %d want %d", qc.ConfigID, domain.ConfigID)
	}
	if qc.Epoch != domain.Epoch {
		return fmt.Errorf("hotstuff: justify QC epoch mismatch: got %d want %d", qc.Epoch, domain.Epoch)
	}
	if qc.Lane != domain.Lane {
		return fmt.Errorf("hotstuff: justify QC lane mismatch: got %d want %d", qc.Lane, domain.Lane)
	}
	return nil
}

// authorizesBlockLocked is the mutation gate for proposal processing.  A
// capability is required even when the tree has an Engine verifier callback:
// callbacks are validation hooks, not transferable authority.
func (bt *BlockTree) authorizesBlockLocked(block *types.Block, verified *verifiedJustify) bool {
	if block == nil || block.Justify == nil || verified == nil {
		return false
	}
	if !verified.matches(block.Justify) {
		return false
	}
	if verified.TrustedAnchor {
		return bt.isTrustedGenesisOrAnchorQCLocked(block.Justify, bt.domain)
	}
	return true
}

// validateVerifiedJustifyLocked repeats the capability binding under the
// mutation lock and keeps the signed-QC structural rules local to the state
// transition.  It intentionally does not call qcVerifier; cryptographic
// verification happened before the capability was issued by Engine.
func (bt *BlockTree) validateVerifiedJustifyLocked(block *types.Block, verified *verifiedJustify) error {
	if !bt.authorizesBlockLocked(block, verified) {
		return errors.New("hotstuff: verified justify capability does not match proposal")
	}
	if verified.TrustedAnchor {
		return nil
	}
	if block.Justify.Phase != types.PhasePrepare {
		return errors.New("hotstuff: verified justify QC must be in Prepare phase")
	}
	if err := validateJustifyDomain(block.Justify, bt.domain); err != nil {
		return err
	}
	if len(block.Justify.BlockHash) != 32 {
		return errors.New("hotstuff: verified justify QC must name a canonical block hash")
	}
	return nil
}

func isZeroParent(hash []byte) bool {
	return len(hash) == 0 || (len(hash) == 32 && bytes.Equal(hash, make([]byte, 32)))
}

func (bt *BlockTree) commit(block *types.Block) {
	if block == nil {
		return
	}
	logger.Info("🔥 COMMITTING block at height %d, View %d, Epoch %d, Hash %x", block.Height, block.View, block.Epoch, block.Hash[:4])
	if bt.onCommit != nil {
		bt.onCommit(block)
	}
}

func (bt *BlockTree) SetCommitCallback(callback func(*types.Block)) {
	bt.mu.Lock()
	defer bt.mu.Unlock()
	bt.onCommit = callback
}

// InstallCertifiedAnchor is retained for isolated legacy/test trees only. A
// production tree is installed through the private Engine/barrier path after
// the reconfiguration coordinator has validated its sealed permit; exposing
// this mutator would let a package caller manufacture a successor anchor from
// structural fields alone.
func (bt *BlockTree) InstallCertifiedAnchor(digest []byte, height uint64, domain types.SigningDomain) error {
	if bt == nil {
		return errors.New("hotstuff: block tree is nil")
	}
	bt.mu.RLock()
	production := bt.rankLayoutSet || bt.safetyStore != nil
	bt.mu.RUnlock()
	if production {
		return errors.New("hotstuff: certified anchor installation requires an Engine-authorized permit")
	}
	return bt.installCertifiedAnchor(digest, height, domain)
}

// installCertifiedAnchor is the package-private mutation path used by the
// permit-bearing validator-set installation barrier. It is deliberately
// separate from the exported compatibility entry point above.
func (bt *BlockTree) installCertifiedAnchor(digest []byte, height uint64, domain types.SigningDomain) error {
	if bt == nil || len(digest) != 32 || height == 0 {
		return fmt.Errorf("hotstuff: certified chain anchor is incomplete")
	}
	if err := domain.Validate(); err != nil {
		return fmt.Errorf("hotstuff: certified chain anchor domain: %w", err)
	}
	if bt.storage == nil {
		return errors.New("hotstuff: certified chain anchor storage is unavailable")
	}
	bt.mu.Lock()
	defer bt.mu.Unlock()
	state := newAnchoredConsensusSafetyState(bt.safetyNodeID, domain, digest, height)
	if bt.safetyStore != nil {
		installed, err := bt.safetyStore.InstallCertifiedDomain(bt.safetyNodeID, domain, digest, height)
		if err != nil {
			return fmt.Errorf("hotstuff: persist certified consensus domain: %w", err)
		}
		if installed == nil {
			return errors.New("hotstuff: consensus safety store returned no installed domain")
		}
		state = *installed
	}
	if err := bt.storage.SetDomain(domain); err != nil {
		return fmt.Errorf("hotstuff: install certified chain storage domain: %w", err)
	}
	if err := bt.storage.SetCertifiedAnchor(domain, digest, height); err != nil {
		return fmt.Errorf("hotstuff: install certified chain storage anchor: %w", err)
	}
	return bt.restoreConsensusSafetyStateLocked(state)
}

func (bt *BlockTree) snapshotCertifiedAnchorInstallation() certifiedAnchorInstallationSnapshot {
	if bt == nil {
		return certifiedAnchorInstallationSnapshot{}
	}
	bt.mu.RLock()
	defer bt.mu.RUnlock()
	snapshot := certifiedAnchorInstallationSnapshot{
		domain:              bt.domain,
		highQC:              bt.highQC.Clone(),
		genericQC:           bt.genericQC.Clone(),
		lockedQC:            bt.lockedQC.Clone(),
		commitQC:            bt.commitQC.Clone(),
		lastCommittedHeight: bt.lastCommittedHeight,
	}
	if bt.certifiedAnchor != nil {
		snapshot.certifiedAnchor = cloneBlockForAnchor(bt.certifiedAnchor)
	}
	return snapshot
}

// restoreCertifiedAnchorInstallation restores only the in-memory view after a
// failed all-lane prepare.  Any append-only safety frame already written by a
// durable journal remains authoritative and is intentionally not removed; the
// caller fences every lane so restart reconciliation, rather than rollback,
// resolves that durable prefix.
func (bt *BlockTree) restoreCertifiedAnchorInstallation(snapshot certifiedAnchorInstallationSnapshot) error {
	if bt == nil || bt.storage == nil {
		return errors.New("hotstuff: cannot restore certified anchor without block storage")
	}
	bt.mu.Lock()
	defer bt.mu.Unlock()
	bt.domain = snapshot.domain
	bt.highQC = snapshot.highQC.Clone()
	bt.genericQC = snapshot.genericQC.Clone()
	bt.lockedQC = snapshot.lockedQC.Clone()
	bt.commitQC = snapshot.commitQC.Clone()
	bt.lastCommittedHeight = snapshot.lastCommittedHeight
	if snapshot.certifiedAnchor == nil {
		bt.certifiedAnchor = nil
	} else {
		bt.certifiedAnchor = cloneBlockForAnchor(snapshot.certifiedAnchor)
	}
	// Restore the active in-memory storage domain.  The append-only safety
	// journal is deliberately not rolled back; the caller has already fenced
	// voting and will reconcile that durable prefix on restart.
	return bt.storage.SetDomain(snapshot.domain)
}

// cloneBlockForAnchor copies an anchor without copying types.Block.mu.  The
// anchor is a durable safety snapshot; sharing mutable byte slices or copying
// the live lock would make rollback preparation racy and is rejected by go vet.
func cloneBlockForAnchor(block *types.Block) *types.Block {
	if block == nil {
		return nil
	}
	clone := &types.Block{
		Height:            block.Height,
		Hash:              append([]byte(nil), block.Hash...),
		Parent:            append([]byte(nil), block.Parent...),
		Data:              append([]byte(nil), block.Data...),
		View:              block.View,
		ViewID:            block.GetViewID(),
		Phase:             block.Phase,
		Epoch:             block.Epoch,
		DeploymentVersion: block.DeploymentVersion,
		LeaderID:          block.LeaderID,
		Rank:              block.Rank,
		LaneID:            block.LaneID,
		ConfigID:          block.ConfigID,
		Timestamp:         block.Timestamp,
		Randomness:        append([]byte(nil), block.Randomness...),
		Justify:           block.Justify.Clone(),
	}
	clone.JoinRequests = make([]types.PublicKey, len(block.JoinRequests))
	for i, key := range block.JoinRequests {
		clone.JoinRequests[i] = append([]byte(nil), key...)
	}
	clone.LeaveRequests = make([]types.PublicKey, len(block.LeaveRequests))
	for i, key := range block.LeaveRequests {
		clone.LeaveRequests[i] = append([]byte(nil), key...)
	}
	clone.Payload = make([]*types.VertexCertificate, len(block.Payload))
	for i, certificate := range block.Payload {
		if certificate == nil {
			continue
		}
		copyCertificate := &types.VertexCertificate{
			VertexHash: certificate.VertexHash,
			Epoch:      certificate.Epoch,
			Round:      certificate.Round,
			Signatures: make(map[uint64]types.Signature, len(certificate.Signatures)),
		}
		for id, signature := range certificate.Signatures {
			copyCertificate.Signatures[id] = append([]byte(nil), signature...)
		}
		clone.Payload[i] = copyCertificate
	}
	if block.TimeoutCert != nil {
		certificate := *block.TimeoutCert
		certificate.HighestQC = block.TimeoutCert.HighestQC.Clone()
		certificate.Signatures = make(map[uint64][]byte, len(block.TimeoutCert.Signatures))
		for id, signature := range block.TimeoutCert.Signatures {
			certificate.Signatures[id] = append([]byte(nil), signature...)
		}
		certificate.TimeoutVotes = make(map[uint64]types.TimeoutVote, len(block.TimeoutCert.TimeoutVotes))
		for id, vote := range block.TimeoutCert.TimeoutVotes {
			copyVote := vote
			copyVote.HighestQC = vote.HighestQC.Clone()
			copyVote.PreparedDigest = append([]byte(nil), vote.PreparedDigest...)
			copyVote.Signature = append([]byte(nil), vote.Signature...)
			certificate.TimeoutVotes[id] = copyVote
		}
		clone.TimeoutCert = &certificate
	}
	return clone
}

// ValidateCertifiedAnchor performs the non-mutating half of
// InstallCertifiedAnchor.  Activation barriers call this for every lane while
// all engine locks are held, before any lane publishes a successor view.  A
// durable safety journal may already contain the requested domain (for
// example after a crash/restart); only the exact same anchor is idempotently
// acceptable.  A different anchor for that domain is a fork and must be
// rejected before any other lane is mutated.
func (bt *BlockTree) ValidateCertifiedAnchor(digest []byte, height uint64, domain types.SigningDomain) error {
	if bt == nil || len(digest) != 32 || height == 0 {
		return fmt.Errorf("hotstuff: certified chain anchor is incomplete")
	}
	if err := domain.Validate(); err != nil {
		return fmt.Errorf("hotstuff: certified chain anchor domain: %w", err)
	}
	if bt.storage == nil {
		return errors.New("hotstuff: certified chain anchor storage is unavailable")
	}
	bt.mu.RLock()
	defer bt.mu.RUnlock()
	if bt.domain.Equal(domain) {
		if bt.certifiedAnchor == nil || !bytes.Equal(bt.certifiedAnchor.Hash, digest) || bt.certifiedAnchor.Height != height {
			return errors.New("hotstuff: installed domain conflicts with the certified anchor")
		}
	}
	if bt.safetyStore != nil {
		state, err := bt.safetyStore.LoadDomain(domain)
		if err != nil {
			return fmt.Errorf("hotstuff: inspect certified consensus domain: %w", err)
		}
		if state != nil {
			if state.NodeID != bt.safetyNodeID || !bytes.Equal(state.CertifiedAnchorDigest, digest) || state.CertifiedAnchorHeight != height {
				return errors.New("hotstuff: recovered safety domain conflicts with the certified anchor")
			}
		}
	}
	return nil
}

// IsTrustedGenesisOrAnchorQC accepts only the constructor genesis for the
// initial domain, or the exact logical genesis installed by the certified
// activation authority. A Byzantine proposer cannot substitute another
// unsigned view-zero parent after reconfiguration.
func (bt *BlockTree) IsTrustedGenesisOrAnchorQC(qc *types.QuorumCertificate, domain types.SigningDomain) bool {
	if bt == nil {
		return false
	}
	bt.mu.RLock()
	defer bt.mu.RUnlock()
	return bt.isTrustedGenesisOrAnchorQCLocked(qc, domain)
}

func (bt *BlockTree) isTrustedGenesisOrAnchorQCLocked(qc *types.QuorumCertificate, domain types.SigningDomain) bool {
	if qc == nil || !qc.GetViewID().IsZero() || qc.NumSignatures != 0 || len(qc.Signatures) != 0 || len(qc.AggregatedSig) != 0 || qc.Phase != types.PhaseDecide {
		return false
	}
	// A certificate is trusted only for the tree's currently installed
	// domain. Matching an arbitrary caller-supplied domain is not sufficient:
	// otherwise a caller could classify a genesis/anchor from another lane or
	// configuration as trusted without installing that domain locally.
	if !domain.Equal(bt.domain) {
		return false
	}
	if qc.DeploymentVersion != domain.DeploymentVersion || qc.ConfigID != domain.ConfigID || qc.Epoch != domain.Epoch || qc.Lane != domain.Lane {
		// Legacy NewQuorumCertificate(nil, 0, 0, PhaseDecide) is accepted only
		// for an initial, unanchored domain. Non-empty or non-zero identities are
		// never treated as a wildcard.
		initialDomain := types.SigningDomain{DeploymentVersion: 1}
		if bt.certifiedAnchor != nil || len(qc.BlockHash) != 0 || qc.DeploymentVersion != initialDomain.DeploymentVersion || qc.ConfigID != initialDomain.ConfigID || qc.Epoch != initialDomain.Epoch || qc.Lane != initialDomain.Lane || !bt.domain.Equal(initialDomain) || !domain.Equal(initialDomain) {
			return false
		}
	}
	if bt.certifiedAnchor == nil {
		return len(qc.BlockHash) == 0
	}
	return bytes.Equal(qc.BlockHash, bt.certifiedAnchor.Hash)
}

// VerifiedProposalParent returns the parent selected by the current HighQC.
// A non-genesis HighQC is usable only when its block is present and belongs to
// the installed domain. The anchor is a valid logical predecessor even though
// it need not be present in the ordinary block store.
func (bt *BlockTree) VerifiedProposalParent() (parentHash []byte, parentHeight uint64, highQC *types.QuorumCertificate, err error) {
	if bt == nil {
		return nil, 0, nil, errors.New("hotstuff: block tree is nil")
	}
	bt.mu.RLock()
	defer bt.mu.RUnlock()
	if bt.highQC == nil {
		return make([]byte, 32), 0, nil, nil
	}
	highQC = bt.highQC.Clone()
	if len(highQC.BlockHash) == 0 {
		if !bt.isTrustedGenesisOrAnchorQCLocked(highQC, bt.domain) {
			return nil, 0, nil, errors.New("hotstuff: HighQC is not the installed genesis or anchor")
		}
		if bt.certifiedAnchor != nil {
			return append([]byte(nil), bt.certifiedAnchor.Hash...), bt.certifiedAnchor.Height, highQC, nil
		}
		return make([]byte, 32), 0, highQC, nil
	}
	if bt.certifiedAnchor != nil && bytes.Equal(highQC.BlockHash, bt.certifiedAnchor.Hash) {
		return append([]byte(nil), bt.certifiedAnchor.Hash...), bt.certifiedAnchor.Height, highQC, nil
	}
	parent, lookupErr := bt.storage.GetBlock(highQC.BlockHash)
	if lookupErr != nil || parent == nil {
		return nil, 0, nil, fmt.Errorf("hotstuff: HighQC parent is unavailable: %w", lookupErr)
	}
	parentDomain := types.SigningDomain{DeploymentVersion: parent.DeploymentVersion, ConfigID: parent.ConfigID, Epoch: parent.Epoch, Lane: parent.LaneID}
	if !parentDomain.Equal(bt.domain) {
		return nil, 0, nil, errors.New("hotstuff: HighQC parent is outside the installed domain")
	}
	return append([]byte(nil), parent.Hash...), parent.Height, highQC, nil
}

// ParentHeight resolves one proposal parent in the installed signing domain.
// The zero parent denotes the unsigned constructor genesis and therefore has
// logical height zero; a certified anchor is resolved from the activation
// state even though it is intentionally absent from the ordinary block WAL.
func (bt *BlockTree) ParentHeight(hash []byte) (uint64, error) {
	if bt == nil {
		return 0, errors.New("hotstuff: block tree is nil")
	}
	if isZeroParent(hash) {
		return 0, nil
	}
	bt.mu.RLock()
	defer bt.mu.RUnlock()
	parent, err := bt.blockByHash(hash)
	if err != nil || parent == nil {
		if err == nil {
			err = errors.New("parent is nil")
		}
		return 0, fmt.Errorf("hotstuff: parent %x is unavailable: %w", hash, err)
	}
	parentDomain := types.SigningDomain{
		DeploymentVersion: parent.DeploymentVersion,
		ConfigID:          parent.ConfigID,
		Epoch:             parent.Epoch,
		Lane:              parent.LaneID,
	}
	if !parentDomain.Equal(bt.domain) {
		return 0, fmt.Errorf("hotstuff: parent domain mismatch: got %+v want %+v", parentDomain, bt.domain)
	}
	return parent.Height, nil
}

func (bt *BlockTree) blockByHash(hash []byte) (*types.Block, error) {
	if bt.certifiedAnchor != nil && bytes.Equal(hash, bt.certifiedAnchor.Hash) {
		return bt.certifiedAnchor, nil
	}
	return bt.storage.GetBlock(hash)
}

func (bt *BlockTree) OnVoteQC(qc *types.QuorumCertificate) error {
	if bt == nil {
		return errors.New("hotstuff: block tree is nil")
	}
	return errors.New("hotstuff: OnVoteQC requires an Engine-verified capability")
}

// applyVerifiedQC advances HighQC only for the exact sealed certificate
// issued by Engine.verifyJustify.  The capability is checked before the
// durable journal write and again while the tree lock is held.
func (bt *BlockTree) applyVerifiedQC(qc *types.QuorumCertificate, verified *verifiedJustify) error {
	return bt.applyVerifiedQCWithNotification(qc, verified, nil)
}

func (bt *BlockTree) applyVerifiedQCWithNotification(qc *types.QuorumCertificate, verified *verifiedJustify, message *types.Message) error {
	if bt == nil {
		return errors.New("hotstuff: block tree is nil")
	}
	if qc == nil {
		return nil
	}
	snapshot := qc.Clone()
	bt.mu.Lock()
	defer bt.mu.Unlock()
	if verified == nil || verified.TrustedAnchor || !verified.matches(snapshot) {
		return errors.New("hotstuff: QC lacks an Engine-verified capability")
	}
	if err := bt.validateVerifiedQCLocked(snapshot); err != nil {
		return err
	}
	if message != nil && (message.QC == nil || message.TC != nil ||
		!verified.matches(message.QC) || !message.GetViewID().Equal(snapshot.GetViewID().Succ())) {
		return ErrInvalidNewViewNotification
	}
	return bt.applyQCStateWithNotificationLocked(snapshot, message)
}

func (bt *BlockTree) validateVerifiedQCLocked(qc *types.QuorumCertificate) error {
	if qc == nil {
		return errors.New("hotstuff: nil verified QC")
	}
	if qc.Phase != types.PhasePrepare {
		return errors.New("hotstuff: verified QC must be in Prepare phase")
	}
	if err := validateJustifyDomain(qc, bt.domain); err != nil {
		return err
	}
	if len(qc.BlockHash) != 32 {
		return errors.New("hotstuff: verified QC must name a canonical block hash")
	}
	return nil
}

// applyQCStateLocked publishes one already-authenticated QC.  The caller
// must hold bt.mu.
func (bt *BlockTree) applyQCStateLocked(snapshot *types.QuorumCertificate) error {
	return bt.applyQCStateWithNotificationLocked(snapshot, nil)
}

func (bt *BlockTree) applyQCStateWithNotificationLocked(snapshot *types.QuorumCertificate, message *types.Message) error {
	newHighQC := bt.highQC
	newGenericQC := bt.genericQC
	if isQCNewer(snapshot, bt.highQC) {
		newHighQC = snapshot.Clone()
	}
	if bt.genericQC == nil || snapshot.Epoch > bt.genericQC.Epoch ||
		(snapshot.Epoch == bt.genericQC.Epoch && snapshot.GetViewID().Cmp(bt.genericQC.GetViewID()) >= 0) {
		newGenericQC = snapshot.Clone()
	}
	if bt.safetyStore != nil {
		var err error
		if message == nil {
			err = bt.safetyStore.AdvanceQCs(bt.domain, newHighQC, bt.lockedQC, bt.commitQC, bt.lastCommittedHeight)
		} else if store, ok := bt.safetyStore.(ConsensusNotificationStore); ok {
			err = store.AdvanceQCsWithNotification(bt.domain, newHighQC, bt.lockedQC, bt.commitQC, bt.lastCommittedHeight, message)
		} else {
			err = errors.New("hotstuff: atomic notification store is unavailable")
		}
		if err != nil {
			return fmt.Errorf("hotstuff: persist high QC: %w", err)
		}
	}
	bt.highQC = newHighQC
	bt.genericQC = newGenericQC
	return nil
}

// verifiedJustify is an unforgeable-in-practice package capability produced
// only after Engine.verifyQC has checked the complete QC transcript.  The
// digest is retained instead of the caller's mutable QC pointer so a later
// mutation cannot turn an unverified certificate into an unlock proof.
type verifiedJustify struct {
	BlockHash     []byte
	View          uint64
	ViewID        types.ViewID
	Domain        types.SigningDomain
	TrustedAnchor bool
	digest        []byte
	// seal prevents a package caller from accidentally manufacturing the
	// capability from copied QC fields.  The only constructor is Engine's
	// verifier; the exported SafeNode API deliberately cannot supply one.
	seal *verifiedJustifySeal
}

// bootstrapCapability authorizes only the local, constructor-issued unsigned
// genesis child. It is deliberately a different capability from
// verifiedJustify: an unsigned bootstrap has no QC transcript to authenticate
// and must not be accepted merely because its fields have the right shape.
type bootstrapCapability struct {
	BlockHash []byte
	Parent    []byte
	Height    uint64
	View      uint64
	ViewID    types.ViewID
	Domain    types.SigningDomain
	LeaderID  uint64
	Rank      int64
	seal      *bootstrapCapabilitySeal
}

type bootstrapCapabilitySeal struct{}

var bootstrapCapabilityToken = &bootstrapCapabilitySeal{}

func (c *bootstrapCapability) getViewID() types.ViewID {
	if !c.ViewID.IsZero() {
		return c.ViewID
	}
	return types.ViewIDFromUint64(c.View)
}

func (c *bootstrapCapability) matches(block *types.Block, domain types.SigningDomain) bool {
	if c == nil || c.seal != bootstrapCapabilityToken || block == nil || block.Justify != nil || block.TimeoutCert != nil {
		return false
	}
	if !c.Domain.Equal(domain) || !block.HasCanonicalHash() {
		return false
	}
	return bytes.Equal(c.BlockHash, block.Hash) &&
		bytes.Equal(c.Parent, block.Parent) &&
		c.Height == block.Height &&
		c.getViewID().Equal(block.GetViewID()) &&
		c.LeaderID == block.LeaderID &&
		c.Rank == block.Rank &&
		c.Domain.Equal(types.SigningDomain{
			DeploymentVersion: block.DeploymentVersion,
			ConfigID:          block.ConfigID,
			Epoch:             block.Epoch,
			Lane:              block.LaneID,
		})
}

type verifiedJustifySeal struct{}

var verifiedJustifyToken = &verifiedJustifySeal{}

func (v *verifiedJustify) getViewID() types.ViewID {
	if !v.ViewID.IsZero() {
		return v.ViewID
	}
	return types.ViewIDFromUint64(v.View)
}

func (v *verifiedJustify) matches(qc *types.QuorumCertificate) bool {
	if v == nil || v.seal != verifiedJustifyToken || qc == nil || len(v.digest) == 0 {
		return false
	}
	qcDomain := types.SigningDomain{
		DeploymentVersion: qc.DeploymentVersion,
		ConfigID:          qc.ConfigID,
		Epoch:             qc.Epoch,
		Lane:              qc.Lane,
	}
	return bytes.Equal(v.digest, qc.CanonicalBeaconDigest()) &&
		bytes.Equal(v.BlockHash, qc.BlockHash) &&
		v.getViewID().Equal(qc.GetViewID()) &&
		v.Domain == qcDomain
}

// safeNode is the package-private voting rule. Every QC-bearing proposal must
// carry the sealed capability produced by Engine's cryptographic verifier;
// a conflicting branch additionally needs a QC strictly above the durable
// lock. The proposal view must be strictly above its justify QC as well.
func (bt *BlockTree) safeNode(block *types.Block, verified *verifiedJustify) bool {
	if bt == nil {
		return false
	}
	bt.mu.RLock()
	defer bt.mu.RUnlock()
	return bt.safeNodeLocked(block, verified)
}

// safeNodeLocked contains the voting rule for callers that already hold the
// tree lock, including processVerifiedBlock.  Keeping the check at the
// mutation boundary prevents a future package caller from accidentally
// storing a capability-authenticated but lock-unsafe fork.
func (bt *BlockTree) safeNodeLocked(block *types.Block, verified *verifiedJustify) bool {
	if block == nil {
		return false
	}
	if err := bt.validateBlockLocked(block); err != nil {
		return false
	}
	if block.Justify != nil {
		if block.Justify.GetViewID().Cmp(block.GetViewID()) >= 0 {
			return false
		}
		trustedAnchor := block.Justify.GetViewID().IsZero() && bt.isTrustedGenesisOrAnchorQCLocked(block.Justify, bt.domain)
		if !trustedAnchor && (verified == nil || !verified.matches(block.Justify)) {
			return false
		}
	}
	if bt.lockedQC == nil {
		return true
	}
	if verified != nil && verified.matches(block.Justify) &&
		verified.getViewID().Cmp(bt.lockedQC.GetViewID()) > 0 &&
		verified.getViewID().Cmp(block.GetViewID()) < 0 {
		return true
	}
	return bt.extendsLockedBlock(block, bt.lockedQC)
}

// SafeNode is retained as a diagnostic/compatibility entry point.  It never
// grants authorization for a QC-bearing proposal because it has no way to
// carry Engine's cryptographic verification capability. Network voting must
// call the package-private safeNode with an Engine-produced verifiedJustify.
func (bt *BlockTree) SafeNode(block *types.Block) bool {
	if bt == nil {
		return false
	}
	bt.mu.RLock()
	defer bt.mu.RUnlock()
	if block == nil || bt.validateBlockLocked(block) != nil {
		return false
	}
	// Even a canonical, view-zero, no-justify block is only a caller-supplied
	// shape; it is not the exact bootstrap object/permit installed by Engine.
	// Returning true for that shape would create a zero-domain/bootstrap
	// wildcard at an exported bool boundary. Keep this API diagnostic-only and
	// require every authorization decision to carry the sealed capability.
	return false
}

func (bt *BlockTree) extendsLockedBlock(block *types.Block, lockedQC *types.QuorumCertificate) bool {
	if block == nil {
		return false
	}
	if lockedQC == nil || len(lockedQC.BlockHash) == 0 {
		return true
	}
	if block.Justify != nil && bytes.Equal(block.Justify.BlockHash, lockedQC.BlockHash) {
		return true
	}
	current := block.Parent
	if len(current) == 0 && block.Justify != nil {
		current = block.Justify.BlockHash
	}
	visited := make(map[string]struct{})
	for len(current) > 0 {
		if bytes.Equal(current, lockedQC.BlockHash) {
			return true
		}
		key := string(current)
		if _, exists := visited[key]; exists {
			return false
		}
		visited[key] = struct{}{}

		parentBlock, err := bt.blockByHash(current)
		if err != nil {
			return false
		}
		next := parentBlock.Parent
		if len(next) == 0 && parentBlock.Justify != nil {
			next = parentBlock.Justify.BlockHash
		}
		current = next
	}
	return false
}

// GetHighQC returns the highest QC
func (bt *BlockTree) GetHighQC() *types.QuorumCertificate {
	bt.mu.RLock()
	defer bt.mu.RUnlock()
	return bt.highQC.Clone()
}

// GetLockedQC returns the locked QC
func (bt *BlockTree) GetLockedQC() *types.QuorumCertificate {
	bt.mu.RLock()
	defer bt.mu.RUnlock()
	return bt.lockedQC.Clone()
}

func (bt *BlockTree) GetCommitQC() *types.QuorumCertificate {
	bt.mu.RLock()
	defer bt.mu.RUnlock()
	return bt.commitQC.Clone()
}

func (bt *BlockTree) GetLastCommittedHeight() uint64 {
	bt.mu.RLock()
	defer bt.mu.RUnlock()
	return bt.lastCommittedHeight
}

func isQCNewer(candidate *types.QuorumCertificate, current *types.QuorumCertificate) bool {
	if candidate == nil {
		return false
	}
	if current == nil {
		return true
	}
	if candidate.Epoch != current.Epoch {
		return candidate.Epoch > current.Epoch
	}
	return candidate.GetViewID().Cmp(current.GetViewID()) > 0
}
