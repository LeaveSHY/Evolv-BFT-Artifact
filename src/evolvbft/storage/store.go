// Copyright 2024 Evolv-BFT Project
// Licensed under Apache License 2.0

// Package storage contains the data-plane block store. The consensus layer
// treats a block as speculative until its three-chain commit callback marks it
// committed; consequently observed height and committed height are separate
// pieces of state.
package storage

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"evolvbft/evolvbft/types"
	"evolvbft/internal/durable"
)

var logger = struct {
	Info func(format string, args ...interface{})
}{
	Info: func(format string, args ...interface{}) { fmt.Printf(format+"\n", args...) },
}

func wrapOptionalStorageError(prefix string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", prefix, err)
}

var (
	ErrInvalidBlock        = errors.New("storage: invalid block")
	ErrDomainMismatch      = errors.New("storage: block is outside the installed domain")
	ErrCommittedFork       = errors.New("storage: committed height already names another block")
	ErrCommittedParent     = errors.New("storage: committed block has no valid parent")
	ErrCommittedContinuity = errors.New("storage: committed prefix is not contiguous")
	ErrStorageClosed       = errors.New("storage: store is closed")
	// errWALUninitialized is returned only for a zero-byte journal.  A lease
	// that created the journal may treat this as a fresh start; a later opener
	// must continue to reject an existing zero-byte file as incomplete durable
	// state.
	errWALUninitialized = errors.New("storage: WAL is empty")
)

// StorageManager stores observed blocks and a separate finalized prefix. The
// height index keeps the first observed hash and never lets a later same-height
// fork overwrite it; all forks remain available through their hashes.
type StorageManager struct {
	mu sync.RWMutex

	blocks         map[string]*types.Block
	heightToHash   map[uint64]string
	heightToHashes map[uint64]map[string]struct{}
	blockDomains   map[string]types.SigningDomain
	activeDomain   types.SigningDomain
	domainSet      bool

	committedHeight   uint64
	committedHash     []byte
	committedByDomain map[types.SigningDomain]committedState
	// committedBlocksByDomain records the exact hash named by every durable
	// commit frame.  The observed block index intentionally cannot reconstruct
	// this prefix because it also contains speculative forks.
	committedBlocksByDomain map[types.SigningDomain]map[uint64][]byte
	// certifiedAnchors are logical predecessors installed by the activation
	// authority. They are not ordinary block-WAL entries, but a successor's
	// first committed block may name the exact anchor as its parent.
	certifiedAnchors map[types.SigningDomain]committedState

	path     string
	sequence uint64
	loaded   bool
	// TornSuffix is the exact non-newline-terminated tail observed during the
	// most recent durable Load. It is an audit-only source fact; Load still
	// truncates the tail before publishing the recovered in-memory prefix.
	// Callers must treat the byte slice as read-only.
	TornSuffix []byte
	// journalCreated is valid only while the current write lease is held. It
	// records OS creation provenance that cannot be recovered with os.Stat
	// after AcquireJournalLease has created the file.
	journalCreated     bool
	createdDirectories []string
	// syncDirectory is a package-local seam for testing the stable-directory
	// boundary. Production managers use durable.SyncDirectory.
	syncDirectory func(string) error
	closed        bool
	nodeID        uint64
}

// NewStorageManager creates an in-memory storage manager.
func NewStorageManager(nodeID uint64) *StorageManager {
	return newStorageManager(nodeID, "", nil)
}

// NewStorageManagerWithDomain creates an in-memory manager bound to one exact
// deployment/configuration/epoch/lane domain.
func NewStorageManagerWithDomain(nodeID uint64, domain types.SigningDomain) *StorageManager {
	return newStorageManager(nodeID, "", &domain)
}

// NewDurableStorageManager opens a checksummed append-only block WAL. The
// optional domain is the active domain for newly inserted blocks.
func NewDurableStorageManager(nodeID uint64, path string, domains ...types.SigningDomain) (*StorageManager, error) {
	var domain *types.SigningDomain
	if len(domains) > 1 {
		return nil, errors.New("storage: at most one domain may be supplied")
	}
	if len(domains) == 1 {
		domain = &domains[0]
	}
	sm := newStorageManager(nodeID, path, domain)
	if err := sm.Load(); err != nil {
		return nil, err
	}
	return sm, nil
}

func NewPersistentStorageManager(nodeID uint64, path string, domains ...types.SigningDomain) (*StorageManager, error) {
	return NewDurableStorageManager(nodeID, path, domains...)
}

func NewFileStorageManager(nodeID uint64, path string, domains ...types.SigningDomain) (*StorageManager, error) {
	return NewDurableStorageManager(nodeID, path, domains...)
}

func OpenStorageManager(nodeID uint64, path string, domains ...types.SigningDomain) (*StorageManager, error) {
	return NewDurableStorageManager(nodeID, path, domains...)
}

func newStorageManager(nodeID uint64, path string, domain *types.SigningDomain) *StorageManager {
	sm := &StorageManager{
		nodeID:                  nodeID,
		blocks:                  make(map[string]*types.Block),
		heightToHash:            make(map[uint64]string),
		heightToHashes:          make(map[uint64]map[string]struct{}),
		blockDomains:            make(map[string]types.SigningDomain),
		committedByDomain:       make(map[types.SigningDomain]committedState),
		committedBlocksByDomain: make(map[types.SigningDomain]map[uint64][]byte),
		certifiedAnchors:        make(map[types.SigningDomain]committedState),
		syncDirectory:           durable.SyncDirectory,
	}
	if path != "" {
		sm.path = filepath.Clean(path)
	}
	if domain != nil && domain.Validate() == nil {
		sm.activeDomain = *domain
		sm.domainSet = true
	}
	return sm
}

// SetDomain changes the active data-plane domain without erasing historical
// predecessor blocks.
func (sm *StorageManager) SetDomain(domain types.SigningDomain) error {
	if sm == nil {
		return ErrStorageClosed
	}
	if err := domain.Validate(); err != nil {
		return fmt.Errorf("storage: invalid active domain: %w", err)
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.closed {
		return ErrStorageClosed
	}
	if err := sm.ensureFreshLocked(); err != nil {
		return err
	}
	sm.activeDomain = domain
	sm.domainSet = true
	sm.refreshActiveCommittedLocked()
	return nil
}

type committedState struct {
	height uint64
	hash   []byte
}

func (sm *StorageManager) refreshActiveCommittedLocked() {
	if sm == nil || !sm.domainSet {
		return
	}
	state := sm.committedByDomain[sm.activeDomain]
	sm.committedHeight = state.height
	sm.committedHash = append([]byte(nil), state.hash...)
}

func (sm *StorageManager) ActiveDomain() (types.SigningDomain, bool) {
	if sm == nil {
		return types.SigningDomain{}, false
	}
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.activeDomain, sm.domainSet
}

func (sm *StorageManager) ensureReadyLocked() error {
	if sm == nil || sm.closed {
		return ErrStorageClosed
	}
	if sm.path != "" && !sm.loaded {
		return sm.loadLocked()
	}
	return nil
}

// ensureFreshLocked establishes a read-side snapshot of the complete durable
// prefix.  A handle may outlive another handle (or process) appending the same
// WAL, so the loaded bit is not a freshness boundary for reads.  Reusing the
// journal lease also keeps a reader from observing a writer's partial frame.
// The caller must hold sm.mu.
func (sm *StorageManager) ensureFreshLocked() error {
	if sm == nil || sm.closed {
		return ErrStorageClosed
	}
	if sm.path == "" {
		sm.loaded = true
		return nil
	}
	lease, err := durable.AcquireExistingJournalLease(sm.path)
	if err != nil {
		var missing *durable.JournalNotFoundError
		if errors.As(err, &missing) && missing.CleanupErr == nil {
			sm.resetDurableViewLocked()
			sm.loaded = true
			if held := missing.TakeHeldLease(); held != nil {
				if closeErr := held.Close(); closeErr != nil {
					return fmt.Errorf("storage: release missing WAL read lease: %w", closeErr)
				}
			}
			return nil
		}
		return fmt.Errorf("storage: acquire WAL read lease: %w", err)
	}
	sm.resetDurableViewLocked()
	loadErr := sm.loadLocked()
	if loadErr == nil && sm.sequence != 0 {
		loadErr = sm.syncExistingDirectoryLocked()
	}
	closeErr := lease.Close()
	return errors.Join(loadErr, wrapOptionalStorageError("storage: release WAL read lease", closeErr))
}

// acquireJournalWriteLocked establishes the complete write-side authority
// for a durable block WAL.  The in-memory view is never used to choose a WAL
// sequence until the OS lease has been acquired and the complete durable
// prefix has been reloaded under that lease.  This is required for two
// independent handles (or processes) sharing one node state directory.
func (sm *StorageManager) acquireJournalWriteLocked() (durable.JournalLease, error) {
	if sm == nil || sm.path == "" {
		return nil, nil
	}
	lease, err := durable.AcquireJournalLease(sm.path)
	if err != nil {
		return nil, fmt.Errorf("storage: acquire WAL journal lease: %w", err)
	}
	sm.resetDurableViewLocked()
	created := false
	if marker, ok := lease.(interface{ CreatedJournal() bool }); ok {
		created = marker.CreatedJournal()
	}
	sm.journalCreated = created
	if marker, ok := lease.(interface{ CreatedDirectories() []string }); ok {
		sm.createdDirectories = marker.CreatedDirectories()
	}
	if err := sm.loadLocked(); err != nil {
		if created && errors.Is(err, errWALUninitialized) {
			// The current lease owns creation of this zero-byte journal. Keep the
			// empty in-memory prefix and let the first append publish frame 1;
			// a subsequent opener sees CreatedJournal=false and fails closed.
			sm.loaded = true
			sm.sequence = 0
			return lease, nil
		}
		return nil, errors.Join(err, wrapOptionalStorageError("storage: release WAL journal lease", lease.Close()))
	}
	return lease, nil
}

func (sm *StorageManager) resetDurableViewLocked() {
	sm.blocks = make(map[string]*types.Block)
	sm.heightToHash = make(map[uint64]string)
	sm.heightToHashes = make(map[uint64]map[string]struct{})
	sm.blockDomains = make(map[string]types.SigningDomain)
	sm.committedByDomain = make(map[types.SigningDomain]committedState)
	sm.committedBlocksByDomain = make(map[types.SigningDomain]map[uint64][]byte)
	sm.certifiedAnchors = make(map[types.SigningDomain]committedState)
	sm.committedHeight = 0
	sm.committedHash = nil
	sm.TornSuffix = nil
	sm.sequence = 0
	sm.loaded = false
	sm.journalCreated = false
	sm.createdDirectories = nil
}

func validateBlock(block *types.Block) (types.SigningDomain, error) {
	if block == nil || len(block.Hash) != sha256.Size || !block.HasCanonicalHash() {
		return types.SigningDomain{}, ErrInvalidBlock
	}
	domain := types.SigningDomain{
		DeploymentVersion: block.DeploymentVersion,
		ConfigID:          block.ConfigID,
		Epoch:             block.Epoch,
		Lane:              block.LaneID,
	}
	if err := domain.Validate(); err != nil {
		return types.SigningDomain{}, fmt.Errorf("storage: invalid block domain: %w", err)
	}
	return domain, nil
}

func domainEqual(left, right types.SigningDomain) bool { return left.Equal(right) }

// PutBlock stores a block as speculative data and never changes committed
// height. A same-height fork is retained by hash while the first height index
// remains stable.
func (sm *StorageManager) PutBlock(block *types.Block) (err error) {
	if sm == nil {
		return ErrStorageClosed
	}
	domain, err := validateBlock(block)
	if err != nil {
		return err
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	journalLease, err := sm.acquireJournalWriteLocked()
	if err != nil {
		return err
	}
	if journalLease != nil {
		defer func() {
			err = errors.Join(err, wrapOptionalStorageError("storage: release WAL journal lease", journalLease.Close()))
		}()
	}
	if err := sm.ensureReadyLocked(); err != nil {
		return err
	}
	if sm.domainSet && !domainEqual(domain, sm.activeDomain) {
		return fmt.Errorf("%w: got %+v want %+v", ErrDomainMismatch, domain, sm.activeDomain)
	}
	if !sm.domainSet {
		sm.activeDomain = domain
		sm.domainSet = true
	}
	key := string(block.Hash)
	if existing, exists := sm.blocks[key]; exists {
		if !blocksEquivalent(existing, block) {
			return fmt.Errorf("storage: hash collision for block %x", block.Hash)
		}
		return nil
	}
	if committedHash, decided := sm.committedBlocksByDomain[domain][block.Height]; decided &&
		!bytes.Equal(committedHash, block.Hash) {
		return ErrCommittedFork
	}
	clone := cloneBlock(block)
	sm.blocks[key] = clone
	sm.blockDomains[key] = domain
	if _, exists := sm.heightToHash[block.Height]; !exists {
		sm.heightToHash[block.Height] = key
	}
	if sm.heightToHashes[block.Height] == nil {
		sm.heightToHashes[block.Height] = make(map[string]struct{})
	}
	sm.heightToHashes[block.Height][key] = struct{}{}
	if sm.path != "" {
		if err := sm.appendFrameLocked(storageFramePayload{Kind: storageFramePut, Domain: domain, Block: clone}); err != nil {
			delete(sm.blocks, key)
			delete(sm.blockDomains, key)
			delete(sm.heightToHashes[block.Height], key)
			if len(sm.heightToHashes[block.Height]) == 0 {
				delete(sm.heightToHashes, block.Height)
			}
			if sm.heightToHash[block.Height] == key {
				delete(sm.heightToHash, block.Height)
			}
			return err
		}
	}
	logger.Info("Stored block at height %d for node %d", block.Height, sm.nodeID)
	return nil
}

// ValidateCandidatePrefix checks the decided branch only. Other speculative
// candidates at this height are not authority. The traversal stays within
// the candidate's domain and terminates by strictly decreasing height.
func (sm *StorageManager) ValidateCandidatePrefix(block *types.Block) error {
	if sm == nil {
		return ErrStorageClosed
	}
	domain, err := validateBlock(block)
	if err != nil {
		return err
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if err := sm.ensureFreshLocked(); err != nil {
		return err
	}
	prefix := sm.committedByDomain[domain]
	if prefix.height == 0 {
		return nil
	}
	if block.Height <= prefix.height {
		expected := sm.committedBlocksByDomain[domain][block.Height]
		if len(expected) == 0 && block.Height == prefix.height {
			expected = prefix.hash // A certified logical anchor need not be a stored block.
		}
		if len(expected) == 0 || !bytes.Equal(expected, block.Hash) {
			return ErrCommittedFork
		}
		return nil
	}
	current := block
	for current.Height > prefix.height {
		if current.Height == prefix.height+1 && bytes.Equal(current.Parent, prefix.hash) {
			return nil
		}
		parent := sm.blocks[string(current.Parent)]
		if parent == nil {
			return fmt.Errorf("%w: candidate has no parent at height %d", ErrCommittedParent, current.Height)
		}
		if parent.Height >= current.Height || current.Height-parent.Height != 1 ||
			!domainEqual(sm.blockDomains[string(parent.Hash)], domain) {
			return fmt.Errorf("%w: candidate ancestry leaves its height or domain", ErrCommittedParent)
		}
		current = parent
	}
	if !bytes.Equal(current.Hash, prefix.hash) {
		return ErrCommittedFork
	}
	return nil
}

// MarkCommitted advances the finalized prefix. A speculative block cannot
// advance this prefix and a different hash cannot replace a committed height.
func (sm *StorageManager) MarkCommitted(block *types.Block) (err error) {
	if sm == nil {
		return ErrStorageClosed
	}
	if _, err := validateBlock(block); err != nil {
		return err
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	journalLease, err := sm.acquireJournalWriteLocked()
	if err != nil {
		return err
	}
	if journalLease != nil {
		defer func() {
			err = errors.Join(err, wrapOptionalStorageError("storage: release WAL journal lease", journalLease.Close()))
		}()
	}
	if err := sm.ensureReadyLocked(); err != nil {
		return err
	}
	key := string(block.Hash)
	stored, exists := sm.blocks[key]
	if !exists || stored == nil {
		return errors.New("storage: cannot commit an unknown block")
	}
	domain := sm.blockDomains[key]
	committed := sm.committedByDomain[domain]
	if committed.height > block.Height {
		return fmt.Errorf("storage: committed height %d cannot regress to %d", committed.height, block.Height)
	}
	if committed.height == block.Height && len(committed.hash) != 0 {
		if bytes.Equal(committed.hash, block.Hash) {
			return nil
		}
		return ErrCommittedFork
	}
	if err := sm.validateCommittedParentLocked(stored, domain); err != nil {
		return err
	}
	if sm.domainSet && !domainEqual(sm.blockDomains[key], sm.activeDomain) {
		return ErrDomainMismatch
	}
	if sm.path != "" {
		if err := sm.appendFrameLocked(storageFramePayload{
			Kind:            storageFrameCommit,
			Domain:          sm.blockDomains[key],
			CommittedHeight: block.Height,
			CommittedHash:   append([]byte(nil), block.Hash...),
		}); err != nil {
			return err
		}
	}
	sm.committedByDomain[domain] = committedState{height: block.Height, hash: append([]byte(nil), block.Hash...)}
	if sm.committedBlocksByDomain[domain] == nil {
		sm.committedBlocksByDomain[domain] = make(map[uint64][]byte)
	}
	sm.committedBlocksByDomain[domain][block.Height] = append([]byte(nil), block.Hash...)
	if sm.domainSet && domainEqual(domain, sm.activeDomain) {
		sm.refreshActiveCommittedLocked()
	}
	return nil
}

// SetCertifiedAnchor records the one logical predecessor authorized for a
// successor domain. Durable managers persist the authority record in the
// checksummed WAL; it closes the parent-continuity check for the first
// successor block after an activation cut without materializing a block.
func (sm *StorageManager) SetCertifiedAnchor(domain types.SigningDomain, digest []byte, height uint64) (err error) {
	if sm == nil {
		return ErrStorageClosed
	}
	if err := domain.Validate(); err != nil {
		return fmt.Errorf("storage: certified anchor domain: %w", err)
	}
	if len(digest) != sha256.Size || height == 0 {
		return ErrCommittedParent
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	journalLease, err := sm.acquireJournalWriteLocked()
	if err != nil {
		return err
	}
	if journalLease != nil {
		defer func() {
			err = errors.Join(err, wrapOptionalStorageError("storage: release WAL journal lease", journalLease.Close()))
		}()
	}
	if err := sm.ensureReadyLocked(); err != nil {
		return err
	}
	if existing, ok := sm.certifiedAnchors[domain]; ok {
		if existing.height != height || !bytes.Equal(existing.hash, digest) {
			return ErrCommittedFork
		}
		return nil
	}
	if sm.path != "" {
		if err := sm.appendFrameLocked(storageFramePayload{
			Kind:                  storageFrameAnchor,
			Domain:                domain,
			CertifiedAnchorHeight: height,
			CertifiedAnchorHash:   append([]byte(nil), digest...),
		}); err != nil {
			return err
		}
	}
	sm.certifiedAnchors[domain] = committedState{height: height, hash: append([]byte(nil), digest...)}
	return nil
}

func (sm *StorageManager) validateCommittedParentLocked(block *types.Block, domain types.SigningDomain) error {
	return sm.validateCommittedParentWithContextLocked(block, domain, true)
}

func (sm *StorageManager) validateCommittedParentWithContextLocked(block *types.Block, domain types.SigningDomain, enforcePrevious bool) error {
	if block == nil || block.Height == 0 {
		return ErrCommittedParent
	}
	parentHash := block.Parent
	if isZeroBlockParent(parentHash) {
		// A first record may be a certified checkpoint whose logical
		// predecessor is held by the activation/GBC authority rather than this
		// block WAL. Once this domain already has a committed record, however,
		// an unsigned parent would cut the durable prefix and is rejected.
		if enforcePrevious {
			if previous := sm.committedByDomain[domain]; previous.height != 0 {
				return fmt.Errorf("%w: zero parent cannot follow committed height %d", ErrCommittedContinuity, previous.height)
			}
		}
		return nil
	}
	if len(parentHash) != sha256.Size {
		return fmt.Errorf("%w: parent hash has size %d", ErrCommittedParent, len(parentHash))
	}
	if previous := sm.committedByDomain[domain]; enforcePrevious && previous.height != 0 {
		if previous.height == ^uint64(0) || block.Height != previous.height+1 || !bytes.Equal(previous.hash, parentHash) {
			return fmt.Errorf("%w: committed height %d must directly extend height %d", ErrCommittedContinuity, block.Height, previous.height)
		}
	}
	parent, exists := sm.blocks[string(parentHash)]
	if !exists || parent == nil {
		if anchor, anchored := sm.certifiedAnchors[domain]; anchored && anchor.height != ^uint64(0) && anchor.height+1 == block.Height && bytes.Equal(anchor.hash, parentHash) {
			return nil
		}
		return fmt.Errorf("%w: parent %x is not stored", ErrCommittedParent, parentHash)
	}
	parentDomain := sm.blockDomains[string(parentHash)]
	if !domainEqual(parentDomain, domain) {
		return fmt.Errorf("%w: parent domain %+v differs from child domain %+v", ErrCommittedParent, parentDomain, domain)
	}
	if parent.Height == ^uint64(0) || parent.Height+1 != block.Height {
		return fmt.Errorf("%w: parent height %d does not precede child height %d", ErrCommittedContinuity, parent.Height, block.Height)
	}
	return nil
}

func isZeroBlockParent(hash []byte) bool {
	return len(hash) == 0 || (len(hash) == sha256.Size && bytes.Equal(hash, make([]byte, sha256.Size)))
}

func (sm *StorageManager) GetBlock(hash []byte) (*types.Block, error) {
	if sm == nil {
		return nil, ErrStorageClosed
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if err := sm.ensureFreshLocked(); err != nil {
		return nil, err
	}
	block, exists := sm.blocks[string(hash)]
	if !exists {
		return nil, errors.New("block not found")
	}
	return cloneBlock(block), nil
}

func (sm *StorageManager) GetBlockByHeight(height uint64) (*types.Block, error) {
	if sm == nil {
		return nil, ErrStorageClosed
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if err := sm.ensureFreshLocked(); err != nil {
		return nil, err
	}
	hashStr, exists := sm.heightToHash[height]
	if !exists {
		return nil, fmt.Errorf("block at height %d not found", height)
	}
	block := sm.blocks[hashStr]
	if block == nil {
		return nil, fmt.Errorf("block at height %d is corrupt", height)
	}
	return cloneBlock(block), nil
}

// GetBlocksByHeight returns every retained block at a height in deterministic
// hash order, including speculative forks.
func (sm *StorageManager) GetBlocksByHeight(height uint64) ([]*types.Block, error) {
	if sm == nil {
		return nil, ErrStorageClosed
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if err := sm.ensureFreshLocked(); err != nil {
		return nil, err
	}
	keys := sm.heightToHashes[height]
	if len(keys) == 0 {
		return nil, fmt.Errorf("block at height %d not found", height)
	}
	ordered := make([]string, 0, len(keys))
	for key := range keys {
		ordered = append(ordered, key)
	}
	for i := 0; i < len(ordered); i++ {
		for j := i + 1; j < len(ordered); j++ {
			if bytes.Compare([]byte(ordered[j]), []byte(ordered[i])) < 0 {
				ordered[i], ordered[j] = ordered[j], ordered[i]
			}
		}
	}
	result := make([]*types.Block, 0, len(ordered))
	for _, key := range ordered {
		result = append(result, cloneBlock(sm.blocks[key]))
	}
	return result, nil
}

func (sm *StorageManager) HasBlock(hash []byte) bool {
	if sm == nil {
		return false
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.ensureFreshLocked() != nil {
		return false
	}
	_, exists := sm.blocks[string(hash)]
	return exists
}

// GetLatestBlockHeight returns the highest observed (possibly speculative)
// height. Proposal code must use GetLatestCommittedHeight or its verified
// HighQC parent instead.
func (sm *StorageManager) GetLatestBlockHeight() uint64 {
	if sm == nil {
		return 0
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.ensureFreshLocked() != nil {
		return 0
	}
	var maxHeight uint64
	for height := range sm.heightToHash {
		if height > maxHeight {
			maxHeight = height
		}
	}
	return maxHeight
}

func (sm *StorageManager) GetLatestCommittedHeight() uint64 {
	if sm == nil {
		return 0
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.ensureFreshLocked() != nil {
		return 0
	}
	if sm.domainSet {
		return sm.committedByDomain[sm.activeDomain].height
	}
	return sm.committedHeight
}

// GetLatestBlockHeightForDomain returns the highest observed block height in
// one exact signing domain. Historical predecessor blocks remain queryable by
// hash, but cannot advance a successor lane's height view after a transition
// or restart.
func (sm *StorageManager) GetLatestBlockHeightForDomain(domain types.SigningDomain) uint64 {
	if sm == nil || domain.Validate() != nil {
		return 0
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.ensureFreshLocked() != nil {
		return 0
	}
	var maxHeight uint64
	for hash, storedDomain := range sm.blockDomains {
		if !domainEqual(storedDomain, domain) {
			continue
		}
		if block := sm.blocks[hash]; block != nil && block.Height > maxHeight {
			maxHeight = block.Height
		}
	}
	return maxHeight
}

// GetLatestCommittedHeightForDomain returns the durable committed prefix for
// one exact signing domain without exposing a predecessor-domain watermark.
func (sm *StorageManager) GetLatestCommittedHeightForDomain(domain types.SigningDomain) uint64 {
	if sm == nil || domain.Validate() != nil {
		return 0
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.ensureFreshLocked() != nil {
		return 0
	}
	return sm.committedByDomain[domain].height
}

func (sm *StorageManager) GetCommittedBlock() (*types.Block, error) {
	if sm == nil {
		return nil, ErrStorageClosed
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if err := sm.ensureFreshLocked(); err != nil {
		return nil, err
	}
	if sm.committedHeight == 0 || len(sm.committedHash) == 0 {
		return nil, errors.New("storage: no committed block")
	}
	return cloneBlock(sm.blocks[string(sm.committedHash)]), nil
}

func (sm *StorageManager) CommittedHash() []byte {
	if sm == nil {
		return nil
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.ensureFreshLocked() != nil {
		return nil
	}
	return append([]byte(nil), sm.committedHash...)
}

// GetCommittedBlocksForDomain reconstructs only the durable committed prefix
// for one exact domain.  Put-only speculative blocks and same-height forks are
// intentionally excluded.  The returned blocks are independent snapshots in
// increasing committed height order.
func (sm *StorageManager) GetCommittedBlocksForDomain(domain types.SigningDomain) ([]*types.Block, error) {
	if sm == nil {
		return nil, ErrStorageClosed
	}
	if err := domain.Validate(); err != nil {
		return nil, err
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if err := sm.ensureFreshLocked(); err != nil {
		return nil, err
	}
	history := sm.committedBlocksByDomain[domain]
	if len(history) == 0 {
		return nil, nil
	}
	heights := make([]uint64, 0, len(history))
	for height := range history {
		heights = append(heights, height)
	}
	for i := 0; i < len(heights); i++ {
		for j := i + 1; j < len(heights); j++ {
			if heights[j] < heights[i] {
				heights[i], heights[j] = heights[j], heights[i]
			}
		}
	}
	result := make([]*types.Block, 0, len(heights))
	var previous *types.Block
	for _, height := range heights {
		hash := history[height]
		block := sm.blocks[string(hash)]
		if block == nil || block.Height != height || !bytes.Equal(block.Hash, hash) {
			return nil, fmt.Errorf("%w: committed height %d names an unavailable block", ErrCommittedContinuity, height)
		}
		storedDomain := sm.blockDomains[string(hash)]
		if !domainEqual(storedDomain, domain) {
			return nil, fmt.Errorf("%w: committed height %d has domain %+v", ErrCommittedParent, height, storedDomain)
		}
		if previous == nil {
			if err := sm.validateCommittedParentWithContextLocked(block, domain, false); err != nil {
				return nil, err
			}
		} else if !bytes.Equal(block.Parent, previous.Hash) || previous.Height == ^uint64(0) || block.Height != previous.Height+1 {
			return nil, fmt.Errorf("%w: committed heights %d and %d are not linked", ErrCommittedContinuity, previous.Height, block.Height)
		}
		result = append(result, cloneBlock(block))
		previous = block
	}
	return result, nil
}

// CommittedBlocksForDomain is a concise alias for callers that treat the
// durable prefix as a read-only reconstruction operation.
func (sm *StorageManager) CommittedBlocksForDomain(domain types.SigningDomain) ([]*types.Block, error) {
	return sm.GetCommittedBlocksForDomain(domain)
}

// Load replays a durable WAL. Durable constructors call it automatically.
func (sm *StorageManager) Load() (err error) {
	if sm == nil {
		return ErrStorageClosed
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.path == "" {
		sm.loaded = true
		return nil
	}
	lease, err := durable.AcquireExistingJournalLease(sm.path)
	if err != nil {
		var missing *durable.JournalNotFoundError
		if errors.As(err, &missing) && missing.CleanupErr == nil {
			sm.resetDurableViewLocked()
			sm.loaded = true
			if held := missing.TakeHeldLease(); held != nil {
				if closeErr := held.Close(); closeErr != nil {
					return fmt.Errorf("storage: release missing WAL journal lease: %w", closeErr)
				}
			}
			return nil
		}
		return fmt.Errorf("storage: acquire existing WAL journal lease: %w", err)
	}
	defer func() {
		err = errors.Join(err, wrapOptionalStorageError("storage: release WAL read lease", lease.Close()))
	}()
	sm.resetDurableViewLocked()
	if err := sm.loadLocked(); err != nil {
		return err
	}
	if sm.sequence != 0 {
		if err := sm.syncExistingDirectoryLocked(); err != nil {
			return err
		}
	}
	return nil
}

func (sm *StorageManager) WALPath() string {
	if sm == nil {
		return ""
	}
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.path
}

// Close clears the memory view. A durable manager can be reopened from its
// WAL; an in-memory manager behaves as it did before persistence was added.
func (sm *StorageManager) Close() error {
	if sm == nil {
		return nil
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.blocks = make(map[string]*types.Block)
	sm.heightToHash = make(map[uint64]string)
	sm.heightToHashes = make(map[uint64]map[string]struct{})
	sm.blockDomains = make(map[string]types.SigningDomain)
	sm.committedByDomain = make(map[types.SigningDomain]committedState)
	sm.committedBlocksByDomain = make(map[types.SigningDomain]map[uint64][]byte)
	sm.certifiedAnchors = make(map[types.SigningDomain]committedState)
	sm.committedHeight = 0
	sm.committedHash = nil
	sm.closed = true
	logger.Info("Storage closed for node %d", sm.nodeID)
	return nil
}

const (
	storageFramePut    = "put"
	storageFrameCommit = "commit"
	storageFrameAnchor = "anchor"
)

type storageFramePayload struct {
	Sequence              uint64              `json:"sequence"`
	Kind                  string              `json:"kind"`
	Domain                types.SigningDomain `json:"domain"`
	Block                 *types.Block        `json:"block,omitempty"`
	CommittedHeight       uint64              `json:"committed_height,omitempty"`
	CommittedHash         []byte              `json:"committed_hash,omitempty"`
	CertifiedAnchorHeight uint64              `json:"certified_anchor_height,omitempty"`
	CertifiedAnchorHash   []byte              `json:"certified_anchor_hash,omitempty"`
}

type storageFrame struct {
	Sequence              uint64              `json:"sequence"`
	Kind                  string              `json:"kind"`
	Domain                types.SigningDomain `json:"domain"`
	Block                 *types.Block        `json:"block,omitempty"`
	CommittedHeight       uint64              `json:"committed_height,omitempty"`
	CommittedHash         []byte              `json:"committed_hash,omitempty"`
	CertifiedAnchorHeight uint64              `json:"certified_anchor_height,omitempty"`
	CertifiedAnchorHash   []byte              `json:"certified_anchor_hash,omitempty"`
	ChecksumHex           string              `json:"checksum_hex"`
}

func (sm *StorageManager) appendFrameLocked(payload storageFramePayload) error {
	if sm.path == "" {
		return nil
	}
	payload.Sequence = sm.sequence + 1
	canonical, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("storage: encode WAL frame: %w", err)
	}
	digest := sha256.Sum256(canonical)
	frame := storageFrame{
		Sequence: payload.Sequence, Kind: payload.Kind, Domain: payload.Domain,
		Block: payload.Block, CommittedHeight: payload.CommittedHeight,
		CommittedHash:         append([]byte(nil), payload.CommittedHash...),
		CertifiedAnchorHeight: payload.CertifiedAnchorHeight,
		CertifiedAnchorHash:   append([]byte(nil), payload.CertifiedAnchorHash...),
		ChecksumHex:           hex.EncodeToString(digest[:]),
	}
	encoded, err := json.Marshal(frame)
	if err != nil {
		return fmt.Errorf("storage: encode WAL record: %w", err)
	}
	directory := filepath.Dir(sm.path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("storage: create WAL directory: %w", err)
	}
	file, err := os.OpenFile(sm.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("storage: open WAL: %w", err)
	}
	writeErr := error(nil)
	if _, err := file.Write(append(encoded, '\n')); err != nil {
		writeErr = err
	} else if err := file.Sync(); err != nil {
		writeErr = err
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		return errors.Join(
			wrapOptionalStorageError("storage: persist WAL frame", writeErr),
			wrapOptionalStorageError("storage: close WAL", closeErr),
		)
	}
	if sm.journalCreated {
		if err := sm.syncParentDirectoryLocked(); err != nil {
			return err
		}
		syncDirectory := sm.syncDirectory
		if syncDirectory == nil {
			syncDirectory = durable.SyncDirectory
		}
		for _, createdDirectory := range sm.createdDirectories {
			clean := filepath.Clean(createdDirectory)
			if createdDirectory == "" || clean == "." {
				return errors.New("storage: created WAL directory path is empty")
			}
			parent := filepath.Dir(clean)
			if parent == clean {
				continue
			}
			if syncDirectory == nil {
				return errors.New("storage: WAL directory sync is unavailable")
			}
			if err := syncDirectory(parent); err != nil {
				return fmt.Errorf("storage: sync WAL parent directory: %w", err)
			}
		}
	}
	sm.journalCreated = false
	sm.sequence = payload.Sequence
	return nil
}

func (sm *StorageManager) syncParentDirectoryLocked() error {
	if sm == nil || sm.path == "" {
		return errors.New("storage: WAL path is empty")
	}
	syncDirectory := sm.syncDirectory
	if syncDirectory == nil {
		syncDirectory = durable.SyncDirectory
	}
	if syncDirectory == nil {
		return errors.New("storage: WAL directory sync is unavailable")
	}
	return syncDirectory(filepath.Dir(sm.path))
}

func (sm *StorageManager) syncExistingDirectoryLocked() error {
	if err := sm.syncParentDirectoryLocked(); err != nil {
		return fmt.Errorf("storage: sync existing WAL directory: %w", err)
	}
	return nil
}

func (sm *StorageManager) loadLocked() error {
	if sm.loaded || sm.path == "" {
		sm.loaded = true
		return nil
	}
	payload, err := os.ReadFile(sm.path)
	if errors.Is(err, os.ErrNotExist) {
		sm.loaded = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("storage: read WAL: %w", err)
	}
	if len(payload) == 0 {
		return errWALUninitialized
	}
	complete := payload
	tornTail := false
	if payload[len(payload)-1] != '\n' {
		lastNewline := bytes.LastIndexByte(payload, '\n')
		if lastNewline < 0 {
			return errors.New("storage: WAL contains only a torn frame")
		}
		complete = payload[:lastNewline+1]
		tornTail = true
	}
	test := newStorageManager(sm.nodeID, "", nil)
	test.activeDomain, test.domainSet = sm.activeDomain, sm.domainSet
	var previousSequence uint64
	for lineNumber, line := range bytes.Split(complete, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var frame storageFrame
		if err := json.Unmarshal(line, &frame); err != nil {
			return fmt.Errorf("storage: decode WAL frame %d: %w", lineNumber+1, err)
		}
		if frame.Sequence == 0 || frame.Sequence != previousSequence+1 {
			return fmt.Errorf("storage: non-contiguous WAL sequence at frame %d", lineNumber+1)
		}
		canonical, err := json.Marshal(storageFramePayload{
			Sequence: frame.Sequence, Kind: frame.Kind, Domain: frame.Domain,
			Block: frame.Block, CommittedHeight: frame.CommittedHeight,
			CommittedHash:         frame.CommittedHash,
			CertifiedAnchorHeight: frame.CertifiedAnchorHeight,
			CertifiedAnchorHash:   frame.CertifiedAnchorHash,
		})
		if err != nil {
			return err
		}
		digest := sha256.Sum256(canonical)
		provided, err := hex.DecodeString(frame.ChecksumHex)
		if err != nil || !bytes.Equal(provided, digest[:]) {
			return fmt.Errorf("storage: WAL frame %d checksum mismatch", lineNumber+1)
		}
		if err := test.applyFrame(frame); err != nil {
			return fmt.Errorf("storage: apply WAL frame %d: %w", lineNumber+1, err)
		}
		previousSequence = frame.Sequence
	}
	if previousSequence == 0 {
		return errors.New("storage: WAL has no complete frame")
	}
	if tornTail {
		sm.TornSuffix = append([]byte(nil), payload[len(complete):]...)
		if err := truncateStorageJournal(sm.path, int64(len(complete))); err != nil {
			return err
		}
	}
	sm.blocks, sm.heightToHash = test.blocks, test.heightToHash
	sm.heightToHashes, sm.blockDomains = test.heightToHashes, test.blockDomains
	sm.committedByDomain = test.committedByDomain
	sm.committedBlocksByDomain = test.committedBlocksByDomain
	sm.certifiedAnchors = test.certifiedAnchors
	if !sm.domainSet && test.domainSet {
		sm.activeDomain, sm.domainSet = test.activeDomain, true
	}
	sm.committedHeight, sm.committedHash = test.committedHeight, test.committedHash
	sm.refreshActiveCommittedLocked()
	sm.sequence, sm.loaded = previousSequence, true
	return nil
}

func (sm *StorageManager) applyFrame(frame storageFrame) error {
	if frame.Kind != storageFramePut && frame.Kind != storageFrameCommit && frame.Kind != storageFrameAnchor {
		return fmt.Errorf("unknown WAL frame kind %q", frame.Kind)
	}
	if err := frame.Domain.Validate(); err != nil {
		return fmt.Errorf("invalid frame domain: %w", err)
	}
	if frame.Kind == storageFrameAnchor {
		if frame.CertifiedAnchorHeight == 0 || len(frame.CertifiedAnchorHash) != sha256.Size {
			return errors.New("WAL anchor frame is incomplete")
		}
		if existing, ok := sm.certifiedAnchors[frame.Domain]; ok {
			if existing.height != frame.CertifiedAnchorHeight || !bytes.Equal(existing.hash, frame.CertifiedAnchorHash) {
				return ErrCommittedFork
			}
			return nil
		}
		sm.certifiedAnchors[frame.Domain] = committedState{
			height: frame.CertifiedAnchorHeight,
			hash:   append([]byte(nil), frame.CertifiedAnchorHash...),
		}
		return nil
	}
	if frame.Kind == storageFramePut {
		if frame.Block == nil {
			return ErrInvalidBlock
		}
		domain, err := validateBlock(frame.Block)
		if err != nil {
			return err
		}
		if !domainEqual(domain, frame.Domain) {
			return errors.New("WAL frame domain does not match block domain")
		}
		key := string(frame.Block.Hash)
		if existing, exists := sm.blocks[key]; exists {
			if !blocksEquivalent(existing, frame.Block) {
				return errors.New("WAL contains a conflicting block for one hash")
			}
			return nil
		}
		clone := cloneBlock(frame.Block)
		sm.blocks[key], sm.blockDomains[key] = clone, domain
		if _, exists := sm.heightToHash[clone.Height]; !exists {
			sm.heightToHash[clone.Height] = key
		}
		if sm.heightToHashes[clone.Height] == nil {
			sm.heightToHashes[clone.Height] = make(map[string]struct{})
		}
		sm.heightToHashes[clone.Height][key] = struct{}{}
		if !sm.domainSet {
			sm.activeDomain, sm.domainSet = domain, true
		}
		return nil
	}
	if len(frame.CommittedHash) != sha256.Size || frame.CommittedHeight == 0 {
		return errors.New("WAL commit frame is incomplete")
	}
	key := string(frame.CommittedHash)
	block, exists := sm.blocks[key]
	if !exists || block == nil || block.Height != frame.CommittedHeight {
		return errors.New("WAL commit frame names an unknown block")
	}
	if !domainEqual(sm.blockDomains[key], frame.Domain) {
		return errors.New("WAL commit frame domain mismatch")
	}
	committed := sm.committedByDomain[frame.Domain]
	if committed.height > frame.CommittedHeight {
		return errors.New("WAL committed height regresses")
	}
	if committed.height == frame.CommittedHeight && len(committed.hash) > 0 && !bytes.Equal(committed.hash, frame.CommittedHash) {
		return ErrCommittedFork
	}
	if committed.height == frame.CommittedHeight && bytes.Equal(committed.hash, frame.CommittedHash) {
		return nil
	}
	if err := sm.validateCommittedParentLocked(block, frame.Domain); err != nil {
		return err
	}
	sm.committedByDomain[frame.Domain] = committedState{height: frame.CommittedHeight, hash: append([]byte(nil), frame.CommittedHash...)}
	if sm.committedBlocksByDomain[frame.Domain] == nil {
		sm.committedBlocksByDomain[frame.Domain] = make(map[uint64][]byte)
	}
	sm.committedBlocksByDomain[frame.Domain][frame.CommittedHeight] = append([]byte(nil), frame.CommittedHash...)
	if sm.domainSet && domainEqual(frame.Domain, sm.activeDomain) {
		sm.refreshActiveCommittedLocked()
	}
	return nil
}

func truncateStorageJournal(path string, size int64) error {
	file, err := os.OpenFile(path, os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("storage: open torn WAL: %w", err)
	}
	operationErr := file.Truncate(size)
	if operationErr == nil {
		operationErr = file.Sync()
	}
	closeErr := file.Close()
	return errors.Join(
		wrapOptionalStorageError("storage: truncate torn WAL", operationErr),
		wrapOptionalStorageError("storage: close truncated WAL", closeErr),
	)
}

func blocksEquivalent(left, right *types.Block) bool {
	if left == nil || right == nil {
		return left == right
	}
	return bytes.Equal(left.ComputeHash(), right.ComputeHash()) && bytes.Equal(left.Hash, right.Hash)
}

func cloneBlock(block *types.Block) *types.Block {
	if block == nil {
		return nil
	}
	// Do not copy Block.mu. A shallow struct assignment would copy a live
	// sync.RWMutex and can race with callers mutating the source block.
	clone := &types.Block{
		Height:            block.Height,
		Hash:              append([]byte(nil), block.Hash...),
		Parent:            append([]byte(nil), block.Parent...),
		Data:              append([]byte(nil), block.Data...),
		JoinRequests:      clonePublicKeys(block.JoinRequests),
		LeaveRequests:     clonePublicKeys(block.LeaveRequests),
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
	if block.TimeoutCert != nil {
		cert := *block.TimeoutCert
		cert.HighestQC = block.TimeoutCert.HighestQC.Clone()
		cert.Signatures = make(map[uint64][]byte, len(block.TimeoutCert.Signatures))
		for id, sig := range block.TimeoutCert.Signatures {
			cert.Signatures[id] = append([]byte(nil), sig...)
		}
		cert.TimeoutVotes = make(map[uint64]types.TimeoutVote, len(block.TimeoutCert.TimeoutVotes))
		for id, vote := range block.TimeoutCert.TimeoutVotes {
			copyVote := vote
			copyVote.HighestQC = vote.HighestQC.Clone()
			copyVote.PreparedDigest = append([]byte(nil), vote.PreparedDigest...)
			copyVote.Signature = append([]byte(nil), vote.Signature...)
			cert.TimeoutVotes[id] = copyVote
		}
		clone.TimeoutCert = &cert
	}
	clone.Payload = make([]*types.VertexCertificate, len(block.Payload))
	for i, certificate := range block.Payload {
		if certificate == nil {
			continue
		}
		copyCert := &types.VertexCertificate{
			VertexHash: certificate.VertexHash,
			Epoch:      certificate.Epoch,
			Round:      certificate.Round,
			Signatures: make(map[uint64]types.Signature, len(certificate.Signatures)),
		}
		for id, sig := range certificate.Signatures {
			copyCert.Signatures[id] = append([]byte(nil), sig...)
		}
		clone.Payload[i] = copyCert
	}
	return clone
}

func clonePublicKeys(keys []types.PublicKey) []types.PublicKey {
	if keys == nil {
		return nil
	}
	clones := make([]types.PublicKey, len(keys))
	for i, key := range keys {
		clones[i] = append([]byte(nil), key...)
	}
	return clones
}
