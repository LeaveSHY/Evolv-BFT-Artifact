package hotstuff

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

const consensusSafetyFormatVersion uint64 = 2
const originalHistorySafetyFormatVersion uint64 = 3
const legacyConsensusSafetyFormatVersion uint64 = 1

// DurableSignedStatement is the write-before-sign barrier for one HotStuff
// signing purpose.  A replica may replay the exact statement after a crash,
// but it may never sign another digest for the same or an older view in the
// same signing domain.
type DurableSignedStatement struct {
	Purpose       types.SigningPurpose `json:"purpose"`
	View          uint64               `json:"view,omitempty"`
	ViewID        types.ViewID         `json:"view_id"`
	PayloadDigest []byte               `json:"payload_digest"`
}

func (s *DurableSignedStatement) GetViewID() types.ViewID {
	if s == nil {
		return types.ViewID{}
	}
	if !s.ViewID.IsZero() {
		return s.ViewID
	}
	return types.ViewIDFromUint64(s.View)
}

// ConsensusSafetyState is the complete crash-safety state required before a
// data-plane signer may be unfenced.  Application state and block bodies are
// recovered by the state-snapshot layer; this record preserves the consensus
// facts that must never move backwards across a restart.
type ConsensusSafetyState struct {
	FormatVersion   uint64              `json:"format_version"`
	NodeID          uint64              `json:"node_id"`
	Domain          types.SigningDomain `json:"domain"`
	OriginalHistory []byte              `json:"original_history_v3,omitempty"`

	HighestSignedVote     *DurableSignedStatement `json:"highest_signed_vote,omitempty"`
	HighestSignedProposal *DurableSignedStatement `json:"highest_signed_proposal,omitempty"`
	HighestSignedTimeout  *DurableSignedStatement `json:"highest_signed_timeout,omitempty"`
	HighestSignedNewView  *DurableSignedStatement `json:"highest_signed_new_view,omitempty"`
	// The legacy common reservation remains a constraint after migration.
	// New notification identities are distinguished by evidence kind and view.
	NewViewNotifications []*DurableNewViewNotification `json:"new_view_notifications,omitempty"`

	HighQC   *types.QuorumCertificate `json:"high_qc"`
	LockedQC *types.QuorumCertificate `json:"locked_qc"`
	CommitQC *types.QuorumCertificate `json:"commit_qc"`

	CertifiedAnchorDigest []byte `json:"certified_anchor_digest,omitempty"`
	CertifiedAnchorHeight uint64 `json:"certified_anchor_height,omitempty"`
	LastCommittedHeight   uint64 `json:"last_committed_height"`
}

// ConsensusSafetyStore is the durable refinement boundary for fixed-
// configuration HotStuff.  Every mutating method must be fsync-complete before
// it returns.  LoadDomain is required because activation recovery replays every
// certified configuration while the journal may already contain later-domain
// consensus progress.
type ConsensusSafetyStore interface {
	Load() (*ConsensusSafetyState, error)
	LoadDomain(types.SigningDomain) (*ConsensusSafetyState, error)
	InitializeGenesis(nodeID uint64, domain types.SigningDomain) (*ConsensusSafetyState, error)
	ReserveStatement(domain types.SigningDomain, purpose types.SigningPurpose, view any, payloadDigest []byte) error
	AdvanceQCs(domain types.SigningDomain, highQC, lockedQC, commitQC *types.QuorumCertificate, lastCommittedHeight uint64) error
	InstallCertifiedDomain(nodeID uint64, domain types.SigningDomain, anchorDigest []byte, anchorHeight uint64) (*ConsensusSafetyState, error)
}

func cloneDurableStatement(record *DurableSignedStatement) *DurableSignedStatement {
	if record == nil {
		return nil
	}
	copyRecord := *record
	copyRecord.PayloadDigest = append([]byte(nil), record.PayloadDigest...)
	return &copyRecord
}

func cloneConsensusSafetyState(state ConsensusSafetyState) ConsensusSafetyState {
	state.OriginalHistory = bytes.Clone(state.OriginalHistory)
	state.HighestSignedVote = cloneDurableStatement(state.HighestSignedVote)
	state.HighestSignedProposal = cloneDurableStatement(state.HighestSignedProposal)
	state.HighestSignedTimeout = cloneDurableStatement(state.HighestSignedTimeout)
	state.HighestSignedNewView = cloneDurableStatement(state.HighestSignedNewView)
	state.NewViewNotifications = cloneNewViewNotifications(state.NewViewNotifications)
	state.HighQC = state.HighQC.Clone()
	state.LockedQC = state.LockedQC.Clone()
	state.CommitQC = state.CommitQC.Clone()
	state.CertifiedAnchorDigest = append([]byte(nil), state.CertifiedAnchorDigest...)
	return state
}

func newGenesisConsensusSafetyState(nodeID uint64, domain types.SigningDomain) ConsensusSafetyState {
	genesis := types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide)
	return ConsensusSafetyState{
		FormatVersion: legacyConsensusSafetyFormatVersion,
		NodeID:        nodeID,
		Domain:        domain,
		HighQC:        genesis.Clone(),
		LockedQC:      genesis.Clone(),
		CommitQC:      genesis.Clone(),
	}
}

func newAnchoredConsensusSafetyState(nodeID uint64, domain types.SigningDomain, digest []byte, height uint64) ConsensusSafetyState {
	anchorQC := types.NewQuorumCertificateForDomain(append([]byte(nil), digest...), 0, domain, types.PhaseDecide)
	return ConsensusSafetyState{
		FormatVersion:         legacyConsensusSafetyFormatVersion,
		NodeID:                nodeID,
		Domain:                domain,
		HighQC:                anchorQC.Clone(),
		LockedQC:              anchorQC.Clone(),
		CommitQC:              anchorQC.Clone(),
		CertifiedAnchorDigest: append([]byte(nil), digest...),
		CertifiedAnchorHeight: height,
		LastCommittedHeight:   height,
	}
}

func statementForPurpose(state *ConsensusSafetyState, purpose types.SigningPurpose) (**DurableSignedStatement, error) {
	if state == nil {
		return nil, errors.New("hotstuff: nil consensus safety state")
	}
	switch purpose {
	case types.SigningPurposeVote:
		return &state.HighestSignedVote, nil
	case types.SigningPurposeProposal:
		return &state.HighestSignedProposal, nil
	case types.SigningPurposeTimeout:
		return &state.HighestSignedTimeout, nil
	case types.SigningPurposeNewView:
		return &state.HighestSignedNewView, nil
	default:
		return nil, fmt.Errorf("hotstuff: unsupported durable signing purpose %q", purpose)
	}
}

func validateDurableStatement(record *DurableSignedStatement, expected types.SigningPurpose) error {
	if record == nil {
		return nil
	}
	if record.Purpose != expected || record.GetViewID().IsZero() || len(record.PayloadDigest) != sha256.Size {
		return fmt.Errorf("hotstuff: invalid durable %s statement", expected)
	}
	return nil
}

func validateSafetyQC(qc *types.QuorumCertificate, domain types.SigningDomain, anchorDigest []byte) error {
	if qc == nil {
		return errors.New("hotstuff: consensus safety state is missing a QC")
	}
	if qc.DeploymentVersion != domain.DeploymentVersion || qc.ConfigID != domain.ConfigID || qc.Epoch != domain.Epoch || qc.Lane != domain.Lane {
		return errors.New("hotstuff: persisted QC is outside the safety-state domain")
	}
	if qc.NumSignatures != len(qc.Signatures) {
		return errors.New("hotstuff: persisted QC signature count is inconsistent")
	}
	if qc.GetViewID().IsZero() {
		if qc.Phase != types.PhaseDecide || qc.NumSignatures != 0 || len(qc.AggregatedSig) != 0 || !bytes.Equal(qc.BlockHash, anchorDigest) {
			return errors.New("hotstuff: persisted view-zero QC is not the certified anchor")
		}
		return nil
	}
	if len(qc.BlockHash) != sha256.Size || qc.NumSignatures == 0 {
		return errors.New("hotstuff: persisted non-genesis QC is incomplete")
	}
	return nil
}

func validateConsensusSafetyState(state ConsensusSafetyState) error {
	if state.FormatVersion != consensusSafetyFormatVersion && state.FormatVersion != legacyConsensusSafetyFormatVersion && state.FormatVersion != originalHistorySafetyFormatVersion {
		return fmt.Errorf("hotstuff: unsupported consensus safety format %d", state.FormatVersion)
	}
	if state.FormatVersion == legacyConsensusSafetyFormatVersion && len(state.NewViewNotifications) != 0 {
		return errors.New("hotstuff: legacy safety state contains new-format notifications")
	}
	if len(state.OriginalHistory) != 0 && (state.FormatVersion != originalHistorySafetyFormatVersion || len(state.OriginalHistory) != sha256.Size) {
		return ErrBatchContract
	}
	if err := state.Domain.Validate(); err != nil {
		return fmt.Errorf("hotstuff: invalid consensus safety domain: %w", err)
	}
	if len(state.CertifiedAnchorDigest) != 0 && len(state.CertifiedAnchorDigest) != sha256.Size {
		return errors.New("hotstuff: certified anchor digest has invalid length")
	}
	if (len(state.CertifiedAnchorDigest) == 0) != (state.CertifiedAnchorHeight == 0) {
		return errors.New("hotstuff: certified anchor digest and height are incomplete")
	}
	if state.LastCommittedHeight < state.CertifiedAnchorHeight {
		return errors.New("hotstuff: committed height precedes the certified anchor")
	}
	if err := validateSafetyQC(state.HighQC, state.Domain, state.CertifiedAnchorDigest); err != nil {
		return err
	}
	if err := validateSafetyQC(state.LockedQC, state.Domain, state.CertifiedAnchorDigest); err != nil {
		return err
	}
	if err := validateSafetyQC(state.CommitQC, state.Domain, state.CertifiedAnchorDigest); err != nil {
		return err
	}
	if state.HighQC.GetViewID().Cmp(state.LockedQC.GetViewID()) < 0 || state.LockedQC.GetViewID().Cmp(state.CommitQC.GetViewID()) < 0 {
		return errors.New("hotstuff: persisted QC views regress high/lock/commit order")
	}
	for _, item := range []struct {
		record  *DurableSignedStatement
		purpose types.SigningPurpose
	}{
		{state.HighestSignedVote, types.SigningPurposeVote},
		{state.HighestSignedProposal, types.SigningPurposeProposal},
		{state.HighestSignedTimeout, types.SigningPurposeTimeout},
		{state.HighestSignedNewView, types.SigningPurposeNewView},
	} {
		if err := validateDurableStatement(item.record, item.purpose); err != nil {
			return err
		}
	}
	if err := validateNewViewNotifications(state); err != nil {
		return err
	}
	return nil
}

func statementsMonotone(previous, next *DurableSignedStatement) bool {
	if previous == nil {
		return true
	}
	if next == nil || next.Purpose != previous.Purpose {
		return false
	}
	cmp := next.GetViewID().Cmp(previous.GetViewID())
	if cmp < 0 {
		return false
	}
	if cmp == 0 {
		return bytes.Equal(next.PayloadDigest, previous.PayloadDigest)
	}
	return true
}

func validateConsensusSafetyTransition(previous *ConsensusSafetyState, next ConsensusSafetyState) error {
	if err := validateConsensusSafetyState(next); err != nil {
		return err
	}
	if previous == nil {
		if len(next.CertifiedAnchorDigest) != 0 || !next.HighQC.GetViewID().IsZero() || !next.LockedQC.GetViewID().IsZero() || !next.CommitQC.GetViewID().IsZero() {
			return errors.New("hotstuff: first consensus safety frame is not genesis")
		}
		return nil
	}
	if previous.NodeID != next.NodeID {
		return errors.New("hotstuff: consensus safety journal changed node identity")
	}
	if next.FormatVersion < previous.FormatVersion {
		return errors.New("hotstuff: consensus safety format regressed")
	}
	if previous.Domain.Equal(next.Domain) {
		if len(previous.OriginalHistory) != 0 && !bytes.Equal(previous.OriginalHistory, next.OriginalHistory) {
			return errors.New("hotstuff: original history binding changed")
		}
		if len(previous.OriginalHistory) == 0 && len(next.OriginalHistory) != 0 && !pristineOriginalHistoryDomain(*previous) {
			return errors.New("hotstuff: cannot upgrade an existing safety history")
		}
		if !bytes.Equal(previous.CertifiedAnchorDigest, next.CertifiedAnchorDigest) || previous.CertifiedAnchorHeight != next.CertifiedAnchorHeight {
			return errors.New("hotstuff: consensus safety journal changed the domain anchor")
		}
		if next.HighQC.GetViewID().Cmp(previous.HighQC.GetViewID()) < 0 ||
			next.LockedQC.GetViewID().Cmp(previous.LockedQC.GetViewID()) < 0 ||
			next.CommitQC.GetViewID().Cmp(previous.CommitQC.GetViewID()) < 0 ||
			next.LastCommittedHeight < previous.LastCommittedHeight {
			return errors.New("hotstuff: consensus safety journal regressed")
		}
		if !statementsMonotone(previous.HighestSignedVote, next.HighestSignedVote) ||
			!statementsMonotone(previous.HighestSignedProposal, next.HighestSignedProposal) ||
			!statementsMonotone(previous.HighestSignedTimeout, next.HighestSignedTimeout) ||
			!statementsMonotone(previous.HighestSignedNewView, next.HighestSignedNewView) {
			return errors.New("hotstuff: consensus safety journal regressed a signed statement")
		}
		if err := newViewNotificationsMonotone(previous.NewViewNotifications, next.NewViewNotifications); err != nil {
			return err
		}
		return nil
	}
	if !next.Domain.IsSuccessorOf(previous.Domain) {
		return errors.New("hotstuff: consensus safety journal skipped or forked a signing domain")
	}
	if next.CertifiedAnchorHeight < previous.LastCommittedHeight {
		return errors.New("hotstuff: successor certified anchor regresses the committed prefix")
	}
	if len(next.CertifiedAnchorDigest) != sha256.Size || next.CertifiedAnchorHeight == 0 ||
		!next.HighQC.GetViewID().IsZero() || !next.LockedQC.GetViewID().IsZero() || !next.CommitQC.GetViewID().IsZero() ||
		next.HighestSignedVote != nil || next.HighestSignedProposal != nil || next.HighestSignedTimeout != nil || next.HighestSignedNewView != nil || len(next.NewViewNotifications) != 0 {
		return errors.New("hotstuff: successor safety frame is not an empty certified-domain anchor")
	}
	return nil
}

func equalDirectoryProvenance(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func consensusSafetyStatesEqual(left, right ConsensusSafetyState) bool {
	leftBytes, leftErr := json.Marshal(cloneConsensusSafetyState(left))
	rightBytes, rightErr := json.Marshal(cloneConsensusSafetyState(right))
	return leftErr == nil && rightErr == nil && bytes.Equal(leftBytes, rightBytes)
}

func reserveStatementInState(state ConsensusSafetyState, purpose types.SigningPurpose, view any, payloadDigest []byte) (ConsensusSafetyState, bool, error) {
	vid, ok := types.ToViewID(view)
	if !ok || vid.IsZero() || len(payloadDigest) != sha256.Size {
		return ConsensusSafetyState{}, false, errors.New("hotstuff: durable statement reservation is incomplete")
	}
	next := cloneConsensusSafetyState(state)
	slot, err := statementForPurpose(&next, purpose)
	if err != nil {
		return ConsensusSafetyState{}, false, err
	}
	if current := *slot; current != nil {
		cmp := vid.Cmp(current.GetViewID())
		if cmp < 0 {
			return ConsensusSafetyState{}, false, fmt.Errorf("hotstuff: refusing %s for stale view %s below durable view %s", purpose, vid.String(), current.GetViewID().String())
		}
		if cmp == 0 {
			if bytes.Equal(payloadDigest, current.PayloadDigest) {
				return next, false, nil
			}
			return ConsensusSafetyState{}, false, fmt.Errorf("hotstuff: conflicting %s already reserved for view %s", purpose, vid.String())
		}
	}
	var viewUint uint64
	if u, err := vid.Uint64(); err == nil {
		viewUint = u
	}
	*slot = &DurableSignedStatement{
		Purpose:       purpose,
		View:          viewUint,
		ViewID:        vid,
		PayloadDigest: append([]byte(nil), payloadDigest...),
	}
	return next, true, nil
}

func advanceQCsInState(state ConsensusSafetyState, highQC, lockedQC, commitQC *types.QuorumCertificate, lastCommittedHeight uint64) (ConsensusSafetyState, bool, error) {
	next := cloneConsensusSafetyState(state)
	next.HighQC = highQC.Clone()
	next.LockedQC = lockedQC.Clone()
	next.CommitQC = commitQC.Clone()
	if lastCommittedHeight > next.LastCommittedHeight {
		next.LastCommittedHeight = lastCommittedHeight
	}
	if err := validateConsensusSafetyTransition(&state, next); err != nil {
		return ConsensusSafetyState{}, false, err
	}
	return next, !consensusSafetyStatesEqual(state, next), nil
}

// MemoryConsensusSafetyStore is a deterministic test double.  Production
// certified runtimes use FileConsensusSafetyStore.
type MemoryConsensusSafetyStore struct {
	mu      sync.Mutex
	history []ConsensusSafetyState
}

func NewMemoryConsensusSafetyStore() *MemoryConsensusSafetyStore {
	return &MemoryConsensusSafetyStore{}
}

func (s *MemoryConsensusSafetyStore) latestLocked() *ConsensusSafetyState {
	if len(s.history) == 0 {
		return nil
	}
	copyState := cloneConsensusSafetyState(s.history[len(s.history)-1])
	return &copyState
}

func (s *MemoryConsensusSafetyStore) appendLocked(next ConsensusSafetyState) error {
	var previous *ConsensusSafetyState
	if len(s.history) > 0 {
		copyState := cloneConsensusSafetyState(s.history[len(s.history)-1])
		previous = &copyState
	}
	if err := validateConsensusSafetyTransition(previous, next); err != nil {
		return err
	}
	s.history = append(s.history, cloneConsensusSafetyState(next))
	return nil
}

func (s *MemoryConsensusSafetyStore) Load() (*ConsensusSafetyState, error) {
	if s == nil {
		return nil, errors.New("hotstuff: nil memory consensus safety store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.latestLocked(), nil
}

func (s *MemoryConsensusSafetyStore) LoadDomain(domain types.SigningDomain) (*ConsensusSafetyState, error) {
	if s == nil {
		return nil, errors.New("hotstuff: nil memory consensus safety store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.history) - 1; i >= 0; i-- {
		if s.history[i].Domain.Equal(domain) {
			copyState := cloneConsensusSafetyState(s.history[i])
			return &copyState, nil
		}
	}
	return nil, nil
}

func (s *MemoryConsensusSafetyStore) InitializeGenesis(nodeID uint64, domain types.SigningDomain) (*ConsensusSafetyState, error) {
	if s == nil {
		return nil, errors.New("hotstuff: nil memory consensus safety store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing := s.latestLocked(); existing != nil {
		for i := len(s.history) - 1; i >= 0; i-- {
			if s.history[i].Domain.Equal(domain) {
				copyState := cloneConsensusSafetyState(s.history[i])
				return &copyState, nil
			}
		}
		return nil, errors.New("hotstuff: consensus safety journal has no genesis state for the requested domain")
	}
	next := newGenesisConsensusSafetyState(nodeID, domain)
	if err := s.appendLocked(next); err != nil {
		return nil, err
	}
	copyState := cloneConsensusSafetyState(next)
	return &copyState, nil
}

func (s *MemoryConsensusSafetyStore) ReserveStatement(domain types.SigningDomain, purpose types.SigningPurpose, view any, payloadDigest []byte) error {
	if s == nil {
		return errors.New("hotstuff: nil memory consensus safety store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.latestLocked()
	if current == nil || !current.Domain.Equal(domain) {
		return errors.New("hotstuff: durable signing domain is not the installed safety domain")
	}
	next, changed, err := reserveStatementInState(*current, purpose, view, payloadDigest)
	if err != nil || !changed {
		return err
	}
	return s.appendLocked(next)
}

func (s *MemoryConsensusSafetyStore) AdvanceQCs(domain types.SigningDomain, highQC, lockedQC, commitQC *types.QuorumCertificate, lastCommittedHeight uint64) error {
	if s == nil {
		return errors.New("hotstuff: nil memory consensus safety store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.latestLocked()
	if current == nil || !current.Domain.Equal(domain) {
		return errors.New("hotstuff: QC advance is outside the installed safety domain")
	}
	next, changed, err := advanceQCsInState(*current, highQC, lockedQC, commitQC, lastCommittedHeight)
	if err != nil || !changed {
		return err
	}
	return s.appendLocked(next)
}

func (s *MemoryConsensusSafetyStore) InstallCertifiedDomain(nodeID uint64, domain types.SigningDomain, anchorDigest []byte, anchorHeight uint64) (*ConsensusSafetyState, error) {
	if s == nil {
		return nil, errors.New("hotstuff: nil memory consensus safety store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.history) - 1; i >= 0; i-- {
		if s.history[i].Domain.Equal(domain) {
			if s.history[i].NodeID != nodeID || !bytes.Equal(s.history[i].CertifiedAnchorDigest, anchorDigest) || s.history[i].CertifiedAnchorHeight != anchorHeight {
				return nil, errors.New("hotstuff: recovered safety domain conflicts with the certified anchor")
			}
			copyState := cloneConsensusSafetyState(s.history[i])
			return &copyState, nil
		}
	}
	next := newAnchoredConsensusSafetyState(nodeID, domain, anchorDigest, anchorHeight)
	if previous := s.latestLocked(); previous != nil && previous.FormatVersion > next.FormatVersion {
		next.FormatVersion = previous.FormatVersion
	}
	if err := s.appendLocked(next); err != nil {
		return nil, err
	}
	copyState := cloneConsensusSafetyState(next)
	return &copyState, nil
}

type consensusSafetyFramePayload struct {
	Sequence                   uint64               `json:"sequence"`
	State                      ConsensusSafetyState `json:"state"`
	CreatedDirectoryProvenance []string             `json:"created_directory_provenance,omitempty"`
}

type consensusSafetyFrame struct {
	Sequence                   uint64               `json:"sequence"`
	State                      ConsensusSafetyState `json:"state"`
	CreatedDirectoryProvenance []string             `json:"created_directory_provenance,omitempty"`
	ChecksumHex                string               `json:"checksum_hex"`
}

// FileConsensusSafetyStore is an append-only, checksummed and fsync-complete
// HotStuff safety journal.  A torn final frame is truncated only after every
// complete frame has passed checksum and monotonic-transition validation.
type FileConsensusSafetyStore struct {
	mu       sync.Mutex
	path     string
	loaded   bool
	sequence uint64
	history  []ConsensusSafetyState
	// createdDirectories is the lease-provided provenance for directories
	// created while bootstrapping a missing journal. It is consumed only by
	// the first frame's metadata durability cut.
	createdDirectories []string
	// firstFrameDirectoryProvenance is retained after a first-frame directory
	// sync failure. The frame itself is already file-synced at that point, so a
	// retry must replay the complete lease-observed directory chain rather than
	// treating the now non-empty journal as an ordinary existing object.
	firstFrameDirectoryProvenance []string
	syncDirectory                 func(string) error
}

var errConsensusSafetyUninitialized = errors.New("hotstuff: consensus safety journal is empty")

func NewFileConsensusSafetyStore(path string) (*FileConsensusSafetyStore, error) {
	clean := filepath.Clean(path)
	if path == "" || clean == "." {
		return nil, errors.New("hotstuff: consensus safety journal path is empty")
	}
	return &FileConsensusSafetyStore{path: clean, syncDirectory: durable.SyncDirectory}, nil
}

// withLockedJournal serializes every read-modify-append transaction across
// processes and refreshes the in-memory cache from the durable prefix while
// the OS lock is held.  Refreshing is essential: two independently started
// signers must never reserve conflicting statements from stale caches.
func (s *FileConsensusSafetyStore) withLockedJournal(action func() error) (err error) {
	return s.withLockedJournalMode(true, action)
}

// withLockedJournalMode keeps read-only recovery from publishing a missing
// journal object.  Only write paths may create the object and consume the
// lease's first-frame directory provenance.
func (s *FileConsensusSafetyStore) withLockedJournalMode(create bool, action func() error) (err error) {
	if s == nil {
		return errors.New("hotstuff: nil file consensus safety store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !create {
		// AcquireExistingJournalLease must create the bootstrap sidecar before
		// it can distinguish a missing journal from a concurrent creator.  When
		// the journal's direct parent is absent, that sidecar would publish the
		// entire parent chain during an otherwise read-only operation.  The
		// directory stat is the read's linearization point: a creator that starts
		// later is outside this empty-prefix observation, while an existing
		// parent still takes the normal object-identity lease below.
		parent := filepath.Dir(s.path)
		if _, statErr := os.Stat(parent); errors.Is(statErr, os.ErrNotExist) {
			s.loaded = true
			s.sequence = 0
			s.history = nil
			s.createdDirectories = nil
			s.firstFrameDirectoryProvenance = nil
			return action()
		} else if statErr != nil {
			return fmt.Errorf("hotstuff: stat consensus safety journal directory: %w", statErr)
		}
	}
	lease, err := acquireConsensusJournalLeaseMode(s.path, create)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, lease.Close())
	}()
	// Never trust a cache populated before another process acquired the lock.
	s.loaded = false
	s.sequence = 0
	s.history = nil
	s.createdDirectories = leaseCreatedDirectories(lease)
	if err := s.loadLocked(); err != nil {
		if !lease.created || !errors.Is(err, errConsensusSafetyUninitialized) {
			return err
		}
		// This lease created the journal and still holds both bootstrap and
		// object locks. The caller may now install frame one; another opener of
		// an unexplained empty file does not receive this provenance.
		s.loaded = true
		s.sequence = 0
		s.history = nil
	}
	if s.sequence != 0 {
		if s.sequence == 1 && !equalDirectoryProvenance(s.firstFrameDirectoryProvenance, s.createdDirectories) {
			return errors.New("hotstuff: consensus safety first-frame directory provenance does not match durable lease")
		}
		if s.sequence == 1 && len(s.firstFrameDirectoryProvenance) != 0 {
			if err := durable.SyncCreatedDirectoryChain(s.path, s.firstFrameDirectoryProvenance, s.syncDirectory); err != nil {
				return err
			}
			s.firstFrameDirectoryProvenance = nil
			s.createdDirectories = nil
		} else if err := s.syncExistingDirectoryLocked(); err != nil {
			return err
		}
	}
	return action()
}

func leaseCreatedDirectories(lease durable.JournalLease) []string {
	if marker, ok := lease.(interface{ CreatedDirectories() []string }); ok {
		return marker.CreatedDirectories()
	}
	return nil
}

func (s *FileConsensusSafetyStore) loadLocked() error {
	if s.loaded {
		return nil
	}
	s.firstFrameDirectoryProvenance = nil
	payload, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.loaded = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("hotstuff: read consensus safety journal: %w", err)
	}
	if len(payload) == 0 {
		return errConsensusSafetyUninitialized
	}
	complete := payload
	tornTail := false
	if payload[len(payload)-1] != '\n' {
		lastNewline := bytes.LastIndexByte(payload, '\n')
		if lastNewline < 0 {
			return errors.New("hotstuff: consensus safety journal contains only a torn frame")
		}
		complete = payload[:lastNewline+1]
		tornTail = true
	}
	history := make([]ConsensusSafetyState, 0)
	var previous *ConsensusSafetyState
	var previousSequence uint64
	for lineNumber, line := range bytes.Split(complete, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var frame consensusSafetyFrame
		if err := json.Unmarshal(line, &frame); err != nil {
			return fmt.Errorf("hotstuff: decode consensus safety frame %d: %w", lineNumber+1, err)
		}
		if frame.Sequence == 0 || (previousSequence == 0 && frame.Sequence != 1) || (previousSequence != 0 && frame.Sequence != previousSequence+1) {
			return fmt.Errorf("hotstuff: non-contiguous consensus safety sequence at frame %d", lineNumber+1)
		}
		if frame.Sequence != 1 && len(frame.CreatedDirectoryProvenance) != 0 {
			return fmt.Errorf("hotstuff: consensus safety directory provenance is attached to non-first frame %d", lineNumber+1)
		}
		canonical, err := json.Marshal(consensusSafetyFramePayload{
			Sequence:                   frame.Sequence,
			State:                      frame.State,
			CreatedDirectoryProvenance: append([]string(nil), frame.CreatedDirectoryProvenance...),
		})
		if err != nil {
			return err
		}
		digest := sha256.Sum256(canonical)
		provided, err := hex.DecodeString(frame.ChecksumHex)
		if err != nil {
			return fmt.Errorf("hotstuff: consensus safety frame %d checksum encoding: %w", lineNumber+1, err)
		}
		if !bytes.Equal(provided, digest[:]) &&
			!legacyConsensusSafetyChecksumMatches(line, frame, provided) {
			return fmt.Errorf("hotstuff: consensus safety frame %d checksum mismatch", lineNumber+1)
		}
		if frame.State.FormatVersion == legacyConsensusSafetyFormatVersion {
			if len(frame.State.NewViewNotifications) != 0 {
				return errors.New("hotstuff: legacy safety frame contains new-format notifications")
			}
			// Keep the original format and common reservation on read. The
			// first new notification transaction performs the value upgrade;
			// merely reading must not invalidate an old startup-vector digest.
		}
		if err := validateConsensusSafetyTransition(previous, frame.State); err != nil {
			return fmt.Errorf("hotstuff: invalid consensus safety frame %d: %w", lineNumber+1, err)
		}
		copyState := cloneConsensusSafetyState(frame.State)
		history = append(history, copyState)
		previous = &copyState
		previousSequence = frame.Sequence
		if frame.Sequence == 1 && len(frame.CreatedDirectoryProvenance) != 0 {
			s.firstFrameDirectoryProvenance = append([]string(nil), frame.CreatedDirectoryProvenance...)
		}
	}
	if len(history) == 0 {
		return errors.New("hotstuff: consensus safety journal has no complete frame")
	}
	if tornTail {
		if err := truncateConsensusSafetyJournal(s.path, int64(len(complete))); err != nil {
			return err
		}
	}
	s.history = history
	s.sequence = previousSequence
	s.loaded = true
	return nil
}

func (s *FileConsensusSafetyStore) latestLocked() *ConsensusSafetyState {
	if len(s.history) == 0 {
		return nil
	}
	copyState := cloneConsensusSafetyState(s.history[len(s.history)-1])
	return &copyState
}

func (s *FileConsensusSafetyStore) appendLocked(next ConsensusSafetyState) error {
	var previous *ConsensusSafetyState
	if len(s.history) > 0 {
		copyState := cloneConsensusSafetyState(s.history[len(s.history)-1])
		previous = &copyState
	}
	if err := validateConsensusSafetyTransition(previous, next); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("hotstuff: create consensus safety directory: %w", err)
	}
	sequence := s.sequence + 1
	createdDirectories := append([]string(nil), s.createdDirectories...)
	payload := consensusSafetyFramePayload{
		Sequence:                   sequence,
		State:                      cloneConsensusSafetyState(next),
		CreatedDirectoryProvenance: createdDirectories,
	}
	canonical, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(canonical)
	encoded, err := json.Marshal(consensusSafetyFrame{
		Sequence:                   sequence,
		State:                      payload.State,
		CreatedDirectoryProvenance: createdDirectories,
		ChecksumHex:                hex.EncodeToString(digest[:]),
	})
	if err != nil {
		return err
	}
	file, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("hotstuff: open consensus safety journal: %w", err)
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
			wrapOptionalError("hotstuff: persist consensus safety frame", writeErr),
			wrapOptionalError("hotstuff: close consensus safety journal", closeErr),
		)
	}
	if sequence == 1 {
		if len(s.createdDirectories) != 0 {
			s.firstFrameDirectoryProvenance = append([]string(nil), s.createdDirectories...)
		}
		if err := durable.SyncCreatedDirectoryChain(s.path, s.createdDirectories, s.syncDirectory); err != nil {
			return err
		}
		s.firstFrameDirectoryProvenance = nil
	}
	s.createdDirectories = nil
	s.history = append(s.history, cloneConsensusSafetyState(next))
	s.sequence = sequence
	return nil
}

func (s *FileConsensusSafetyStore) syncExistingDirectoryLocked() error {
	if s == nil || s.path == "" {
		return errors.New("hotstuff: consensus safety journal path is empty")
	}
	syncDirectory := s.syncDirectory
	if syncDirectory == nil {
		syncDirectory = durable.SyncDirectory
	}
	if syncDirectory == nil {
		return errors.New("hotstuff: consensus safety directory sync is unavailable")
	}
	if err := syncDirectory(filepath.Dir(s.path)); err != nil {
		return fmt.Errorf("hotstuff: sync existing consensus safety directory: %w", err)
	}
	return nil
}

func (s *FileConsensusSafetyStore) Load() (state *ConsensusSafetyState, err error) {
	err = s.withLockedJournalMode(false, func() error {
		state = s.latestLocked()
		return nil
	})
	return state, err
}

func (s *FileConsensusSafetyStore) LoadDomain(domain types.SigningDomain) (state *ConsensusSafetyState, err error) {
	err = s.withLockedJournalMode(false, func() error {
		for i := len(s.history) - 1; i >= 0; i-- {
			if s.history[i].Domain.Equal(domain) {
				copyState := cloneConsensusSafetyState(s.history[i])
				state = &copyState
				break
			}
		}
		return nil
	})
	return state, err
}

func (s *FileConsensusSafetyStore) InitializeGenesis(nodeID uint64, domain types.SigningDomain) (state *ConsensusSafetyState, err error) {
	err = s.withLockedJournal(func() error {
		for i := len(s.history) - 1; i >= 0; i-- {
			if s.history[i].Domain.Equal(domain) {
				copyState := cloneConsensusSafetyState(s.history[i])
				state = &copyState
				return nil
			}
		}
		if len(s.history) != 0 {
			return errors.New("hotstuff: consensus safety journal has no genesis state for the requested domain")
		}
		next := newGenesisConsensusSafetyState(nodeID, domain)
		if err := s.appendLocked(next); err != nil {
			return err
		}
		copyState := cloneConsensusSafetyState(next)
		state = &copyState
		return nil
	})
	return state, err
}

func (s *FileConsensusSafetyStore) ReserveStatement(domain types.SigningDomain, purpose types.SigningPurpose, view any, payloadDigest []byte) error {
	return s.withLockedJournalMode(false, func() error {
		current := s.latestLocked()
		if current == nil || !current.Domain.Equal(domain) {
			return errors.New("hotstuff: durable signing domain is not the installed safety domain")
		}
		next, changed, err := reserveStatementInState(*current, purpose, view, payloadDigest)
		if err != nil || !changed {
			return err
		}
		return s.appendLocked(next)
	})
}

func (s *FileConsensusSafetyStore) AdvanceQCs(domain types.SigningDomain, highQC, lockedQC, commitQC *types.QuorumCertificate, lastCommittedHeight uint64) error {
	return s.withLockedJournalMode(false, func() error {
		current := s.latestLocked()
		if current == nil || !current.Domain.Equal(domain) {
			return errors.New("hotstuff: QC advance is outside the installed safety domain")
		}
		next, changed, err := advanceQCsInState(*current, highQC, lockedQC, commitQC, lastCommittedHeight)
		if err != nil || !changed {
			return err
		}
		return s.appendLocked(next)
	})
}

func (s *FileConsensusSafetyStore) InstallCertifiedDomain(nodeID uint64, domain types.SigningDomain, anchorDigest []byte, anchorHeight uint64) (state *ConsensusSafetyState, err error) {
	err = s.withLockedJournal(func() error {
		for i := len(s.history) - 1; i >= 0; i-- {
			if s.history[i].Domain.Equal(domain) {
				if s.history[i].NodeID != nodeID || !bytes.Equal(s.history[i].CertifiedAnchorDigest, anchorDigest) || s.history[i].CertifiedAnchorHeight != anchorHeight {
					return errors.New("hotstuff: recovered safety domain conflicts with the certified anchor")
				}
				copyState := cloneConsensusSafetyState(s.history[i])
				state = &copyState
				return nil
			}
		}
		next := newAnchoredConsensusSafetyState(nodeID, domain, anchorDigest, anchorHeight)
		if previous := s.latestLocked(); previous != nil && previous.FormatVersion > next.FormatVersion {
			next.FormatVersion = previous.FormatVersion
		}
		if err := s.appendLocked(next); err != nil {
			return err
		}
		copyState := cloneConsensusSafetyState(next)
		state = &copyState
		return nil
	})
	return state, err
}

func truncateConsensusSafetyJournal(path string, size int64) error {
	file, err := os.OpenFile(path, os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("hotstuff: open torn consensus safety journal: %w", err)
	}
	operationErr := file.Truncate(size)
	if operationErr == nil {
		operationErr = file.Sync()
	}
	closeErr := file.Close()
	return errors.Join(
		wrapOptionalError("hotstuff: truncate consensus safety journal", operationErr),
		wrapOptionalError("hotstuff: close truncated consensus safety journal", closeErr),
	)
}

func syncConsensusSafetyDirectory(path string) error {
	if err := durable.SyncDirectory(path); err != nil {
		return fmt.Errorf("hotstuff: sync consensus safety directory: %w", err)
	}
	return nil
}
