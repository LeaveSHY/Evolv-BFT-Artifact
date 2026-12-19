// Package gbc implements the Global Beacon Chain metadata log and attestation protocol.
package gbc

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"evolvbft/evolvbft/types"
)

const committedPrefixDigestProtocol = "evolvbft-gbc-committed-prefix-v1"

// Log is the Global Beacon Chain append-only log recording cross-instance metadata
// among the m instance primaries (Section III-C of the paper).
//
// It records five categories of verifiable metadata:
//
//	(i)   Aggregated quorum certificates (EntryQC)
//	(ii)  Membership-change transactions (EntryMembership)
//	(iii) Epoch-anchored checkpoints (EntryCheckpoint)
//	(iv)  MARL policy updates (EntryPolicyUpdate)
//	(v)   Cross-instance trust reports (EntryTrust) — Limitation (i) defense
//
// Properties:
//
//	G1: Append-only integrity (enforced by contiguous height check)
//	G2: Honest-primary agreement on common prefix (single-writer per height)
//	G3: Bounded retrieval delay (caller responsibility after GST)
//	G4: configured committee-quorum QC verifiability on every entry
//	    (2f+1 only for the minimum n=3f+1 committee; explicit committees use n-f)
//
// Thread-safe for concurrent Publish/Retrieve/Attest calls.
type Log struct {
	mu               sync.RWMutex
	entries          map[uint64]Entry
	latestByType     map[EntryType]Entry
	nextHeight       uint64
	numMembers       int // independent GBC committee size (m_GBC)
	quorum           int // explicit committee quorum; legacy logs derive it from numMembers
	quorumExplicit   bool
	members          map[uint64]struct{}
	verifier         AttestationVerifier
	committeeBound   bool
	committeeVersion uint64
	committeeLane    uint64
	committeeHistory map[uint64]logCommitteeBinding
	prefixDigests    map[uint64][32]byte
	// backing is non-nil only for the read-only live view returned by
	// Node.Log.  Keeping the view as a delegate instead of copying Log avoids
	// copying the mutex and keeps readers connected to the current log image
	// after a synchronized batch is adopted.
	backing  *Log
	readOnly bool
}

var errReadOnlyLog = errors.New("gbc: log view is read-only")

func (l *Log) liveLog() *Log {
	if l == nil {
		return nil
	}
	for l.backing != nil {
		l = l.backing
	}
	return l
}

func (l *Log) writableLog() (*Log, error) {
	if l == nil {
		return nil, errors.New("gbc: nil log")
	}
	if l.readOnly {
		return nil, errReadOnlyLog
	}
	return l.liveLog(), nil
}

type logCommitteeBinding struct {
	numMembers int
	quorum     int
	members    map[uint64]struct{}
	verifier   AttestationVerifier
	lane       uint64
}

// AttestationVerifier verifies one signer over an entry digest and its explicit
// prepare/commit phase. The phase is part of the cryptographic purpose in the
// certified key-lifecycle path.
type AttestationVerifier func(signerID uint64, phase AttestationPhase, digest [32]byte, sig []byte) bool

// NewLog constructs an empty GBC log. The first valid publish is at height 1;
// an authority-bearing runtime must install an explicit m_GBC committee.
func NewLog() *Log {
	return NewLogWithMembers(0)
}

// NewLogWithMembers constructs a GBC log with a known member count for quorum checks.
func NewLogWithMembers(numMembers int) *Log {
	emptyPrefix := sha256.Sum256([]byte(committedPrefixDigestProtocol))
	return &Log{
		entries:       make(map[uint64]Entry),
		latestByType:  make(map[EntryType]Entry),
		nextHeight:    1,
		numMembers:    numMembers,
		quorum:        QuorumSize(numMembers),
		prefixDigests: map[uint64][32]byte{0: emptyPrefix},
	}
}

// NewLogWithCommittee constructs a log whose quorum attestations must come
// from the supplied identity-bearing committee.  A nil/empty member list
// preserves the legacy count-only mode used by isolated compatibility tests.
func NewLogWithCommittee(numMembers int, memberIDs []uint64) *Log {
	l := NewLogWithMembers(numMembers)
	l.SetMembers(memberIDs)
	return l
}

// NewLogWithCommitteeConfig constructs a GBC log with the committee's
// identity-bound n-f quorum. It is the only constructor used by the certified
// runtime path; count-only constructors remain for legacy orderer tests.
func NewLogWithCommitteeConfig(committee GBCCommitteeConfig) *Log {
	l := NewLogWithMembers(len(committee.MemberIDs))
	l.SetMembers(committee.MemberIDs)
	l.SetQuorum(committee.Quorum)
	l.committeeBound = true
	l.committeeVersion = committee.Version
	l.committeeLane = GBCLane
	l.committeeHistory = map[uint64]logCommitteeBinding{
		committee.Version: {
			numMembers: len(committee.MemberIDs),
			quorum:     committee.Quorum,
			members:    memberSet(committee.MemberIDs),
			lane:       GBCLane,
		},
	}
	return l
}

// SetNumMembers updates the GBC member count (e.g., after a primary rotation).
func (l *Log) SetNumMembers(n int) {
	if l == nil || l.readOnly {
		return
	}
	l = l.liveLog()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.numMembers = n
	if !l.quorumExplicit {
		l.quorum = QuorumSize(n)
	}
	l.updateCurrentBindingLocked()
}

// SetQuorum installs an explicit committee quorum. A zero quorum is rejected
// because it would make an uncertified entry appear committed.
func (l *Log) SetQuorum(quorum int) {
	if l == nil || l.readOnly {
		return
	}
	l = l.liveLog()
	l.mu.Lock()
	defer l.mu.Unlock()
	if quorum > 0 && quorum <= l.numMembers {
		l.quorum = quorum
		l.quorumExplicit = true
	}
	l.updateCurrentBindingLocked()
}

// Quorum returns the quorum currently enforced by this log.
func (l *Log) Quorum() int {
	l = l.liveLog()
	if l == nil {
		return 0
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.quorum
}

// CertifiedFaultBound returns the fault bound carried by the installed GBC
// committee certificate.  The second result is false for legacy/count-only
// logs: callers must not turn a member count into authority-bearing safety
// input on a production path.
func (l *Log) CertifiedFaultBound() (int, bool) {
	l = l.liveLog()
	if l == nil {
		return 0, false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if !l.committeeBound || l.numMembers <= 0 || l.quorum <= 0 {
		return 0, false
	}
	faults := l.numMembers - l.quorum
	if faults < 0 || l.numMembers < 3*faults+1 {
		return 0, false
	}
	return faults, true
}

// SetMembers binds attestation provenance to the current committee identities.
func (l *Log) SetMembers(memberIDs []uint64) {
	if l == nil || l.readOnly {
		return
	}
	l = l.liveLog()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(memberIDs) == 0 {
		l.members = nil
		return
	}
	l.members = make(map[uint64]struct{}, len(memberIDs))
	for _, id := range memberIDs {
		l.members[id] = struct{}{}
	}
	l.updateCurrentBindingLocked()
}

// SetVerifier installs the signature verifier used by Publish, Attest, and
// VerifyEntry. A nil verifier preserves append-only behavior for legacy tests.
func (l *Log) SetVerifier(verifier AttestationVerifier) {
	if l == nil || l.readOnly {
		return
	}
	l = l.liveLog()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.verifier = verifier
	l.updateCurrentBindingLocked()
}

// InstallCommitteeConfig advances the verifier used for new entries while
// retaining prior committee bindings for historical prefix verification.
func (l *Log) InstallCommitteeConfig(committee GBCCommitteeConfig, verifier AttestationVerifier) error {
	if l == nil {
		return errors.New("gbc: nil log")
	}
	if l.readOnly {
		return errReadOnlyLog
	}
	l = l.liveLog()
	if err := committee.Validate(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.committeeBound {
		return errors.New("gbc: cannot rotate a legacy count-only log")
	}
	if committee.Version != l.committeeVersion+1 {
		return fmt.Errorf("gbc: committee version %d does not follow installed version %d", committee.Version, l.committeeVersion)
	}
	if _, exists := l.committeeHistory[committee.Version]; exists {
		return fmt.Errorf("gbc: committee version %d already exists", committee.Version)
	}
	binding := logCommitteeBinding{
		numMembers: len(committee.MemberIDs),
		quorum:     committee.Quorum,
		members:    memberSet(committee.MemberIDs),
		verifier:   verifier,
		lane:       GBCLane,
	}
	l.committeeHistory[committee.Version] = binding
	l.committeeVersion = committee.Version
	l.committeeLane = GBCLane
	l.numMembers = binding.numMembers
	l.quorum = binding.quorum
	l.quorumExplicit = true
	l.members = cloneMemberSet(binding.members)
	l.verifier = verifier
	return nil
}

func (l *Log) updateCurrentBindingLocked() {
	if !l.committeeBound || l.committeeHistory == nil {
		return
	}
	binding, ok := l.committeeHistory[l.committeeVersion]
	if !ok {
		return
	}
	binding.numMembers = l.numMembers
	binding.quorum = l.quorum
	binding.members = cloneMemberSet(l.members)
	binding.verifier = l.verifier
	binding.lane = l.committeeLane
	l.committeeHistory[l.committeeVersion] = binding
}

// NumMembers returns the current GBC member count.
func (l *Log) NumMembers() int {
	l = l.liveLog()
	if l == nil {
		return 0
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.numMembers
}

// Publish appends an entry if the height is contiguous (G1: append-only).
func (l *Log) Publish(entry Entry) error {
	mutable, err := l.writableLog()
	if err != nil {
		return err
	}
	l = mutable
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.publishLocked(entry, false)
}

// PublishCommitted appends only a quorum-certified entry. Distributed Node
// paths use this API so an uncommitted proposal can never advance the durable
// GBC prefix or become visible to activation/synchronization readers.
func (l *Log) PublishCommitted(entry Entry) error {
	mutable, err := l.writableLog()
	if err != nil {
		return err
	}
	l = mutable
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.publishLocked(entry, true)
}

// appendHistoricalCommittedBatch appends a fully certified prefix batch using
// a predecessor committee binding.  It is intentionally private: historical
// publication is a recovery operation for an already correlated SyncResponse,
// not a general way to bypass the currently installed committee for live
// committed messages.
//
// The complete batch is verified before any log map is changed.  The caller
// stages a private log image and publishes that image only after durable state
// has accepted the same complete prefix.
func (l *Log) appendHistoricalCommittedBatch(version, prefixHeight uint64, prefixDigest []byte, entries []Entry) error {
	if l == nil {
		return errors.New("gbc: nil log")
	}
	if len(entries) == 0 {
		return errors.New("gbc: historical sync batch is empty")
	}
	if len(prefixDigest) != sha256.Size {
		return fmt.Errorf("gbc: historical sync prefix digest has size %d", len(prefixDigest))
	}
	if prefixHeight == ^uint64(0) {
		return errors.New("gbc: historical sync prefix height overflows")
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.committeeBound {
		return errors.New("gbc: historical sync requires an identity-bound committee")
	}
	if version >= l.committeeVersion {
		return fmt.Errorf("gbc: historical sync committee %d is not older than installed committee %d", version, l.committeeVersion)
	}
	if prefixHeight+1 != l.nextHeight {
		return fmt.Errorf("gbc: historical sync prefix height %d does not precede next height %d", prefixHeight, l.nextHeight)
	}
	knownPrefix, ok := l.prefixDigests[prefixHeight]
	if !ok || !bytes.Equal(knownPrefix[:], prefixDigest) {
		return errors.New("gbc: historical sync prefix digest does not match the local committed prefix")
	}
	// The log-level entry point must enforce the domain-transition boundary as
	// well as the Node sync-response validator.  Otherwise a caller that reaches
	// this private recovery path with a contiguous prefix can append predecessor
	// data after a successor-domain entry and create a mixed-domain log.  A
	// pending/durable hand-off may authorize predecessor catch-up, but it never
	// authorizes appending behind an already published successor entry.
	for _, existing := range l.entries {
		if existing.Type == EntryCommitteeRotation || existing.CommitteeVersion == l.committeeVersion {
			return errors.New("gbc: historical sync cannot append predecessor data after an installed successor-domain entry")
		}
	}
	binding, ok := l.committeeHistory[version]
	if !ok {
		return fmt.Errorf("gbc: unknown historical committee version %d", version)
	}
	if binding.numMembers <= 0 || binding.quorum <= 0 || len(binding.members) == 0 || binding.verifier == nil {
		return fmt.Errorf("gbc: historical committee %d has incomplete verification binding", version)
	}

	// Preflight every entry into private values.  No live map is touched until
	// all heights, committee bindings, rotation exclusions, and certificates
	// have passed.
	prepared := make([]Entry, len(entries))
	preparedPrefixes := make([][32]byte, len(entries))
	previousPrefix := knownPrefix
	expectedHeight := l.nextHeight
	for index, entry := range entries {
		if expectedHeight == ^uint64(0) {
			return errors.New("gbc: historical sync height overflows")
		}
		if entry.Height != expectedHeight {
			return fmt.Errorf("gbc: historical sync expected height %d, got %d", expectedHeight, entry.Height)
		}
		if entry.CommitteeVersion != version {
			return fmt.Errorf("gbc: historical sync entry at height %d names committee %d, want %d", entry.Height, entry.CommitteeVersion, version)
		}
		if entry.Lane != binding.lane {
			return fmt.Errorf("gbc: historical sync entry at height %d has lane %d, want %d", entry.Height, entry.Lane, binding.lane)
		}
		if entry.Type == EntryCommitteeRotation {
			return fmt.Errorf("gbc: historical sync cannot append committee rotation at height %d", entry.Height)
		}
		if err := verifyEntryWith(binding.numMembers, binding.quorum, binding.members, binding.verifier, entry, true, true); err != nil {
			return fmt.Errorf("gbc: verify historical sync entry at height %d: %w", entry.Height, err)
		}
		prepared[index] = cloneEntry(entry)
		previousPrefix = extendCommittedPrefixDigest(previousPrefix, prepared[index])
		preparedPrefixes[index] = previousPrefix
		if expectedHeight == ^uint64(0) && index+1 < len(entries) {
			return errors.New("gbc: historical sync height overflows")
		}
		expectedHeight++
	}

	for index, entry := range prepared {
		l.entries[entry.Height] = entry
		l.latestByType[entry.Type] = entry
		l.prefixDigests[entry.Height] = preparedPrefixes[index]
	}
	l.nextHeight = expectedHeight
	return nil
}

// appendHistoricalCommittedRotation appends the exact predecessor-certified
// rotation boundary for a durable pending hand-off.  It is deliberately
// separate from PublishCommitted: the installed successor remains the live
// committee, while this one entry must be verified against the retained old
// committee binding.  Node validates the pending selector and successor
// committee before calling this package-private operation.
func (l *Log) appendHistoricalCommittedRotation(version uint64, entry Entry) error {
	if l == nil {
		return errors.New("gbc: nil log")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.committeeBound {
		return errors.New("gbc: historical rotation requires an identity-bound committee")
	}
	if version >= l.committeeVersion {
		return fmt.Errorf("gbc: historical rotation committee %d is not older than installed committee %d", version, l.committeeVersion)
	}
	if entry.Type != EntryCommitteeRotation {
		return errors.New("gbc: historical rotation boundary is not a committee rotation")
	}
	if entry.Height != l.nextHeight {
		return fmt.Errorf("gbc: historical rotation expected height %d, got %d", l.nextHeight, entry.Height)
	}
	if entry.Height == ^uint64(0) {
		return errors.New("gbc: historical rotation height overflows")
	}
	if entry.CommitteeVersion != version {
		return fmt.Errorf("gbc: historical rotation entry names committee %d, want %d", entry.CommitteeVersion, version)
	}
	binding, ok := l.committeeHistory[version]
	if !ok || binding.numMembers <= 0 || binding.quorum <= 0 || len(binding.members) == 0 || binding.verifier == nil {
		return fmt.Errorf("gbc: historical rotation committee %d has incomplete verification binding", version)
	}
	if entry.Lane != binding.lane {
		return fmt.Errorf("gbc: historical rotation entry lane %d is not the predecessor lane", entry.Lane)
	}
	if err := verifyEntryWith(binding.numMembers, binding.quorum, binding.members, binding.verifier, entry, true, true); err != nil {
		return fmt.Errorf("gbc: verify historical rotation at height %d: %w", entry.Height, err)
	}
	previousPrefix, ok := l.prefixDigests[entry.Height-1]
	if !ok {
		return fmt.Errorf("gbc: missing committed prefix digest at height %d", entry.Height-1)
	}
	stored := cloneEntry(entry)
	l.entries[stored.Height] = stored
	l.latestByType[stored.Type] = stored
	l.prefixDigests[stored.Height] = extendCommittedPrefixDigest(previousPrefix, stored)
	l.nextHeight++
	return nil
}

// adoptFrom replaces the private mutable state of a log while preserving the
// receiver pointer returned by Node.Log.  It is used only after a staged
// historical batch has reached its durability point.
func (l *Log) adoptFrom(other *Log) error {
	if l == nil || other == nil {
		return errors.New("gbc: cannot adopt a nil log image")
	}
	if l == other {
		return nil
	}
	other.mu.RLock()
	defer other.mu.RUnlock()
	l.mu.Lock()
	defer l.mu.Unlock()

	l.entries = make(map[uint64]Entry, len(other.entries))
	for height, entry := range other.entries {
		l.entries[height] = cloneEntry(entry)
	}
	l.latestByType = make(map[EntryType]Entry, len(other.latestByType))
	for entryType, entry := range other.latestByType {
		l.latestByType[entryType] = cloneEntry(entry)
	}
	l.nextHeight = other.nextHeight
	l.numMembers = other.numMembers
	l.quorum = other.quorum
	l.quorumExplicit = other.quorumExplicit
	l.members = cloneMemberSet(other.members)
	l.verifier = other.verifier
	l.committeeBound = other.committeeBound
	l.committeeVersion = other.committeeVersion
	l.committeeLane = other.committeeLane
	l.committeeHistory = make(map[uint64]logCommitteeBinding, len(other.committeeHistory))
	for version, binding := range other.committeeHistory {
		binding.members = cloneMemberSet(binding.members)
		l.committeeHistory[version] = binding
	}
	l.prefixDigests = make(map[uint64][32]byte, len(other.prefixDigests))
	for height, digest := range other.prefixDigests {
		l.prefixDigests[height] = digest
	}
	return nil
}

func (l *Log) publishLocked(entry Entry, requireQuorum bool) error {
	if entry.Height != l.nextHeight {
		return fmt.Errorf("gbc: expected height %d, got %d (G1 violation)", l.nextHeight, entry.Height)
	}
	binding, err := l.entryBindingLocked(entry, true)
	if err != nil {
		return err
	}
	if err := verifyEntryWith(binding.numMembers, binding.quorum, binding.members, binding.verifier, entry, requireQuorum, requireQuorum && l.committeeBound); err != nil {
		return err
	}
	previousPrefix, ok := l.prefixDigests[entry.Height-1]
	if !ok {
		return fmt.Errorf("gbc: missing committed prefix digest at height %d", entry.Height-1)
	}

	stored := Entry{
		Height:             entry.Height,
		View:               entry.View,
		DeploymentVersion:  entry.DeploymentVersion,
		Epoch:              entry.Epoch,
		Type:               entry.Type,
		Payload:            append([]byte(nil), entry.Payload...),
		Attestations:       copyAttestations(entry.Attestations),
		CommitAttestations: copyAttestations(entry.CommitAttestations),
		CommitteeVersion:   entry.CommitteeVersion,
		Lane:               entry.Lane,
	}
	nextPrefix := extendCommittedPrefixDigest(previousPrefix, stored)
	l.entries[stored.Height] = stored
	l.latestByType[stored.Type] = stored
	l.prefixDigests[stored.Height] = nextPrefix
	l.nextHeight++
	return nil
}

// Attest adds an attestation to an existing entry at the given height.
// Returns true if the entry now has a quorum (G4).
func (l *Log) Attest(height uint64, att Attestation) (bool, error) {
	mutable, err := l.writableLog()
	if err != nil {
		return false, err
	}
	l = mutable
	l.mu.Lock()
	defer l.mu.Unlock()

	entry, ok := l.entries[height]
	if !ok {
		return false, fmt.Errorf("gbc: no entry at height %d", height)
	}
	binding, err := l.entryBindingLocked(entry, false)
	if err != nil {
		return false, err
	}
	if len(att.Signature) == 0 {
		return false, fmt.Errorf("gbc: empty signature from signer %d", att.SignerID)
	}
	if len(binding.members) > 0 {
		if _, ok := binding.members[att.SignerID]; !ok {
			return false, fmt.Errorf("gbc: signer %d is not a committee member", att.SignerID)
		}
	}
	phase := att.Phase
	if phase == AttestationLegacy {
		phase = AttestationPrepare
		att.Phase = phase
	}
	if phase != AttestationPrepare && phase != AttestationCommit {
		return false, fmt.Errorf("gbc: unsupported attestation phase %d", phase)
	}
	if err := verifyAttestation(binding.verifier, entry, att, phase); err != nil {
		return false, err
	}

	// Deduplicate: one attestation per signer
	target := &entry.Attestations
	if phase == AttestationCommit {
		target = &entry.CommitAttestations
	}
	for _, existing := range *target {
		if existing.SignerID == att.SignerID {
			// Already attested by this signer
			hasQ := entry.HasQuorumRequired(binding.quorum) && (!l.committeeBound || entry.HasCommitQuorumRequired(binding.quorum))
			return hasQ, nil
		}
	}

	*target = append(*target, Attestation{SignerID: att.SignerID, Phase: phase, Signature: append([]byte(nil), att.Signature...)})
	l.entries[height] = entry
	l.latestByType[entry.Type] = entry

	hasQuorum := entry.HasQuorumRequired(binding.quorum) && (!l.committeeBound || entry.HasCommitQuorumRequired(binding.quorum))
	return hasQuorum, nil
}

// VerifyEntry checks that all attestations on entry are valid and, when
// requireQuorum is true, that they form the G4 quorum certificate.
func (l *Log) VerifyEntry(entry Entry, requireQuorum bool) error {
	l = l.liveLog()
	if l == nil {
		return errors.New("gbc: nil log")
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	binding, err := l.entryBindingLocked(entry, false)
	if err != nil {
		return err
	}
	return verifyEntryWith(binding.numMembers, binding.quorum, binding.members, binding.verifier, entry, requireQuorum, requireQuorum && l.committeeBound)
}

// VerifyPreparedEntry validates the view-bound prepare certificate used as
// lock evidence during a GBC view change.  It deliberately does not accept a
// prepare quorum as a committed log record.
func (l *Log) VerifyPreparedEntry(entry Entry) error {
	l = l.liveLog()
	if l == nil {
		return errors.New("gbc: nil log")
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	binding, err := l.entryBindingLocked(entry, false)
	if err != nil {
		return err
	}
	return verifyEntryWith(binding.numMembers, binding.quorum, binding.members, binding.verifier, entry, true, false)
}

// CommitCertificate returns the identity-bearing certificate for a committed
// metadata entry.  Callers must supply the data-plane successor ConfigID
// explicitly; the GBC committee version and the target configuration version
// are intentionally different namespaces.
func (l *Log) CommitCertificate(height, targetConfigID uint64) (GBCCommitCertificate, error) {
	l = l.liveLog()
	if l == nil {
		return GBCCommitCertificate{}, errors.New("gbc: nil log")
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	entry, ok := l.entries[height]
	if !ok {
		return GBCCommitCertificate{}, fmt.Errorf("gbc: no entry at height %d", height)
	}
	binding, err := l.entryBindingLocked(entry, false)
	if err != nil {
		return GBCCommitCertificate{}, err
	}
	if err := verifyEntryWith(binding.numMembers, binding.quorum, binding.members, binding.verifier, entry, true, l.committeeBound); err != nil {
		return GBCCommitCertificate{}, err
	}
	digest := digestForEntry(entry)
	payloadDigest := sha256.Sum256(entry.Payload)
	certificateAttestations := entry.Attestations
	if l.committeeBound {
		digest = commitDigestForEntry(entry)
		certificateAttestations = entry.CommitAttestations
	}
	signers := make([]uint64, 0, len(certificateAttestations))
	signatures := make(map[uint64][]byte, len(certificateAttestations))
	for _, att := range certificateAttestations {
		signers = append(signers, att.SignerID)
		signatures[att.SignerID] = append([]byte(nil), att.Signature...)
	}
	return GBCCommitCertificate{
		DeploymentVersion: entry.DeploymentVersion,
		Epoch:             entry.Epoch,
		CommitteeVersion:  entry.CommitteeVersion,
		MetadataHeight:    entry.Height,
		MetadataView:      entry.View,
		EntryType:         string(entry.Type),
		Payload:           append([]byte(nil), entry.Payload...),
		ConfigID:          targetConfigID,
		Lane:              entry.Lane,
		Digest:            append([]byte(nil), digest[:]...),
		PayloadDigest:     append([]byte(nil), payloadDigest[:]...),
		Signers:           signers,
		Signatures:        signatures,
		Quorum:            binding.quorum,
	}, nil
}

func (l *Log) validateEntryBinding(entry Entry) error {
	_, err := l.entryBindingLocked(entry, false)
	return err
}

func (l *Log) entryBindingLocked(entry Entry, requireCurrent bool) (logCommitteeBinding, error) {
	if !l.committeeBound {
		return logCommitteeBinding{
			numMembers: l.numMembers,
			quorum:     l.quorum,
			members:    l.members,
			verifier:   l.verifier,
		}, nil
	}
	if requireCurrent && entry.CommitteeVersion != l.committeeVersion {
		return logCommitteeBinding{}, fmt.Errorf("gbc: entry committee version %d does not match installed version %d", entry.CommitteeVersion, l.committeeVersion)
	}
	binding, ok := l.committeeHistory[entry.CommitteeVersion]
	if !ok {
		return logCommitteeBinding{}, fmt.Errorf("gbc: unknown committee version %d", entry.CommitteeVersion)
	}
	if entry.Lane != binding.lane {
		return logCommitteeBinding{}, fmt.Errorf("gbc: entry lane %d is not the GBC lane for committee %d", entry.Lane, entry.CommitteeVersion)
	}
	return binding, nil
}

func verifyEntryWith(numMembers, quorum int, members map[uint64]struct{}, verifier AttestationVerifier, entry Entry, requirePrepareQuorum bool, requireCommitQuorum bool) error {
	seen, err := verifyAttestationSet(members, verifier, entry, entry.Attestations, AttestationPrepare)
	if err != nil {
		return err
	}
	if requirePrepareQuorum && !entry.HasQuorumRequired(quorum) {
		return fmt.Errorf("gbc: entry height %d has %d prepare attestations, quorum requires %d", entry.Height, len(seen), quorum)
	}
	commitSeen, err := verifyAttestationSet(members, verifier, entry, entry.CommitAttestations, AttestationCommit)
	if err != nil {
		return err
	}
	if requireCommitQuorum && !entry.HasCommitQuorumRequired(quorum) {
		return fmt.Errorf("gbc: entry height %d has %d commit attestations, quorum requires %d", entry.Height, len(commitSeen), quorum)
	}
	return nil
}

func verifyAttestationSet(members map[uint64]struct{}, verifier AttestationVerifier, entry Entry, attestations []Attestation, expectedPhase AttestationPhase) (map[uint64]struct{}, error) {
	seen := make(map[uint64]struct{}, len(attestations))
	for _, att := range attestations {
		if _, exists := seen[att.SignerID]; exists {
			return nil, fmt.Errorf("gbc: duplicate %s attestation from signer %d", attestationPhaseName(expectedPhase), att.SignerID)
		}
		if len(members) > 0 {
			if _, ok := members[att.SignerID]; !ok {
				return nil, fmt.Errorf("gbc: signer %d is not a committee member", att.SignerID)
			}
		}
		seen[att.SignerID] = struct{}{}
		if err := verifyAttestation(verifier, entry, att, expectedPhase); err != nil {
			return nil, err
		}
	}
	return seen, nil
}

func verifyAttestation(verifier AttestationVerifier, entry Entry, att Attestation, expectedPhase AttestationPhase) error {
	if len(att.Signature) == 0 {
		return fmt.Errorf("gbc: empty signature from signer %d", att.SignerID)
	}
	phase := att.Phase
	if phase == AttestationLegacy {
		phase = AttestationPrepare
	}
	if phase != expectedPhase {
		return fmt.Errorf("gbc: signer %d supplied %s attestation where %s was required", att.SignerID, attestationPhaseName(phase), attestationPhaseName(expectedPhase))
	}
	if verifier == nil {
		return nil
	}
	digest := digestForEntry(entry)
	if expectedPhase == AttestationCommit {
		digest = commitDigestForEntry(entry)
	}
	if !verifier(att.SignerID, expectedPhase, digest, att.Signature) {
		return fmt.Errorf("gbc: invalid %s signature from signer %d at height %d view %d", attestationPhaseName(expectedPhase), att.SignerID, entry.Height, entry.View)
	}
	return nil
}

func attestationPhaseName(phase AttestationPhase) string {
	switch phase {
	case AttestationPrepare, AttestationLegacy:
		return "prepare"
	case AttestationCommit:
		return "commit"
	default:
		return fmt.Sprintf("phase-%d", phase)
	}
}

// Retrieve returns the entry at the requested height.
func (l *Log) Retrieve(height uint64) (Entry, bool) {
	l = l.liveLog()
	if l == nil {
		return Entry{}, false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()

	entry, ok := l.entries[height]
	if !ok {
		return Entry{}, false
	}
	return cloneEntry(entry), true
}

// LatestByType returns the latest entry for a given type.
func (l *Log) LatestByType(entryType EntryType) (Entry, bool) {
	l = l.liveLog()
	if l == nil {
		return Entry{}, false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()

	entry, ok := l.latestByType[entryType]
	if !ok {
		return Entry{}, false
	}
	return cloneEntry(entry), true
}

// Height returns the next expected height (current log length + 1).
func (l *Log) Height() uint64 {
	l = l.liveLog()
	if l == nil {
		return 0
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.nextHeight
}

// Entries returns a deep copy of the current append-only prefix in height
// order. A certified runtime log contains committed entries only.
func (l *Log) Entries() []Entry {
	l = l.liveLog()
	if l == nil {
		return nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.nextHeight <= 1 {
		return nil
	}
	entries := make([]Entry, 0, l.nextHeight-1)
	for height := uint64(1); height < l.nextHeight; height++ {
		entry, ok := l.entries[height]
		if !ok {
			continue
		}
		entries = append(entries, cloneEntry(entry))
	}
	return entries
}

// CommittedPrefixDigest returns the height and canonical digest of a contiguous
// committed GBC prefix.  The empty prefix has height zero and a domain-separated
// non-zero digest.  Each extension commits to the previous digest, the exact
// height, and the domain-/phase-bound commit digest of the next entry; signer
// wire order is deliberately excluded from the logical state root.
func CommittedPrefixDigest(entries []Entry) (uint64, [32]byte, error) {
	prefix := sha256.Sum256([]byte(committedPrefixDigestProtocol))
	for index, entry := range entries {
		expectedHeight := uint64(index + 1)
		if entry.Height != expectedHeight {
			return 0, [32]byte{}, fmt.Errorf("gbc: committed prefix is non-contiguous at index %d height %d", index, entry.Height)
		}
		if entry.DeploymentVersion != 0 {
			domain := types.SigningDomain{
				DeploymentVersion: entry.DeploymentVersion,
				ConfigID:          entry.CommitteeVersion,
				Epoch:             entry.Epoch,
				Lane:              entry.Lane,
			}
			if err := domain.Validate(); err != nil {
				return 0, [32]byte{}, fmt.Errorf("gbc: committed prefix entry %d has an invalid signing domain: %w", entry.Height, err)
			}
		}
		prefix = extendCommittedPrefixDigest(prefix, entry)
	}
	return uint64(len(entries)), prefix, nil
}

func extendCommittedPrefixDigest(previous [32]byte, entry Entry) [32]byte {
	commitDigest := commitDigestForEntry(entry)
	h := sha256.New()
	h.Write([]byte(committedPrefixDigestProtocol))
	h.Write(previous[:])
	var heightBytes [8]byte
	binary.BigEndian.PutUint64(heightBytes[:], entry.Height)
	h.Write(heightBytes[:])
	h.Write(commitDigest[:])
	var next [32]byte
	copy(next[:], h.Sum(nil))
	return next
}

// PrefixDigest returns the cached canonical digest for an exact committed
// height. The O(1) lookup prevents a Byzantine sync requester from forcing a
// full-prefix rehash for every authenticated request.
func (l *Log) PrefixDigest(height uint64) ([32]byte, bool) {
	l = l.liveLog()
	if l == nil {
		return [32]byte{}, false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	digest, ok := l.prefixDigests[height]
	return digest, ok
}

// CommittedPrefix returns the canonical state root of this node's currently
// installed committed metadata prefix.
func (l *Log) CommittedPrefix() (uint64, [32]byte, error) {
	l = l.liveLog()
	if l == nil {
		return 0, [32]byte{}, errors.New("gbc: nil log")
	}
	return CommittedPrefixDigest(l.Entries())
}

// EntryDigest computes the canonical view-zero digest of an entry for legacy
// callers. Certified runtime nodes use EntryDigestBoundView.
func EntryDigest(height uint64, entryType EntryType, payload []byte) [32]byte {
	return EntryDigestBoundView(height, 0, entryType, payload, 0, 0)
}

// EntryDigestBound extends the legacy digest with the independent committee
// version and reserved GBC lane, preventing cross-configuration replay.
func EntryDigestBound(height uint64, entryType EntryType, payload []byte, committeeVersion uint64, lane uint64) [32]byte {
	return EntryDigestBoundView(height, 0, entryType, payload, committeeVersion, lane)
}

// EntryDigestBoundView binds a prepare vote to one height, view, committee,
// lane, type, and payload. A vote from an abandoned view is therefore not
// reusable in its successor.
func EntryDigestBoundView(height uint64, view uint64, entryType EntryType, payload []byte, committeeVersion uint64, lane uint64) [32]byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], height)
	payloadHash := sha256.Sum256(payload)

	h := sha256.New()
	h.Write([]byte("evolvbft-gbc-prepare-v2"))
	h.Write(buf[:])
	binary.BigEndian.PutUint64(buf[:], view)
	h.Write(buf[:])
	h.Write([]byte(entryType))
	h.Write(payloadHash[:])
	if committeeVersion != 0 || lane != 0 {
		binary.BigEndian.PutUint64(buf[:], committeeVersion)
		h.Write(buf[:])
		binary.BigEndian.PutUint64(buf[:], lane)
		h.Write(buf[:])
	}

	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

// EntryDigestForDomain is the production GBC digest. It binds the entry to the
// complete deployment/configuration/epoch/lane signing domain before any
// prepare or commit signature is produced.
func EntryDigestForDomain(height uint64, view uint64, entryType EntryType, payload []byte, domain types.SigningDomain) ([32]byte, error) {
	if err := domain.Validate(); err != nil {
		return [32]byte{}, err
	}
	payloadHash := sha256.Sum256(payload)
	h := sha256.New()
	h.Write([]byte("evolvbft-gbc-prepare-v3"))
	var buf [8]byte
	for _, value := range []uint64{domain.DeploymentVersion, domain.ConfigID, domain.Epoch, domain.Lane, height, view} {
		binary.BigEndian.PutUint64(buf[:], value)
		h.Write(buf[:])
	}
	h.Write([]byte(entryType))
	h.Write(payloadHash[:])
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest, nil
}

func digestForEntry(entry Entry) [32]byte {
	if entry.DeploymentVersion != 0 {
		digest, err := EntryDigestForDomain(entry.Height, entry.View, entry.Type, entry.Payload, types.SigningDomain{
			DeploymentVersion: entry.DeploymentVersion,
			ConfigID:          entry.CommitteeVersion,
			Epoch:             entry.Epoch,
			Lane:              entry.Lane,
		})
		if err == nil {
			return digest
		}
		return [32]byte{}
	}
	return EntryDigestBoundView(entry.Height, entry.View, entry.Type, entry.Payload, entry.CommitteeVersion, entry.Lane)
}

// commitDigestForEntry is domain-separated from the prepare digest so a
// prepare vote cannot be replayed as finality evidence.
func commitDigestForEntry(entry Entry) [32]byte {
	prepare := digestForEntry(entry)
	h := sha256.New()
	h.Write([]byte("evolvbft-gbc-commit-v2"))
	h.Write(prepare[:])
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

func cloneEntry(entry Entry) Entry {
	return Entry{
		Height:             entry.Height,
		View:               entry.View,
		DeploymentVersion:  entry.DeploymentVersion,
		Epoch:              entry.Epoch,
		Type:               entry.Type,
		Payload:            append([]byte(nil), entry.Payload...),
		Attestations:       copyAttestations(entry.Attestations),
		CommitAttestations: copyAttestations(entry.CommitAttestations),
		CommitteeVersion:   entry.CommitteeVersion,
		Lane:               entry.Lane,
	}
}

func copyAttestations(atts []Attestation) []Attestation {
	if len(atts) == 0 {
		return nil
	}
	out := make([]Attestation, len(atts))
	for i, a := range atts {
		out[i] = Attestation{
			SignerID:  a.SignerID,
			Phase:     a.Phase,
			Signature: append([]byte(nil), a.Signature...),
		}
	}
	return out
}

func memberSet(memberIDs []uint64) map[uint64]struct{} {
	if len(memberIDs) == 0 {
		return nil
	}
	members := make(map[uint64]struct{}, len(memberIDs))
	for _, id := range memberIDs {
		members[id] = struct{}{}
	}
	return members
}

func cloneMemberSet(members map[uint64]struct{}) map[uint64]struct{} {
	if len(members) == 0 {
		return nil
	}
	copySet := make(map[uint64]struct{}, len(members))
	for id := range members {
		copySet[id] = struct{}{}
	}
	return copySet
}
