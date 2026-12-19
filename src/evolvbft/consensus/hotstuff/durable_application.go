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
	"sort"
	"sync"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
	"evolvbft/internal/durable"
)

// FileDurableApplication provides two explicit persistence modes. The legacy
// constructor records deterministic state-root receipts; the reference
// constructor executes and commits the actual local business state together
// with its completion receipt. Restart replays the reference state and never
// infers execution from an in-memory boolean.
// Deployments with an external state machine should provide their own
// DurableApplication implementation with the same receipt contract.
type FileDurableApplication struct {
	mu                 sync.Mutex
	path               string
	loaded             bool
	sequence           uint64
	prefixDigest       []byte
	receipts           map[uint64]ApplicationReceipt
	reference          *referenceMachine
	business           ReferenceState
	referenceInputs    map[uint64][]byte
	referenceSnapshots *referenceSnapshotSupport
	referenceEpochs    []ReferenceSnapshotEpoch
	referenceInstalls  map[[sha256.Size]byte]reconfig.StateSnapshot
	// createdDirectories is valid only while the current write lease is held.
	// It preserves directory creation provenance for the first application
	// frame; a later os.Stat cannot distinguish that frame from a pre-existing
	// journal.
	createdDirectories []string
	syncDirectory      func(string) error
	// syncParentDirectory is the file-path-oriented durability seam.  It is
	// kept per handle so tests cannot race through a package-global hook and a
	// production instance can never inherit another handle's synchronizer.
	syncParentDirectory func(string) error
}

// ApplicationRecoverySnapshot is the immutable, read-side view of the
// application's durable receipt prefix.  It is deliberately separate from
// the executor receipt journal: a startup coordinator can compare the
// application prefix digest with every executor ApplicationReceiptDigest
// before constructing the existing StartupRecoveryVector, without adding an
// application-specific field to that vector's schema.
//
// The returned value owns independent byte slices.  Mutating it therefore
// cannot change the application's in-memory view or the journal.
type ApplicationRecoverySnapshot struct {
	FormatVersion uint64               `json:"format_version"`
	Sequence      uint64               `json:"sequence"`
	Receipts      []ApplicationReceipt `json:"receipts"`
	PrefixDigest  []byte               `json:"prefix_digest"`
}

// ApplicationRecoverySnapshotV1 is the startup-facing, fixed-width form of
// the application receipt prefix.  The legacy ApplicationRecoverySnapshot is
// retained for the application interface, while this value is copied into the
// cross-journal startup vector so its presence, last sequence/rank, digest and
// recovery fence are part of the release-permit contract.
type ApplicationRecoverySnapshotV1 struct {
	FormatVersion uint64               `json:"format_version"`
	Present       bool                 `json:"present"`
	LastSequence  uint64               `json:"last_sequence"`
	LastRank      uint64               `json:"last_rank"`
	PrefixDigest  [sha256.Size]byte    `json:"prefix_digest"`
	Receipts      []ApplicationReceipt `json:"receipts"`
	RecoveryFence bool                 `json:"recovery_fence"`
}

const ApplicationRecoverySnapshotFormatVersionV1 uint64 = 1

func cloneApplicationRecoverySnapshotV1(snapshot ApplicationRecoverySnapshotV1) ApplicationRecoverySnapshotV1 {
	clone := snapshot
	clone.Receipts = make([]ApplicationReceipt, len(snapshot.Receipts))
	for i, receipt := range snapshot.Receipts {
		clone.Receipts[i] = cloneApplicationReceipt(receipt)
	}
	return clone
}

// ApplicationRecoverySnapshotV1 converts the application interface snapshot
// into the immutable startup-vector representation.  It deliberately fails
// closed on a missing or malformed digest instead of padding/truncating it.
func ApplicationRecoverySnapshotV1FromSnapshot(snapshot ApplicationRecoverySnapshot) (ApplicationRecoverySnapshotV1, error) {
	result := ApplicationRecoverySnapshotV1{
		FormatVersion: ApplicationRecoverySnapshotFormatVersionV1,
		Present:       snapshot.Sequence != 0 || len(snapshot.Receipts) != 0,
		LastSequence:  snapshot.Sequence,
		Receipts:      make([]ApplicationReceipt, len(snapshot.Receipts)),
	}
	if len(snapshot.PrefixDigest) != sha256.Size {
		return ApplicationRecoverySnapshotV1{}, fmt.Errorf("hotstuff: application recovery prefix digest has size %d", len(snapshot.PrefixDigest))
	}
	copy(result.PrefixDigest[:], snapshot.PrefixDigest)
	for i, receipt := range snapshot.Receipts {
		result.Receipts[i] = cloneApplicationReceipt(receipt)
		if receipt.Rank > result.LastRank {
			result.LastRank = receipt.Rank
		}
	}
	if err := result.Validate(); err != nil {
		return ApplicationRecoverySnapshotV1{}, err
	}
	return result, nil
}

// Validate checks the startup-facing application prefix independently of the
// concrete file implementation.  A missing journal is the only valid absent
// state; an existing empty/torn journal is rejected by RecoverySnapshot before
// conversion.  Sequence may exceed the number of receipts because prepared →
// terminal transitions each consume a durable frame.
func (snapshot ApplicationRecoverySnapshotV1) Validate() error {
	if snapshot.FormatVersion != ApplicationRecoverySnapshotFormatVersionV1 {
		return fmt.Errorf("hotstuff: unsupported application startup snapshot format %d", snapshot.FormatVersion)
	}
	if !snapshot.Present {
		if snapshot.LastSequence != 0 || snapshot.LastRank != 0 || len(snapshot.Receipts) != 0 {
			return errors.New("hotstuff: absent application snapshot carries durable state")
		}
		if expected := emptyApplicationPrefixDigest(); !bytes.Equal(snapshot.PrefixDigest[:], expected) {
			return errors.New("hotstuff: absent application snapshot has a non-empty prefix digest")
		}
		return nil
	}
	if snapshot.LastSequence == 0 || len(snapshot.Receipts) == 0 {
		return errors.New("hotstuff: present application snapshot has no durable receipt prefix")
	}
	var previousRank uint64
	for index, receipt := range snapshot.Receipts {
		validated, err := receipt.validate()
		if err != nil {
			return fmt.Errorf("hotstuff: application startup receipt %d: %w", index, err)
		}
		if index != 0 && validated.Rank <= previousRank {
			return errors.New("hotstuff: application startup receipts are not rank ordered")
		}
		previousRank = validated.Rank
	}
	if previousRank != snapshot.LastRank {
		return fmt.Errorf("hotstuff: application startup last rank %d does not match receipt prefix %d", snapshot.LastRank, previousRank)
	}
	legacy := ApplicationRecoverySnapshot{
		FormatVersion: applicationRecoverySnapshotFormatVersion,
		Sequence:      snapshot.LastSequence,
		Receipts:      snapshot.Receipts,
	}
	if expected := ComputeApplicationRecoveryPrefixDigest(legacy); !bytes.Equal(snapshot.PrefixDigest[:], expected) {
		return errors.New("hotstuff: application startup prefix digest mismatch")
	}
	return nil
}

// RecoverySnapshotV1 returns the fixed-width startup representation.  A
// missing path is a deterministic empty prefix; any existing empty or torn
// journal remains an error and therefore becomes a startup recovery fence.
func (a *FileDurableApplication) RecoverySnapshotV1() (ApplicationRecoverySnapshotV1, error) {
	snapshot, err := a.RecoverySnapshot()
	if err != nil {
		return ApplicationRecoverySnapshotV1{FormatVersion: ApplicationRecoverySnapshotFormatVersionV1, RecoveryFence: true}, err
	}
	return ApplicationRecoverySnapshotV1FromSnapshot(snapshot)
}

const (
	applicationRecoverySnapshotFormatVersion uint64 = 1
	applicationPrefixDigestDomain                   = "evolvbft-application-prefix-v1"
)

// DurableApplicationRecoverySnapshotter is an optional capability exposed by
// applications that can provide a durable, restart-safe receipt prefix.
// Startup code may type-assert this capability while retaining the original
// DurableApplication interface for external implementations.
type DurableApplicationRecoverySnapshotter interface {
	RecoverySnapshot() (ApplicationRecoverySnapshot, error)
}

type durableApplicationFrame struct {
	Sequence      uint64                  `json:"sequence"`
	Receipt       ApplicationReceipt      `json:"receipt"`
	ChecksumHex   string                  `json:"checksum_hex"`
	Version       uint64                  `json:"version,omitempty"`
	Business      *ReferenceState         `json:"business,omitempty"`
	OriginalEntry []byte                  `json:"original_entry,omitempty"`
	ContextDigest []byte                  `json:"context_digest,omitempty"`
	Snapshot      *reconfig.StateSnapshot `json:"snapshot,omitempty"`
}

type durableApplicationPayload struct {
	Sequence      uint64                  `json:"sequence"`
	Receipt       ApplicationReceipt      `json:"receipt"`
	Version       uint64                  `json:"version,omitempty"`
	Business      *ReferenceState         `json:"business,omitempty"`
	OriginalEntry []byte                  `json:"original_entry,omitempty"`
	ContextDigest []byte                  `json:"context_digest,omitempty"`
	Snapshot      *reconfig.StateSnapshot `json:"snapshot,omitempty"`
}

var errDurableApplicationJournalUninitialized = errors.New("hotstuff: durable application journal is empty")

func emptyApplicationPrefixDigest() []byte {
	return computeApplicationRecoveryPrefixDigest(ApplicationRecoverySnapshot{
		FormatVersion: applicationRecoverySnapshotFormatVersion,
	})
}

func cloneApplicationRecoverySnapshot(snapshot ApplicationRecoverySnapshot) ApplicationRecoverySnapshot {
	clone := snapshot
	clone.Receipts = make([]ApplicationReceipt, len(snapshot.Receipts))
	for i, receipt := range snapshot.Receipts {
		clone.Receipts[i] = cloneApplicationReceipt(receipt)
	}
	clone.PrefixDigest = append([]byte(nil), snapshot.PrefixDigest...)
	return clone
}

// Clone returns a deep copy suitable for retaining beyond the current
// recovery operation.
func (snapshot ApplicationRecoverySnapshot) Clone() ApplicationRecoverySnapshot {
	return cloneApplicationRecoverySnapshot(snapshot)
}

// ComputeApplicationRecoveryPrefixDigest computes the canonical digest of a
// durable application snapshot, excluding PrefixDigest itself.  Receipt order
// is normalized by rank so the digest is stable across equivalent replay
// implementations while Sequence still detects an extra or missing journal
// transition.
func ComputeApplicationRecoveryPrefixDigest(snapshot ApplicationRecoverySnapshot) []byte {
	return computeApplicationRecoveryPrefixDigest(snapshot)
}

// ApplicationRecoveryPrefixDigest is a concise alias for
// ComputeApplicationRecoveryPrefixDigest.
func ApplicationRecoveryPrefixDigest(snapshot ApplicationRecoverySnapshot) []byte {
	return ComputeApplicationRecoveryPrefixDigest(snapshot)
}

func computeApplicationRecoveryPrefixDigest(snapshot ApplicationRecoverySnapshot) []byte {
	snapshot = cloneApplicationRecoverySnapshot(snapshot)
	if snapshot.FormatVersion == 0 {
		snapshot.FormatVersion = applicationRecoverySnapshotFormatVersion
	}
	sort.SliceStable(snapshot.Receipts, func(i, j int) bool {
		return snapshot.Receipts[i].Rank < snapshot.Receipts[j].Rank
	})
	canonical, err := json.Marshal(struct {
		Domain        string               `json:"domain"`
		FormatVersion uint64               `json:"format_version"`
		Sequence      uint64               `json:"sequence"`
		Receipts      []ApplicationReceipt `json:"receipts"`
	}{
		Domain:        applicationPrefixDigestDomain,
		FormatVersion: snapshot.FormatVersion,
		Sequence:      snapshot.Sequence,
		Receipts:      snapshot.Receipts,
	})
	if err != nil {
		return nil
	}
	digest := sha256.Sum256(canonical)
	return append([]byte(nil), digest[:]...)
}

// Validate checks the snapshot's complete receipt prefix and digest.  It is
// intentionally independent of FileDurableApplication so startup code can
// validate a copied snapshot before binding it to the executor evidence.
func (snapshot ApplicationRecoverySnapshot) Validate() error {
	if snapshot.FormatVersion != applicationRecoverySnapshotFormatVersion {
		return fmt.Errorf("hotstuff: unsupported application recovery snapshot format %d", snapshot.FormatVersion)
	}
	if len(snapshot.PrefixDigest) != sha256.Size {
		return fmt.Errorf("hotstuff: application recovery prefix digest has size %d", len(snapshot.PrefixDigest))
	}
	var previousRank uint64
	for index, receipt := range snapshot.Receipts {
		if receipt.Rank == 0 {
			return fmt.Errorf("hotstuff: application recovery receipt %d has zero rank", index)
		}
		if index != 0 && receipt.Rank <= previousRank {
			return errors.New("hotstuff: application recovery receipts are not rank ordered")
		}
		validated, err := receipt.validate()
		if err != nil {
			return fmt.Errorf("hotstuff: application recovery receipt %d: %w", index, err)
		}
		previousRank = validated.Rank
	}
	if (snapshot.Sequence == 0) != (len(snapshot.Receipts) == 0) {
		return errors.New("hotstuff: application recovery sequence and receipts are incomplete")
	}
	if expected := ComputeApplicationRecoveryPrefixDigest(snapshot); !bytes.Equal(snapshot.PrefixDigest, expected) {
		return errors.New("hotstuff: application recovery prefix digest mismatch")
	}
	return nil
}

func NewFileDurableApplication(path string) (*FileDurableApplication, error) {
	clean := filepath.Clean(path)
	if path == "" || clean == "." {
		return nil, errors.New("hotstuff: durable application journal path is empty")
	}
	return &FileDurableApplication{path: clean, receipts: make(map[uint64]ApplicationReceipt), syncDirectory: durable.SyncDirectory, syncParentDirectory: durable.SyncParentDirectory}, nil
}

func (a *FileDurableApplication) Path() string {
	if a == nil {
		return ""
	}
	return a.path
}

func (a *FileDurableApplication) withLockedJournal(create bool, action func(created bool) error) (err error) {
	if a == nil {
		return errors.New("hotstuff: nil durable application")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.resetReferenceLocked()
	if !create {
		// AcquireExistingJournalLease must create a bootstrap sidecar when the
		// journal's parent exists.  If the parent itself is absent, that read
		// path would otherwise materialize the whole directory chain merely to
		// observe an empty prefix.
		parent := filepath.Dir(a.path)
		if _, statErr := os.Stat(parent); errors.Is(statErr, os.ErrNotExist) {
			a.receipts = make(map[uint64]ApplicationReceipt)
			a.sequence = 0
			a.prefixDigest = emptyApplicationPrefixDigest()
			a.loaded = true
			if action == nil {
				return nil
			}
			return action(false)
		} else if statErr != nil {
			return fmt.Errorf("hotstuff: stat durable application journal directory: %w", statErr)
		}
	}
	lease, err := acquireConsensusJournalLeaseMode(a.path, create)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, lease.Close())
	}()
	a.loaded = false
	a.createdDirectories = nil
	if lease.missing {
		a.receipts = make(map[uint64]ApplicationReceipt)
		a.sequence = 0
		a.prefixDigest = emptyApplicationPrefixDigest()
		a.loaded = true
		return action(false)
	}
	if err := a.loadLocked(); err != nil {
		if !lease.created || !errors.Is(err, errDurableApplicationJournalUninitialized) {
			return err
		}
		a.receipts = make(map[uint64]ApplicationReceipt)
		a.sequence = 0
		a.prefixDigest = emptyApplicationPrefixDigest()
		a.loaded = true
	}
	a.createdDirectories = lease.CreatedDirectories()
	if a.sequence != 0 {
		if a.sequence == 1 && len(a.createdDirectories) != 0 {
			if err := a.syncFirstFrameDirectoryChainLocked(); err != nil {
				return err
			}
		} else {
			if a.syncParentDirectory == nil {
				return errors.New("hotstuff: durable application directory sync is unavailable")
			}
			if err := a.syncParentDirectory(a.path); err != nil {
				return err
			}
		}
	}
	return action(lease.created)
}

// syncFirstFrameDirectoryChainLocked retries the metadata durability cut for
// a first frame recovered from an existing journal. The application retains a
// path-oriented synchronizer for the leaf directory for compatibility with
// the existing adapter seam, then uses the directory synchronizer for every
// parent entry named by the durable lease provenance.
func (a *FileDurableApplication) syncFirstFrameDirectoryChainLocked() error {
	if a == nil || a.path == "" {
		return errors.New("hotstuff: durable application journal path is empty")
	}
	if a.syncParentDirectory == nil {
		return errors.New("hotstuff: durable application directory sync is unavailable")
	}
	if err := a.syncParentDirectory(a.path); err != nil {
		return err
	}
	syncDirectory := a.syncDirectory
	if syncDirectory == nil {
		syncDirectory = durable.SyncDirectory
	}
	for _, createdDirectory := range a.createdDirectories {
		clean := filepath.Clean(createdDirectory)
		if createdDirectory == "" || clean == "." {
			return errors.New("hotstuff: durable application created directory path is empty")
		}
		parent := filepath.Dir(clean)
		if parent == clean {
			continue
		}
		if syncDirectory == nil {
			return errors.New("hotstuff: durable application directory sync is unavailable")
		}
		if err := syncDirectory(parent); err != nil {
			return err
		}
	}
	return nil
}

func (a *FileDurableApplication) loadLockedAnd(action func() error) error {
	if !a.loaded {
		if err := a.loadLocked(); err != nil {
			return err
		}
	}
	return action()
}

func (a *FileDurableApplication) loadLocked() error {
	a.resetReferenceLocked()
	a.receipts = make(map[uint64]ApplicationReceipt)
	a.sequence = 0
	a.prefixDigest = emptyApplicationPrefixDigest()
	payload, err := os.ReadFile(a.path)
	if errors.Is(err, os.ErrNotExist) {
		a.loaded = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("hotstuff: read durable application journal: %w", err)
	}
	if len(payload) == 0 {
		return errDurableApplicationJournalUninitialized
	}
	complete := payload
	tornTail := false
	if len(payload) > 0 && payload[len(payload)-1] != '\n' {
		last := bytes.LastIndexByte(payload, '\n')
		if last < 0 {
			return errors.New("hotstuff: durable application journal has only a torn frame")
		}
		complete = payload[:last+1]
		tornTail = true
		file, truncErr := os.OpenFile(a.path, os.O_WRONLY, 0o600)
		if truncErr != nil {
			return truncErr
		}
		truncErr = file.Truncate(int64(len(complete)))
		if truncErr == nil {
			truncErr = file.Sync()
		}
		closeErr := file.Close()
		if closeErr != nil {
			truncErr = errors.Join(truncErr, fmt.Errorf("hotstuff: close truncated durable application journal: %w", closeErr))
		}
		if truncErr != nil {
			return truncErr
		}
	}
	var previous uint64
	for lineNo, line := range bytes.Split(complete, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var frame durableApplicationFrame
		if err := json.Unmarshal(line, &frame); err != nil {
			return fmt.Errorf("hotstuff: decode durable application frame %d: %w", lineNo+1, err)
		}
		if frame.Version == 2 || frame.Version == 3 {
			encoded, err := json.Marshal(frame)
			if err != nil || !bytes.Equal(encoded, line) {
				return errors.New("hotstuff: noncanonical reference application frame")
			}
		}
		if frame.Sequence == 0 || (previous == 0 && frame.Sequence != 1) || (previous != 0 && frame.Sequence != previous+1) {
			return errors.New("hotstuff: durable application journal sequence is not contiguous")
		}
		canonical, err := json.Marshal(durableApplicationPayload{Sequence: frame.Sequence, Receipt: frame.Receipt,
			Version: frame.Version, Business: frame.Business, OriginalEntry: frame.OriginalEntry, ContextDigest: frame.ContextDigest, Snapshot: frame.Snapshot})
		if err != nil {
			return err
		}
		digest := sha256.Sum256(canonical)
		provided, err := hex.DecodeString(frame.ChecksumHex)
		if err != nil || !bytes.Equal(provided, digest[:]) {
			return fmt.Errorf("hotstuff: durable application frame %d checksum mismatch", lineNo+1)
		}
		if frame.Version == 3 {
			if err := a.loadReferenceSeedLocked(frame); err != nil {
				return fmt.Errorf("hotstuff: reference seed frame %d: %w", lineNo+1, err)
			}
			previous = frame.Sequence
			continue
		}
		if frame.Snapshot != nil {
			return errors.New("hotstuff: snapshot material in an ordinary application frame")
		}
		receipt, err := frame.Receipt.validate()
		if err != nil {
			return fmt.Errorf("hotstuff: durable application frame %d invalid receipt: %w", lineNo+1, err)
		}
		if err := a.loadReferenceFrameLocked(frame, receipt); err != nil {
			return fmt.Errorf("hotstuff: reference application frame %d: %w", lineNo+1, err)
		}
		if previousReceipt, ok := a.receipts[receipt.Rank]; ok {
			if !applicationReceiptIdentityEqual(previousReceipt, receipt) || !applicationReceiptTransitionAllowed(previousReceipt, receipt) {
				return fmt.Errorf("hotstuff: durable application rank %d conflicts", receipt.Rank)
			}
		}
		a.receipts[receipt.Rank] = cloneApplicationReceipt(receipt)
		a.recordReferenceTransitionLocked(receipt, frame.OriginalEntry)
		previous = frame.Sequence
	}
	if previous == 0 {
		if tornTail {
			return errors.New("hotstuff: durable application journal has only a torn frame")
		}
		return errors.New("hotstuff: durable application journal has no complete frame")
	}
	a.sequence = previous
	a.prefixDigest = a.computePrefixDigestLocked()
	a.loaded = true
	return nil
}

func (a *FileDurableApplication) appendLocked(receipt ApplicationReceipt, created bool, business ...referenceDurableCommit) error {
	receipt, err := receipt.validate()
	if err != nil {
		return err
	}
	if existing, ok := a.receipts[receipt.Rank]; ok {
		if !applicationReceiptIdentityEqual(existing, receipt) {
			return ErrApplicationReceiptConflict
		}
		if existing.Status == receipt.Status && bytes.Equal(existing.ReceiptDigest, receipt.ReceiptDigest) {
			return nil
		}
		if !applicationReceiptTransitionAllowed(existing, receipt) {
			return ErrApplicationReceiptConflict
		}
	}
	if err := os.MkdirAll(filepath.Dir(a.path), 0o700); err != nil {
		return err
	}
	if a.sequence == ^uint64(0) {
		return errors.New("hotstuff: application journal sequence exhausted")
	}
	sequence := a.sequence + 1
	payload := durableApplicationPayload{Sequence: sequence, Receipt: receipt}
	if a.reference != nil {
		if len(business) != 1 {
			return errors.New("hotstuff: reference business commit required")
		}
		payload.Version = 2
		payload.Business = &business[0].state
		payload.OriginalEntry = business[0].raw
		payload.ContextDigest = a.reference.digest
	} else if len(business) != 0 {
		return errors.New("hotstuff: reference state in legacy application")
	}
	canonical, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(canonical)
	encoded, err := json.Marshal(durableApplicationFrame{Sequence: sequence, Receipt: receipt, ChecksumHex: hex.EncodeToString(digest[:]),
		Version: payload.Version, Business: payload.Business, OriginalEntry: payload.OriginalEntry, ContextDigest: payload.ContextDigest})
	if err != nil {
		return err
	}
	file, err := os.OpenFile(a.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err = file.Write(append(encoded, '\n')); err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	if created {
		syncDirectory := a.syncDirectory
		if syncDirectory == nil {
			syncDirectory = durable.SyncDirectory
		}
		if a.syncParentDirectory == nil {
			return errors.New("hotstuff: durable application directory sync is unavailable")
		}
		if err := a.syncParentDirectory(a.path); err != nil {
			return err
		}
		for _, createdDirectory := range a.createdDirectories {
			parent := filepath.Dir(filepath.Clean(createdDirectory))
			if parent == filepath.Clean(createdDirectory) {
				continue
			}
			if syncDirectory == nil {
				return errors.New("hotstuff: durable application directory sync is unavailable")
			}
			if err := syncDirectory(parent); err != nil {
				return err
			}
		}
	}
	a.sequence = sequence
	a.receipts[receipt.Rank] = cloneApplicationReceipt(receipt)
	if a.reference != nil {
		a.business = referenceClone(business[0].state)
		a.referenceInputs[receipt.Rank] = append([]byte(nil), business[0].raw...)
		a.recordReferenceTransitionLocked(receipt, business[0].raw)
	}
	a.prefixDigest = a.computePrefixDigestLocked()
	return nil
}

func applicationReceiptTransitionAllowed(previous, next ApplicationReceipt) bool {
	previous, next = previous.normalized(), next.normalized()
	if previous.Rank != next.Rank || !applicationReceiptIdentityEqual(previous, next) {
		return false
	}
	if previous.Status == next.Status {
		return bytes.Equal(previous.ReceiptDigest, next.ReceiptDigest)
	}
	switch previous.Status {
	case ApplicationReceiptPrepared:
		return next.Status == ApplicationReceiptApplied || next.Status == ApplicationReceiptCommitted || next.Status == ApplicationReceiptRejected
	case ApplicationReceiptApplied:
		return next.Status == ApplicationReceiptCommitted || next.Status == ApplicationReceiptRejected
	default:
		return false
	}
}

func (a *FileDurableApplication) computePrefixDigestLocked() []byte {
	if a == nil {
		return nil
	}
	ranks := make([]uint64, 0, len(a.receipts))
	for rank := range a.receipts {
		ranks = append(ranks, rank)
	}
	sort.Slice(ranks, func(i, j int) bool { return ranks[i] < ranks[j] })
	receipts := make([]ApplicationReceipt, 0, len(ranks))
	for _, rank := range ranks {
		receipts = append(receipts, cloneApplicationReceipt(a.receipts[rank]))
	}
	return ComputeApplicationRecoveryPrefixDigest(ApplicationRecoverySnapshot{
		FormatVersion: applicationRecoverySnapshotFormatVersion,
		Sequence:      a.sequence,
		Receipts:      receipts,
	})
}

// RecoverySnapshot reloads the application journal under its object-identity
// lease and returns a deep-copied, digest-bound receipt prefix.  A missing
// journal is represented by the deterministic empty prefix and is not
// materialized by this read-only operation; an existing empty or torn journal
// is rejected as unexplained durable state.
func (a *FileDurableApplication) RecoverySnapshot() (ApplicationRecoverySnapshot, error) {
	var snapshot ApplicationRecoverySnapshot
	err := a.withLockedJournal(false, func(bool) error {
		snapshot = a.snapshotLocked()
		return snapshot.Validate()
	})
	return snapshot, err
}

// ApplicationRecoverySnapshot is a descriptive alias for RecoverySnapshot for
// callers that prefer an explicit method name at integration boundaries.
func (a *FileDurableApplication) ApplicationRecoverySnapshot() (ApplicationRecoverySnapshot, error) {
	return a.RecoverySnapshot()
}

// RecoveryPrefixDigest returns a copied digest for the current durable
// application prefix.
func (a *FileDurableApplication) RecoveryPrefixDigest() ([]byte, error) {
	snapshot, err := a.RecoverySnapshot()
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), snapshot.PrefixDigest...), nil
}

func (a *FileDurableApplication) snapshotLocked() ApplicationRecoverySnapshot {
	snapshot := ApplicationRecoverySnapshot{
		FormatVersion: applicationRecoverySnapshotFormatVersion,
		Sequence:      a.sequence,
		PrefixDigest:  append([]byte(nil), a.prefixDigest...),
	}
	ranks := make([]uint64, 0, len(a.receipts))
	for rank := range a.receipts {
		ranks = append(ranks, rank)
	}
	sort.Slice(ranks, func(i, j int) bool { return ranks[i] < ranks[j] })
	snapshot.Receipts = make([]ApplicationReceipt, 0, len(ranks))
	for _, rank := range ranks {
		snapshot.Receipts = append(snapshot.Receipts, cloneApplicationReceipt(a.receipts[rank]))
	}
	return cloneApplicationRecoverySnapshot(snapshot)
}

// DeterministicApplicationPostStateRoot is the artifact bridge's explicit
// state-root function.  It is not a cryptographic claim about an external
// application; external deployments must use their own state-root adapter.
func DeterministicApplicationPostStateRoot(preStateRoot, blockHash []byte, rank uint64) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte("evolvbft.application.post.v1"))
	var rankBytes [8]byte
	for i := uint(0); i < 8; i++ {
		rankBytes[7-i] = byte(rank >> (i * 8))
	}
	_, _ = h.Write(rankBytes[:])
	_, _ = h.Write(preStateRoot)
	_, _ = h.Write(blockHash)
	return h.Sum(nil)
}

func (a *FileDurableApplication) PrepareOrdered(rank uint64, block *types.Block, preStateRoot []byte) (ApplicationReceipt, error) {
	if a != nil && a.reference != nil {
		return a.referencePrepare(rank, block, preStateRoot)
	}
	if rank == 0 || block == nil || len(block.Hash) == 0 {
		return ApplicationReceipt{}, ErrApplicationReceiptMissing
	}
	returnReceipt := ApplicationReceipt{FormatVersion: ApplicationReceiptFormatVersion, Rank: rank, BlockHeight: block.Height, BlockHash: append([]byte(nil), block.Hash...), Status: ApplicationReceiptPrepared, PreStateRoot: append([]byte(nil), preStateRoot...)}.WithDigest()
	err := a.withLockedJournal(true, func(created bool) error {
		if existing, ok := a.receipts[rank]; ok {
			if !applicationReceiptIdentityEqual(existing, returnReceipt) {
				return ErrApplicationReceiptConflict
			}
			returnReceipt = cloneApplicationReceipt(existing)
			return nil
		}
		return a.appendLocked(returnReceipt, created)
	})
	return returnReceipt, err
}

func (a *FileDurableApplication) CompareAndApply(rank uint64, block *types.Block, prepared ApplicationReceipt) (ApplicationReceipt, error) {
	if a != nil && a.reference != nil {
		return a.referenceCompareAndApply(rank, block, prepared)
	}
	if rank == 0 || block == nil || len(block.Hash) == 0 {
		return ApplicationReceipt{}, ErrApplicationReceiptMissing
	}
	var result ApplicationReceipt
	err := a.withLockedJournal(false, func(created bool) error {
		validatedPrepared, validateErr := prepared.validate()
		if validateErr != nil {
			return validateErr
		}
		prepared = validatedPrepared
		existing, ok := a.receipts[rank]
		if !ok || !applicationReceiptIdentityEqual(existing, prepared) || !bytes.Equal(existing.BlockHash, block.Hash) || (prepared.BlockHeight != 0 && prepared.BlockHeight != block.Height) {
			return ErrApplicationReceiptConflict
		}
		if applicationReceiptTerminal(existing.Status) {
			result = cloneApplicationReceipt(existing)
			return nil
		}
		candidate := ApplicationReceipt{FormatVersion: ApplicationReceiptFormatVersion, Rank: rank, BlockHeight: block.Height, BlockHash: append([]byte(nil), block.Hash...), Status: ApplicationReceiptCommitted, PreStateRoot: append([]byte(nil), prepared.PreStateRoot...), PostStateRoot: DeterministicApplicationPostStateRoot(prepared.PreStateRoot, block.Hash, rank)}.WithDigest()
		if err := a.appendLocked(candidate, created); err != nil {
			// A constructed digest is not durable completion evidence. If the
			// write outcome is uncertain, only a later locked Recover may expose
			// the terminal frame actually retained in the application journal.
			return err
		}
		result = candidate
		return nil
	})
	return result, err
}

func (a *FileDurableApplication) Recover(expected ApplicationReceipt) (ApplicationReceipt, error) {
	var result ApplicationReceipt
	err := a.withLockedJournal(false, func(bool) error {
		// The executor supplies an outcome digest and the immutable lookup
		// identity. Its Applied marker does not encode the application's actual
		// terminal status. Validate the lookup fields independently, then bind
		// the supplied digest to the stored outcome or the original intent.
		referenceDigest := append([]byte(nil), expected.ReceiptDigest...)
		validatedExpected, validateErr := expected.WithDigest().validate()
		if validateErr != nil {
			return validateErr
		}
		expected = validatedExpected
		receipt, ok := a.receipts[expected.Rank]
		if !ok {
			return ErrApplicationReceiptMissing
		}
		if !applicationReceiptIdentityEqual(receipt, expected) {
			return ErrApplicationReceiptConflict
		}
		if len(referenceDigest) != sha256.Size {
			return ErrApplicationReceiptDigestMismatch
		}
		preparedLookup := expected.Status == ApplicationReceiptPrepared &&
			bytes.Equal(referenceDigest, expected.ReceiptDigest)
		if len(referenceDigest) != 0 && !preparedLookup && !bytes.Equal(referenceDigest, receipt.ReceiptDigest) {
			return ErrApplicationReceiptDigestMismatch
		}
		if expected.Status != ApplicationReceiptPrepared && len(expected.PostStateRoot) != 0 &&
			!bytes.Equal(expected.PostStateRoot, receipt.PostStateRoot) {
			return ErrApplicationReceiptConflict
		}
		result = cloneApplicationReceipt(receipt)
		return nil
	})
	return result, err
}

func (a *FileDurableApplication) Close() error { return nil }
