package reconfig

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

	"evolvbft/evolvbft/types"
	"evolvbft/internal/durable"
)

const activationRecordFormatVersion uint64 = 2

// ActivationRecord is the crash-recovery fence for one installed voting
// domain. It contains the minimum authority digests needed to reject a stale
// or conflicting successor after restart; it is not a substitute for the
// underlying certificates, which remain in the GBC/consensus logs.
type ActivationRecord struct {
	FormatVersion     uint64                 `json:"format_version"`
	TransitionVersion uint64                 `json:"transition_version"`
	OldConfigID       uint64                 `json:"old_config_id"`
	NewConfigID       uint64                 `json:"new_config_id"`
	ActivationDigest  []byte                 `json:"activation_digest"`
	GBCHeight         uint64                 `json:"gbc_height"`
	StateRoot         []byte                 `json:"state_root"`
	SnapshotDigest    []byte                 `json:"snapshot_digest"`
	KeyDomain         types.SigningDomain    `json:"key_domain"`
	BudgetDigest      []byte                 `json:"budget_digest"`
	Installed         InstalledConfiguration `json:"installed"`
}

func (r ActivationRecord) Validate() error {
	if r.FormatVersion != activationRecordFormatVersion || r.TransitionVersion == 0 || r.NewConfigID <= r.OldConfigID || r.GBCHeight == 0 {
		return errors.New("reconfig: activation record has an invalid version/configuration/height")
	}
	for name, digest := range map[string][]byte{
		"activation": r.ActivationDigest,
		"state root": r.StateRoot,
		"snapshot":   r.SnapshotDigest,
		"budget":     r.BudgetDigest,
	} {
		if len(digest) != sha256.Size {
			return fmt.Errorf("reconfig: activation record %s digest has size %d", name, len(digest))
		}
	}
	if err := r.KeyDomain.Validate(); err != nil {
		return fmt.Errorf("reconfig: activation record key domain: %w", err)
	}
	if r.KeyDomain.ConfigID != r.NewConfigID || r.Installed.Version != r.TransitionVersion || r.Installed.ID != r.NewConfigID || r.Installed.Domain != r.KeyDomain || len(r.Installed.Members) == 0 {
		return errors.New("reconfig: activation record does not bind its installed configuration")
	}
	if len(setOf(r.Installed.Members)) != len(r.Installed.Members) || r.Installed.Budget.Value < 0 {
		return errors.New("reconfig: activation record contains invalid identities or budget")
	}
	return nil
}

func cloneActivationRecord(record ActivationRecord) ActivationRecord {
	record.ActivationDigest = append([]byte(nil), record.ActivationDigest...)
	record.StateRoot = append([]byte(nil), record.StateRoot...)
	record.SnapshotDigest = append([]byte(nil), record.SnapshotDigest...)
	record.BudgetDigest = append([]byte(nil), record.BudgetDigest...)
	record.Installed = cloneConfig(record.Installed)
	return record
}

func activationRecordsEqual(left, right ActivationRecord) bool {
	return left.FormatVersion == right.FormatVersion &&
		left.TransitionVersion == right.TransitionVersion &&
		left.OldConfigID == right.OldConfigID && left.NewConfigID == right.NewConfigID &&
		left.GBCHeight == right.GBCHeight && left.KeyDomain == right.KeyDomain &&
		bytes.Equal(left.ActivationDigest, right.ActivationDigest) &&
		bytes.Equal(left.StateRoot, right.StateRoot) &&
		bytes.Equal(left.SnapshotDigest, right.SnapshotDigest) &&
		bytes.Equal(left.BudgetDigest, right.BudgetDigest) &&
		left.Installed.Version == right.Installed.Version && left.Installed.ID == right.Installed.ID && left.Installed.Domain == right.Installed.Domain &&
		sameSet(left.Installed.Members, right.Installed.Members) && sameBudget(left.Installed.Budget, right.Installed.Budget)
}

func budgetDigest(budget CertifiedFaultBudget) [32]byte {
	copyBudget := cloneBudget(budget)
	sort.Slice(copyBudget.ProvenByzantine, func(i, j int) bool { return copyBudget.ProvenByzantine[i] < copyBudget.ProvenByzantine[j] })
	payload, _ := json.Marshal(copyBudget)
	return sha256.Sum256(payload)
}

func activationCertificateDigest(certificate ActivationCertificate) [32]byte {
	canonical := cloneActivationCert(certificate)
	sort.Slice(canonical.GBC.Signers, func(i, j int) bool { return canonical.GBC.Signers[i] < canonical.GBC.Signers[j] })
	canonicalizeDecisionCertificate(&canonical.OldDecisionQC)
	canonicalizeDecisionCertificate(&canonical.Bridge.OldDecisionQC)
	canonicalizeDecisionCertificate(&canonical.Bridge.NewPrepareQC)
	sort.Slice(canonical.HandoffFence.Signatures, func(i, j int) bool {
		return canonical.HandoffFence.Signatures[i].SignerID < canonical.HandoffFence.Signatures[j].SignerID
	})
	sort.Slice(canonical.Bridge.CarryOverSigners, func(i, j int) bool {
		return canonical.Bridge.CarryOverSigners[i] < canonical.Bridge.CarryOverSigners[j]
	})
	sort.Slice(canonical.Budget.ProvenByzantine, func(i, j int) bool { return canonical.Budget.ProvenByzantine[i] < canonical.Budget.ProvenByzantine[j] })
	sort.Slice(canonical.StateSyncCertificates, func(i, j int) bool {
		return stateSyncCertificateTargetIdentity(canonical.StateSyncCertificates[i]) < stateSyncCertificateTargetIdentity(canonical.StateSyncCertificates[j])
	})
	for index := range canonical.StateSyncCertificates {
		sort.Slice(canonical.StateSyncCertificates[index].Signatures, func(i, j int) bool {
			return canonical.StateSyncCertificates[index].Signatures[i].SignerID < canonical.StateSyncCertificates[index].Signatures[j].SignerID
		})
	}
	sort.Slice(canonical.IdentityRetirements, func(i, j int) bool {
		return canonical.IdentityRetirements[i].IdentityID < canonical.IdentityRetirements[j].IdentityID
	})
	payload, _ := json.Marshal(canonical)
	return sha256.Sum256(payload)
}

func canonicalizeDecisionCertificate(certificate *DecisionCertificate) {
	if certificate == nil {
		return
	}
	sort.Slice(certificate.Signers, func(i, j int) bool { return certificate.Signers[i] < certificate.Signers[j] })
	sort.Slice(certificate.Signatures, func(i, j int) bool {
		return certificate.Signatures[i].SignerID < certificate.Signatures[j].SignerID
	})
}

func activationRecordFromCertificate(certificate ActivationCertificate, installed InstalledConfiguration, requireV2 bool) (ActivationRecord, error) {
	if len(certificate.StateSyncCertificates) == 0 {
		return ActivationRecord{}, errors.New("reconfig: activation record requires state-sync certificates")
	}
	firstView, err := stateSyncCertificateViewOf(certificate.StateSyncCertificates[0], requireV2)
	if err != nil {
		if requireV2 {
			return ActivationRecord{}, fmt.Errorf("reconfig: activation record requires canonical state-sync V2: %w", err)
		}
		return ActivationRecord{}, fmt.Errorf("reconfig: activation record state-sync evidence is invalid: %w", err)
	}
	for _, stateSync := range certificate.StateSyncCertificates[1:] {
		view, viewErr := stateSyncCertificateViewOf(stateSync, requireV2)
		if viewErr != nil {
			return ActivationRecord{}, fmt.Errorf("reconfig: activation record contains invalid state-sync V2: %w", viewErr)
		}
		if view.committedHeight != firstView.committedHeight || view.newDomain != firstView.newDomain || !bytes.Equal(view.stateRoot, firstView.stateRoot) || !bytes.Equal(view.snapshotDigest, firstView.snapshotDigest) {
			return ActivationRecord{}, errors.New("reconfig: state-sync certificates do not name one installed snapshot/domain")
		}
	}
	activationDigest := activationCertificateDigest(certificate)
	budgetHash := budgetDigest(installed.Budget)
	record := ActivationRecord{
		FormatVersion:     activationRecordFormatVersion,
		TransitionVersion: firstView.transitionVersion,
		OldConfigID:       firstView.oldConfigID,
		NewConfigID:       firstView.newConfigID,
		ActivationDigest:  activationDigest[:],
		GBCHeight:         certificate.GBC.MetadataHeight,
		StateRoot:         append([]byte(nil), firstView.stateRoot...),
		SnapshotDigest:    append([]byte(nil), firstView.snapshotDigest...),
		KeyDomain:         firstView.newDomain,
		BudgetDigest:      budgetHash[:],
		Installed:         cloneConfig(installed),
	}
	return record, record.Validate()
}

// ActivationStore provides a linearizable compare-and-install boundary. Save
// is intentionally not exposed: callers must name the expected predecessor
// version so a stale process cannot overwrite a newer durable installation.
type ActivationStore interface {
	Load() (*ActivationRecord, error)
	CompareAndInstall(expectedInstalledVersion uint64, next ActivationRecord) error
}

type MemoryActivationStore struct {
	mu     sync.Mutex
	record *ActivationRecord
}

func NewMemoryActivationStore() *MemoryActivationStore { return &MemoryActivationStore{} }

func (s *MemoryActivationStore) Load() (*ActivationRecord, error) {
	if s == nil {
		return nil, errors.New("reconfig: nil memory activation store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.record == nil {
		return nil, nil
	}
	copyRecord := cloneActivationRecord(*s.record)
	return &copyRecord, nil
}

func (s *MemoryActivationStore) CompareAndInstall(expectedInstalledVersion uint64, next ActivationRecord) error {
	if s == nil {
		return errors.New("reconfig: nil memory activation store")
	}
	if err := next.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.record != nil {
		if s.record.TransitionVersion == next.TransitionVersion {
			if activationRecordsEqual(*s.record, next) {
				return nil
			}
			return errors.New("reconfig: conflicting durable activation at the same version")
		}
		if s.record.Installed.Version != expectedInstalledVersion {
			return fmt.Errorf("reconfig: stale activation writer expected version %d, durable version is %d", expectedInstalledVersion, s.record.Installed.Version)
		}
	} else if next.TransitionVersion != expectedInstalledVersion+1 {
		return errors.New("reconfig: first durable activation does not follow the expected installed version")
	}
	if next.TransitionVersion != expectedInstalledVersion+1 {
		return errors.New("reconfig: durable activation is not the next transition version")
	}
	copyRecord := cloneActivationRecord(next)
	s.record = &copyRecord
	return nil
}

type activationFramePayload struct {
	Sequence uint64           `json:"sequence"`
	Record   ActivationRecord `json:"record"`
}

type activationFrame struct {
	Sequence    uint64           `json:"sequence"`
	Record      ActivationRecord `json:"record"`
	ChecksumHex string           `json:"checksum_hex"`
}

// FileActivationStore is an append-only checksummed journal. A torn final
// frame is ignored; corruption or a non-monotone complete frame fails closed.
type FileActivationStore struct {
	mu                            sync.Mutex
	path                          string
	loaded                        bool
	sequence                      uint64
	record                        *ActivationRecord
	createdDirectories            []string
	firstFrameDirectoryProvenance []string
	syncDirectory                 func(string) error
}

func NewFileActivationStore(path string) (*FileActivationStore, error) {
	clean := filepath.Clean(path)
	if path == "" || clean == "." {
		return nil, errors.New("reconfig: durable activation path is empty")
	}
	return &FileActivationStore{path: clean, syncDirectory: durable.SyncDirectory}, nil
}

// withLockedJournal is the single process/cross-process linearization
// boundary for the activation journal.  In particular, the in-memory loaded
// bit is only a cache: every operation refreshes the complete durable prefix
// while both locks are held so a stale handle cannot overwrite an external
// append or accept a replaced/corrupted journal.
func (s *FileActivationStore) withLockedJournal(action func() error) (err error) {
	return s.withLockedJournalMode(true, action)
}

func (s *FileActivationStore) withLockedJournalMode(create bool, action func() error) (err error) {
	if s == nil {
		return errors.New("reconfig: nil file activation store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lease, err := acquireReconfigJournalLeaseMode(s.path, create)
	if err != nil {
		return err
	}
	defer func() {
		if lease != nil && lease.JournalLease != nil {
			if closeErr := lease.Close(); err == nil && closeErr != nil {
				err = closeErr
			}
		}
	}()
	s.loaded = false
	s.sequence = 0
	s.record = nil
	s.createdDirectories = nil
	if lease == nil || lease.missing {
		s.loaded = true
		return action()
	}
	s.createdDirectories = lease.CreatedDirectories()
	if err := s.loadLocked(lease.created); err != nil {
		if !lease.created || !errors.Is(err, errActivationUninitialized) {
			return err
		}
		// The current write lease created the zero-byte object. It is the only
		// authority allowed to install frame one; a later opener treats the
		// same zero-byte file as corrupt/uninitialized.
		s.loaded = true
		s.sequence = 0
		s.record = nil
	}
	if s.sequence == 1 && len(s.createdDirectories) != 0 {
		if err := durable.SyncCreatedDirectoryChain(s.path, s.createdDirectories, s.syncDirectory); err != nil {
			s.firstFrameDirectoryProvenance = append([]string(nil), s.createdDirectories...)
			return err
		}
		s.firstFrameDirectoryProvenance = nil
		s.createdDirectories = nil
	}
	if err := s.firstFrameDirectorySyncLocked(); err != nil {
		return err
	}
	return action()
}

var errActivationUninitialized = errors.New("reconfig: activation journal is empty")

func (s *FileActivationStore) firstFrameDirectorySyncLocked() error {
	if s.sequence != 1 || len(s.firstFrameDirectoryProvenance) == 0 {
		return nil
	}
	if err := durable.SyncCreatedDirectoryChain(s.path, s.firstFrameDirectoryProvenance, s.syncDirectory); err != nil {
		return err
	}
	s.firstFrameDirectoryProvenance = nil
	return nil
}

func (s *FileActivationStore) Load() (*ActivationRecord, error) {
	var record *ActivationRecord
	err := s.withLockedJournalMode(false, func() error {
		if s.record == nil {
			return nil
		}
		copyRecord := cloneActivationRecord(*s.record)
		record = &copyRecord
		return nil
	})
	return record, err
}

func (s *FileActivationStore) loadLocked(allowCreatedEmpty bool) error {
	// Do not trust a cache populated by an earlier operation.  The OS lock
	// serializes this refresh with every other durable writer.
	s.loaded = false
	s.sequence = 0
	s.record = nil
	payload, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.loaded = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("reconfig: read activation journal: %w", err)
	}
	if len(payload) == 0 {
		if allowCreatedEmpty {
			return errActivationUninitialized
		}
		return errActivationUninitialized
	}
	complete := payload
	tornTail := false
	if payload[len(payload)-1] != '\n' {
		lastNewline := bytes.LastIndexByte(payload, '\n')
		if lastNewline < 0 {
			return errors.New("reconfig: activation journal contains only a torn frame")
		}
		complete = payload[:lastNewline+1]
		tornTail = true
	}
	var previousSequence uint64
	var previousRecord *ActivationRecord
	for lineNumber, line := range bytes.Split(complete, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var frame activationFrame
		if err := json.Unmarshal(line, &frame); err != nil {
			return fmt.Errorf("reconfig: decode activation frame %d: %w", lineNumber+1, err)
		}
		// A durable stream has an explicit first frame.  Accepting sequence 2
		// as the first complete record would let a suffix-only journal omit the
		// predecessor activation boundary while still passing the checksum and
		// monotonicity checks below.
		if frame.Sequence == 0 ||
			(previousSequence == 0 && frame.Sequence != 1) ||
			(previousSequence != 0 && frame.Sequence != previousSequence+1) {
			return fmt.Errorf("reconfig: non-contiguous activation sequence %d after %d", frame.Sequence, previousSequence)
		}
		if err := frame.Record.Validate(); err != nil {
			return fmt.Errorf("reconfig: invalid activation frame %d: %w", lineNumber+1, err)
		}
		canonical, err := json.Marshal(activationFramePayload{Sequence: frame.Sequence, Record: frame.Record})
		if err != nil {
			return err
		}
		digest := sha256.Sum256(canonical)
		provided, err := hex.DecodeString(frame.ChecksumHex)
		if err != nil || !bytes.Equal(provided, digest[:]) {
			return fmt.Errorf("reconfig: activation frame %d checksum mismatch", lineNumber+1)
		}
		if previousRecord != nil {
			if frame.Record.TransitionVersion != previousRecord.TransitionVersion+1 || frame.Record.OldConfigID != previousRecord.NewConfigID {
				return fmt.Errorf("reconfig: activation frame %d is not a monotone successor", lineNumber+1)
			}
		}
		copyRecord := cloneActivationRecord(frame.Record)
		previousRecord = &copyRecord
		previousSequence = frame.Sequence
	}
	// Ignoring a torn suffix without removing it leaves the journal unsafe for
	// the next O_APPEND: the new frame would be concatenated to partial JSON and
	// only fail on the following restart.  Validate every complete frame first,
	// then durably truncate to the last complete newline.
	if tornTail {
		if err := truncateActivationJournal(s.path, int64(len(complete))); err != nil {
			return err
		}
	}
	s.sequence = previousSequence
	s.record = previousRecord
	s.loaded = true
	return nil
}

func truncateActivationJournal(path string, size int64) error {
	file, err := os.OpenFile(path, os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("reconfig: open torn activation journal: %w", err)
	}
	truncateErr := file.Truncate(size)
	if truncateErr == nil {
		truncateErr = file.Sync()
	}
	closeErr := file.Close()
	if truncateErr != nil {
		return fmt.Errorf("reconfig: truncate torn activation journal: %w", truncateErr)
	}
	if closeErr != nil {
		return fmt.Errorf("reconfig: close truncated activation journal: %w", closeErr)
	}
	return nil
}

func (s *FileActivationStore) CompareAndInstall(expectedInstalledVersion uint64, next ActivationRecord) error {
	if s == nil {
		return errors.New("reconfig: nil file activation store")
	}
	return s.withLockedJournal(func() error {
		if err := next.Validate(); err != nil {
			return err
		}
		if s.record != nil {
			if s.record.TransitionVersion == next.TransitionVersion {
				if activationRecordsEqual(*s.record, next) {
					return nil
				}
				return errors.New("reconfig: conflicting durable activation at the same version")
			}
			if s.record.Installed.Version != expectedInstalledVersion {
				return fmt.Errorf("reconfig: stale activation writer expected version %d, durable version is %d", expectedInstalledVersion, s.record.Installed.Version)
			}
		}
		if next.TransitionVersion != expectedInstalledVersion+1 {
			return errors.New("reconfig: durable activation is not the next transition version")
		}
		sequence := s.sequence + 1
		payload := activationFramePayload{Sequence: sequence, Record: cloneActivationRecord(next)}
		canonical, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(canonical)
		frameBytes, err := json.Marshal(activationFrame{Sequence: sequence, Record: payload.Record, ChecksumHex: hex.EncodeToString(digest[:])})
		if err != nil {
			return err
		}
		file, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return fmt.Errorf("reconfig: open activation journal: %w", err)
		}
		writeErr := error(nil)
		if _, err := file.Write(append(frameBytes, '\n')); err != nil {
			writeErr = err
		} else if err := file.Sync(); err != nil {
			writeErr = err
		}
		closeErr := file.Close()
		if writeErr != nil {
			return fmt.Errorf("reconfig: persist activation frame: %w", writeErr)
		}
		if closeErr != nil {
			return fmt.Errorf("reconfig: close activation journal: %w", closeErr)
		}
		if sequence == 1 && len(s.createdDirectories) != 0 {
			// The shared lease persisted the provenance sidecar before this frame.
			// Keep the chain until the metadata durability cut succeeds so an
			// injected failure leaves a replayable first-frame obligation.
			s.firstFrameDirectoryProvenance = append([]string(nil), s.createdDirectories...)
			if err := durable.SyncCreatedDirectoryChain(s.path, s.firstFrameDirectoryProvenance, s.syncDirectory); err != nil {
				return err
			}
			s.firstFrameDirectoryProvenance = nil
			s.createdDirectories = nil
		} else if err := syncClusterActivationDirectoryWithDefault(filepath.Dir(s.path), s.syncDirectory); err != nil {
			return err
		}
		copyRecord := cloneActivationRecord(next)
		s.record = &copyRecord
		s.sequence = sequence
		return nil
	})
}
