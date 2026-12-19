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

	"evolvbft/internal/durable"
)

const globalOrdererStoreFormatVersion uint64 = 1

// GlobalOrdererWALRecord is one durable lifecycle transition. Event names are
// intentionally explicit because the review contract audits submitted,
// delivered, acked, fence, and cut transitions independently.
type GlobalOrdererWALRecord struct {
	Sequence                   uint64              `json:"sequence"`
	FormatVersion              uint64              `json:"format_version"`
	ContractVersion            uint64              `json:"contract_version,omitempty"`
	AckContractMode            AckContractMode     `json:"ack_contract_mode,omitempty"`
	Event                      string              `json:"event"`
	NumInstances               uint64              `json:"num_instances,omitempty"`
	InitialRank                uint64              `json:"initial_rank,omitempty"`
	Rank                       uint64              `json:"rank,omitempty"`
	Hash                       []byte              `json:"hash,omitempty"`
	CutRank                    uint64              `json:"cut_rank,omitempty"`
	Output                     *InstanceOutput     `json:"output,omitempty"`
	Cause                      string              `json:"cause,omitempty"`
	Fence                      bool                `json:"fence,omitempty"`
	Cut                        bool                `json:"cut,omitempty"`
	ExecutorReceiptDigest      []byte              `json:"executor_receipt_digest,omitempty"`
	ActivationRecordDigest     []byte              `json:"activation_record_digest,omitempty"`
	LaneCutDigest              []byte              `json:"lane_cut_digest,omitempty"`
	GBCCommitDigest            []byte              `json:"gbc_commit_digest,omitempty"`
	TransitionDigest           []byte              `json:"transition_digest,omitempty"`
	Disposition                string              `json:"disposition,omitempty"`
	ReceiptDisposition         string              `json:"receipt_disposition,omitempty"`
	ExecutorReceiptDisposition string              `json:"executor_receipt_disposition,omitempty"`
	NoOpReceipt                *OrderedNoOpReceipt `json:"no_op_receipt,omitempty"`
}

// GlobalOrdererStore is the durable WAL boundary. Append must be complete
// before it returns. Load returns a contiguous, checksum-validated prefix.
type GlobalOrdererStore interface {
	Load() ([]GlobalOrdererWALRecord, error)
	Append(GlobalOrdererWALRecord) error
}

// MemoryGlobalOrdererStore is a deterministic test double that still models
// the WAL's append and sequence checks.
type MemoryGlobalOrdererStore struct {
	mu      sync.Mutex
	records []GlobalOrdererWALRecord
}

func NewMemoryGlobalOrdererStore() *MemoryGlobalOrdererStore {
	return &MemoryGlobalOrdererStore{}
}

func (s *MemoryGlobalOrdererStore) Load() ([]GlobalOrdererWALRecord, error) {
	if s == nil {
		return nil, errors.New("hotstuff: nil memory global orderer store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneGlobalOrdererRecords(s.records), nil
}

func (s *MemoryGlobalOrdererStore) Append(record GlobalOrdererWALRecord) error {
	if s == nil {
		return errors.New("hotstuff: nil memory global orderer store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return appendGlobalOrdererRecordLocked(&s.records, record)
}

func (s *MemoryGlobalOrdererStore) Records() []GlobalOrdererWALRecord {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneGlobalOrdererRecords(s.records)
}

func appendGlobalOrdererRecordLocked(records *[]GlobalOrdererWALRecord, record GlobalOrdererWALRecord) error {
	expected := uint64(len(*records) + 1)
	if record.Sequence == 0 {
		record.Sequence = expected
	}
	if record.Sequence != expected {
		return fmt.Errorf("hotstuff: global orderer WAL sequence %d, expected %d", record.Sequence, expected)
	}
	if record.FormatVersion == 0 {
		record.FormatVersion = globalOrdererStoreFormatVersion
	}
	if record.FormatVersion != globalOrdererStoreFormatVersion {
		return fmt.Errorf("hotstuff: unsupported global orderer WAL format %d", record.FormatVersion)
	}
	*records = append(*records, cloneGlobalOrdererRecord(record))
	return nil
}

func cloneGlobalOrdererRecord(record GlobalOrdererWALRecord) GlobalOrdererWALRecord {
	copyRecord := record
	copyRecord.Hash = append([]byte(nil), record.Hash...)
	copyRecord.ExecutorReceiptDigest = append([]byte(nil), record.ExecutorReceiptDigest...)
	copyRecord.ActivationRecordDigest = append([]byte(nil), record.ActivationRecordDigest...)
	copyRecord.LaneCutDigest = append([]byte(nil), record.LaneCutDigest...)
	copyRecord.GBCCommitDigest = append([]byte(nil), record.GBCCommitDigest...)
	copyRecord.TransitionDigest = append([]byte(nil), record.TransitionDigest...)
	copyRecord.ExecutorReceiptDisposition = record.ExecutorReceiptDisposition
	if record.NoOpReceipt != nil {
		noOp := record.NoOpReceipt.normalized()
		copyRecord.NoOpReceipt = &noOp
	}
	if record.Output != nil {
		output := cloneInstanceOutput(*record.Output)
		copyRecord.Output = &output
	}
	return copyRecord
}

func cloneGlobalOrdererRecords(records []GlobalOrdererWALRecord) []GlobalOrdererWALRecord {
	if len(records) == 0 {
		return nil
	}
	result := make([]GlobalOrdererWALRecord, len(records))
	for i, record := range records {
		result[i] = cloneGlobalOrdererRecord(record)
	}
	return result
}

type globalOrdererFileFrame struct {
	Record      GlobalOrdererWALRecord `json:"record"`
	ChecksumHex string                 `json:"checksum_hex"`
}

// FileGlobalOrdererStore is an append-only, checksummed, fsync-complete WAL.
// A torn final line is discarded; a complete corrupted line fails startup.
type FileGlobalOrdererStore struct {
	mu      sync.Mutex
	path    string
	loaded  bool
	records []GlobalOrdererWALRecord
	// createdDirectories is valid only while the current write lease is held.
	// syncDirectory is a package-local seam used by durability tests;
	// production constructors install durable.SyncDirectory.
	createdDirectories []string
	syncDirectory      func(string) error
}

var errGlobalOrdererJournalUninitialized = errors.New("hotstuff: global orderer WAL is empty")
var errGlobalOrdererJournalNoCompleteFrame = errors.New("hotstuff: global orderer WAL has no complete frame")

func NewFileGlobalOrdererStore(path string) (*FileGlobalOrdererStore, error) {
	clean := filepath.Clean(path)
	if path == "" || clean == "." {
		return nil, errors.New("hotstuff: global orderer WAL path is empty")
	}
	return &FileGlobalOrdererStore{path: clean, syncDirectory: durable.SyncDirectory}, nil
}

func NewDurableGlobalOrdererStore(path string) (*FileGlobalOrdererStore, error) {
	return NewFileGlobalOrdererStore(path)
}

func OpenGlobalOrdererStore(path string) (*FileGlobalOrdererStore, error) {
	return NewFileGlobalOrdererStore(path)
}

func (s *FileGlobalOrdererStore) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

func (s *FileGlobalOrdererStore) withLockedJournal(create bool, action func(created bool) error) (err error) {
	if s == nil {
		return errors.New("hotstuff: nil file global orderer store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !create {
		// A missing parent has no object-identity lease to inspect.  Avoid
		// creating the bootstrap sidecar (and therefore the parent chain) for a
		// read that should report the deterministic empty prefix.
		parent := filepath.Dir(s.path)
		if _, statErr := os.Stat(parent); errors.Is(statErr, os.ErrNotExist) {
			s.loaded = true
			s.records = nil
			if action == nil {
				return nil
			}
			return action(false)
		} else if statErr != nil {
			return fmt.Errorf("hotstuff: stat global orderer WAL directory: %w", statErr)
		}
	}
	lease, err := acquireConsensusJournalLeaseMode(s.path, create)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, lease.Close())
	}()
	s.loaded = false
	s.records = nil
	s.createdDirectories = nil
	if lease.missing {
		s.loaded = true
		if action == nil {
			return nil
		}
		return action(false)
	}
	if err := s.loadLocked(); err != nil {
		if !lease.created || !errors.Is(err, errGlobalOrdererJournalUninitialized) {
			return err
		}
		s.loaded = true
		s.records = nil
	}
	s.createdDirectories = lease.CreatedDirectories()
	if len(s.records) != 0 {
		if len(s.records) == 1 && len(s.createdDirectories) != 0 {
			if err := syncCreatedJournalDirectoryChain(s.path, s.createdDirectories, s.syncDirectory); err != nil {
				return fmt.Errorf("sync first global orderer directory chain: %w", err)
			}
		} else if err := s.syncExistingDirectoryLocked(); err != nil {
			return err
		}
	}
	if action == nil {
		return nil
	}
	return action(lease.created)
}

func (s *FileGlobalOrdererStore) loadLocked() error {
	if s.loaded {
		return nil
	}
	payload, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.loaded = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("hotstuff: read global orderer WAL: %w", err)
	}
	if len(payload) == 0 {
		return errGlobalOrdererJournalUninitialized
	}
	complete := payload
	tornTail := false
	if payload[len(payload)-1] != '\n' {
		lastNewline := bytes.LastIndexByte(payload, '\n')
		if lastNewline < 0 {
			complete = nil
		} else {
			complete = payload[:lastNewline+1]
		}
		tornTail = true
	}
	records := make([]GlobalOrdererWALRecord, 0)
	var previousSequence uint64
	for lineNumber, line := range bytes.Split(complete, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var frame globalOrdererFileFrame
		if err := json.Unmarshal(line, &frame); err != nil {
			return fmt.Errorf("hotstuff: decode global orderer WAL frame %d: %w", lineNumber+1, err)
		}
		record := frame.Record
		if record.Sequence == 0 || (previousSequence == 0 && record.Sequence != 1) || (previousSequence != 0 && record.Sequence != previousSequence+1) {
			return fmt.Errorf("hotstuff: non-contiguous global orderer WAL at frame %d", lineNumber+1)
		}
		if record.FormatVersion == 0 {
			record.FormatVersion = globalOrdererStoreFormatVersion
		}
		if record.FormatVersion != globalOrdererStoreFormatVersion {
			return fmt.Errorf("hotstuff: unsupported global orderer WAL format %d", record.FormatVersion)
		}
		canonical, err := json.Marshal(record)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(canonical)
		provided, err := hex.DecodeString(frame.ChecksumHex)
		if err != nil || !bytes.Equal(provided, digest[:]) {
			return fmt.Errorf("hotstuff: global orderer WAL frame %d checksum mismatch", lineNumber+1)
		}
		records = append(records, cloneGlobalOrdererRecord(record))
		previousSequence = record.Sequence
	}
	if tornTail {
		if err := truncateGlobalOrdererJournal(s.path, int64(len(complete))); err != nil {
			return err
		}
	}
	if len(records) == 0 {
		// A pre-existing blank-only or torn-only object is not a fresh
		// journal.  Keep the empty-file sentinel reserved for the exact
		// zero-byte object created by the current lease.
		return errGlobalOrdererJournalNoCompleteFrame
	}
	s.records = records
	s.loaded = true
	return nil
}

func (s *FileGlobalOrdererStore) Load() (records []GlobalOrdererWALRecord, err error) {
	err = s.withLockedJournal(false, func(bool) error {
		records = cloneGlobalOrdererRecords(s.records)
		return nil
	})
	return records, err
}

func (s *FileGlobalOrdererStore) Append(record GlobalOrdererWALRecord) error {
	return s.withLockedJournal(true, func(created bool) error {
		if err := appendGlobalOrdererRecordLocked(&s.records, record); err != nil {
			return err
		}
		written := s.records[len(s.records)-1]
		canonical, err := json.Marshal(written)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(canonical)
		encoded, err := json.Marshal(globalOrdererFileFrame{Record: written, ChecksumHex: hex.EncodeToString(digest[:])})
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
			return fmt.Errorf("hotstuff: create global orderer WAL directory: %w", err)
		}
		file, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return fmt.Errorf("hotstuff: open global orderer WAL: %w", err)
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
				wrapOptionalError("hotstuff: persist global orderer WAL", writeErr),
				wrapOptionalError("hotstuff: close global orderer WAL", closeErr),
			)
		}
		if created {
			if err := s.syncParentDirectoryLocked(); err != nil {
				return err
			}
			syncDirectory := s.syncDirectory
			if syncDirectory == nil {
				syncDirectory = durable.SyncDirectory
			}
			for _, createdDirectory := range s.createdDirectories {
				clean := filepath.Clean(createdDirectory)
				if createdDirectory == "" || clean == "." {
					return errors.New("hotstuff: global orderer created directory path is empty")
				}
				parent := filepath.Dir(clean)
				if parent == clean {
					continue
				}
				if syncDirectory == nil {
					return errors.New("hotstuff: global orderer directory sync is unavailable")
				}
				if err := syncDirectory(parent); err != nil {
					return fmt.Errorf("hotstuff: sync global orderer parent directory: %w", err)
				}
			}
		}
		return nil
	})
}

func truncateGlobalOrdererJournal(path string, size int64) error {
	file, err := os.OpenFile(path, os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("hotstuff: open torn global orderer WAL: %w", err)
	}
	operationErr := file.Truncate(size)
	if operationErr == nil {
		operationErr = file.Sync()
	}
	closeErr := file.Close()
	return errors.Join(
		wrapOptionalError("hotstuff: truncate global orderer WAL", operationErr),
		wrapOptionalError("hotstuff: close truncated global orderer WAL", closeErr),
	)
}

func syncGlobalOrdererDirectory(path string) error {
	if err := durable.SyncDirectory(path); err != nil {
		return fmt.Errorf("hotstuff: sync global orderer WAL directory: %w", err)
	}
	return nil
}

func (s *FileGlobalOrdererStore) syncParentDirectoryLocked() error {
	if s == nil || s.path == "" {
		return errors.New("hotstuff: global orderer WAL path is empty")
	}
	syncDirectory := s.syncDirectory
	if syncDirectory == nil {
		syncDirectory = durable.SyncDirectory
	}
	if syncDirectory == nil {
		return errors.New("hotstuff: global orderer directory sync is unavailable")
	}
	return syncDirectory(filepath.Dir(s.path))
}

func (s *FileGlobalOrdererStore) syncExistingDirectoryLocked() error {
	if err := s.syncParentDirectoryLocked(); err != nil {
		return fmt.Errorf("hotstuff: sync existing global orderer directory: %w", err)
	}
	return nil
}
