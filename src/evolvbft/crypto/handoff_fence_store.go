package crypto

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"evolvbft/evolvbft/types"
	"evolvbft/internal/durable"
)

const handoffFenceFrameVersion uint64 = 1

// HandoffFenceStore is the durable monotone guard behind an old-domain
// signer. CompareAndFence must complete before the corresponding signature is
// released. Exact replay is idempotent; a different statement for an already
// fenced domain is a hard conflict.
type HandoffFenceStore interface {
	Load(domain types.SigningDomain) (*types.HandoffFenceRecord, error)
	LoadAll() ([]types.HandoffFenceRecord, error)
	CompareAndFence(record types.HandoffFenceRecord) error
	SignIfUnfenced(domain types.SigningDomain, sign func() (types.DomainSignature, error)) (types.DomainSignature, error)
	FenceAndSign(record types.HandoffFenceRecord, sign func() (types.DomainSignature, error)) (types.DomainSignature, error)
}

type MemoryHandoffFenceStore struct {
	mu      sync.Mutex
	records map[types.SigningDomain]types.HandoffFenceRecord
}

func NewMemoryHandoffFenceStore() *MemoryHandoffFenceStore {
	return &MemoryHandoffFenceStore{records: make(map[types.SigningDomain]types.HandoffFenceRecord)}
}

func cloneHandoffFenceRecord(record types.HandoffFenceRecord) types.HandoffFenceRecord {
	record.StatementDigest = append([]byte(nil), record.StatementDigest...)
	return record
}

func handoffFenceRecordsEqual(left, right types.HandoffFenceRecord) bool {
	return left.OldDomain == right.OldDomain &&
		left.TransitionVersion == right.TransitionVersion &&
		left.ActivationRank == right.ActivationRank &&
		left.ClosingHeight == right.ClosingHeight &&
		bytes.Equal(left.StatementDigest, right.StatementDigest)
}

func (s *MemoryHandoffFenceStore) Load(domain types.SigningDomain) (*types.HandoffFenceRecord, error) {
	if s == nil {
		return nil, errors.New("handoff fence store is nil")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.records[domain]
	if !ok {
		return nil, nil
	}
	copyRecord := cloneHandoffFenceRecord(record)
	return &copyRecord, nil
}

func (s *MemoryHandoffFenceStore) LoadAll() ([]types.HandoffFenceRecord, error) {
	if s == nil {
		return nil, errors.New("handoff fence store is nil")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	records := make([]types.HandoffFenceRecord, 0, len(s.records))
	for _, record := range s.records {
		records = append(records, cloneHandoffFenceRecord(record))
	}
	return records, nil
}

func (s *MemoryHandoffFenceStore) CompareAndFence(record types.HandoffFenceRecord) error {
	if s == nil {
		return errors.New("handoff fence store is nil")
	}
	if err := types.ValidateHandoffFenceRecord(record); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.records[record.OldDomain]; ok {
		if handoffFenceRecordsEqual(existing, record) {
			return nil
		}
		return errors.New("conflicting handoff fence already exists for signing domain")
	}
	s.records[record.OldDomain] = cloneHandoffFenceRecord(record)
	return nil
}

func (s *MemoryHandoffFenceStore) SignIfUnfenced(domain types.SigningDomain, sign func() (types.DomainSignature, error)) (types.DomainSignature, error) {
	if s == nil || sign == nil {
		return types.DomainSignature{}, errors.New("handoff fence store or signing operation is unavailable")
	}
	if err := domain.Validate(); err != nil {
		return types.DomainSignature{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if record, ok := s.records[domain]; ok {
		return types.DomainSignature{}, fmt.Errorf("consensus signer is durably fenced at transition %d rank %d", record.TransitionVersion, record.ActivationRank)
	}
	return sign()
}

func (s *MemoryHandoffFenceStore) FenceAndSign(record types.HandoffFenceRecord, sign func() (types.DomainSignature, error)) (types.DomainSignature, error) {
	if s == nil || sign == nil {
		return types.DomainSignature{}, errors.New("handoff fence store or signing operation is unavailable")
	}
	if err := types.ValidateHandoffFenceRecord(record); err != nil {
		return types.DomainSignature{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.records[record.OldDomain]; ok {
		if !handoffFenceRecordsEqual(existing, record) {
			return types.DomainSignature{}, errors.New("conflicting handoff fence already exists for signing domain")
		}
	} else {
		s.records[record.OldDomain] = cloneHandoffFenceRecord(record)
	}
	return sign()
}

type handoffFenceFramePayload struct {
	Version  uint64                   `json:"version"`
	Sequence uint64                   `json:"sequence"`
	Record   types.HandoffFenceRecord `json:"record"`
}

type handoffFenceFrame struct {
	Version     uint64                   `json:"version"`
	Sequence    uint64                   `json:"sequence"`
	Record      types.HandoffFenceRecord `json:"record"`
	ChecksumHex string                   `json:"checksum_hex"`
}

// FileHandoffFenceStore is an append-only, checksummed signer journal. A torn
// final frame is truncated only after every complete frame has been validated;
// complete corruption or a conflicting second fence fails startup.
type FileHandoffFenceStore struct {
	path          string
	state         *fileHandoffFenceSharedState
	syncDirectory func(string) error
	// acquireJournalLease is injectable for lifecycle tests. In production it
	// always acquires the object-identity lease supplied by durable.
	acquireJournalLease         func(string) (durable.JournalLease, error)
	acquireExistingJournalLease func(string) (durable.JournalLease, error)
	openFile                    func(string, int, os.FileMode) (*os.File, error)
	writeFile                   func(*os.File, []byte) (int, error)
	syncFile                    func(*os.File) error
	closeFile                   func(*os.File) error
	allowEmptyJournal           bool
	// appendFailure belongs to this handle. A new handle is the explicit
	// restart/recovery cut; an existing handle that cannot confirm its append
	// outcome must not silently regain signing authority.
	appendFailure error
}

type fileHandoffFenceSharedState struct {
	mu       sync.Mutex
	loaded   bool
	sequence uint64
	records  map[types.SigningDomain]types.HandoffFenceRecord
}

var fileHandoffFenceStates sync.Map

func sharedFileHandoffFenceState(path string) *fileHandoffFenceSharedState {
	candidate := &fileHandoffFenceSharedState{records: make(map[types.SigningDomain]types.HandoffFenceRecord)}
	actual, _ := fileHandoffFenceStates.LoadOrStore(path, candidate)
	return actual.(*fileHandoffFenceSharedState)
}

func NewFileHandoffFenceStore(path string) (*FileHandoffFenceStore, error) {
	canonical, err := canonicalHandoffFencePath(path)
	if err != nil {
		return nil, err
	}
	state := sharedFileHandoffFenceState(canonical)
	// A newly opened handle is a restart/reload boundary. Invalidate the
	// process-shared cache so an externally torn or replaced journal is
	// revalidated before any signer operation proceeds.
	state.mu.Lock()
	state.loaded = false
	state.sequence = 0
	state.records = make(map[types.SigningDomain]types.HandoffFenceRecord)
	state.mu.Unlock()
	return &FileHandoffFenceStore{
		path:                        canonical,
		state:                       state,
		syncDirectory:               syncDirectory,
		acquireJournalLease:         durable.AcquireJournalLease,
		acquireExistingJournalLease: durable.AcquireExistingJournalLease,
		openFile:                    os.OpenFile,
		writeFile:                   func(file *os.File, payload []byte) (int, error) { return file.Write(payload) },
		syncFile:                    func(file *os.File) error { return file.Sync() },
		closeFile:                   func(file *os.File) error { return file.Close() },
	}, nil
}

// canonicalHandoffFencePath resolves an absolute path through the deepest
// existing prefix. The journal itself is often created lazily, so resolving
// only an existing parent is necessary for a new path. This makes relative,
// cleaned, and symlinked aliases share both the process cache and the OS lock.
func isAccessDenied(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrPermission) {
		return true
	}
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		if errors.Is(pathErr.Err, os.ErrPermission) {
			return true
		}
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && (errno == 5 || errno == syscall.Errno(0x5)) {
		return true
	}
	if strings.Contains(err.Error(), "Access is denied") {
		return true
	}
	return false
}

func resolveSymlinksSafely(path string) string {
	cur := filepath.Clean(path)
	for depth := 0; depth < 32; depth++ {
		fi, err := os.Lstat(cur)
		if err != nil {
			parent := filepath.Dir(cur)
			if parent == cur || isAccessDenied(err) {
				return cur
			}
			resolvedParent := resolveSymlinksSafely(parent)
			if resolvedParent != parent {
				cur = filepath.Join(resolvedParent, filepath.Base(cur))
				continue
			}
			return cur
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(cur)
			if err != nil {
				return cur
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(cur), target)
			}
			cur = filepath.Clean(target)
			continue
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return cur
		}
		resolvedParent := resolveSymlinksSafely(parent)
		if resolvedParent != parent {
			cur = filepath.Join(resolvedParent, filepath.Base(cur))
			continue
		}
		return cur
	}
	return cur
}

// canonicalHandoffFencePath resolves an absolute path through the deepest
// existing prefix. The journal itself is often created lazily, so resolving
// only an existing parent is necessary for a new path. This makes relative,
// cleaned, and symlinked aliases share both the process cache and the OS lock.
func canonicalHandoffFencePath(path string) (string, error) {
	clean := filepath.Clean(path)
	if path == "" || clean == "." {
		return "", errors.New("handoff fence journal path is empty")
	}
	absolute, err := filepath.Abs(clean)
	if err != nil {
		return "", fmt.Errorf("resolve handoff fence journal path: %w", err)
	}
	absolute = filepath.Clean(absolute)
	var suffix []string
	cursor := absolute
	for {
		if _, err := os.Lstat(cursor); err == nil {
			resolved, err := filepath.EvalSymlinks(cursor)
			if err != nil {
				if isAccessDenied(err) {
					resolved = resolveSymlinksSafely(cursor)
				} else {
					return "", fmt.Errorf("resolve handoff fence journal symlinks: %w", err)
				}
			}
			for index := len(suffix) - 1; index >= 0; index-- {
				resolved = filepath.Join(resolved, suffix[index])
			}
			return filepath.Clean(resolved), nil
		} else if !errors.Is(err, os.ErrNotExist) {
			if isAccessDenied(err) {
				resolved := resolveSymlinksSafely(cursor)
				for index := len(suffix) - 1; index >= 0; index-- {
					resolved = filepath.Join(resolved, suffix[index])
				}
				return filepath.Clean(resolved), nil
			}
			return "", fmt.Errorf("inspect handoff fence journal path: %w", err)
		}
		parent := filepath.Dir(cursor)
		if parent == cursor {
			return "", errors.New("handoff fence journal path has no existing ancestor")
		}
		suffix = append(suffix, filepath.Base(cursor))
		cursor = parent
	}
}

func (s *FileHandoffFenceStore) Load(domain types.SigningDomain) (*types.HandoffFenceRecord, error) {
	if s == nil {
		return nil, errors.New("handoff fence store is nil")
	}
	var result *types.HandoffFenceRecord
	err := s.withLockedJournalMode(false, func() error {
		record, ok := s.state.records[domain]
		if !ok {
			return nil
		}
		copyRecord := cloneHandoffFenceRecord(record)
		result = &copyRecord
		return nil
	})
	return result, err
}

func (s *FileHandoffFenceStore) LoadAll() ([]types.HandoffFenceRecord, error) {
	if s == nil {
		return nil, errors.New("handoff fence store is nil")
	}
	var records []types.HandoffFenceRecord
	err := s.withLockedJournalMode(false, func() error {
		records = make([]types.HandoffFenceRecord, 0, len(s.state.records))
		for _, record := range s.state.records {
			records = append(records, cloneHandoffFenceRecord(record))
		}
		return nil
	})
	return records, err
}

// withLockedJournal is the handoff fence's process and cross-process
// linearization point. Every operation reloads the complete durable prefix
// while holding the OS lease so independently opened handles cannot allocate
// from stale sequence state or sign against stale fence state.
func (s *FileHandoffFenceStore) withLockedJournal(action func() error) (err error) {
	return s.withLockedJournalMode(true, action)
}

func (s *FileHandoffFenceStore) withLockedJournalMode(createJournal bool, action func() error) (err error) {
	if s == nil || s.state == nil {
		return errors.New("handoff fence store is nil")
	}
	if action == nil {
		return errors.New("handoff fence journal action is nil")
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if s.appendFailure != nil {
		return s.appendFailure
	}
	if createJournal {
		// Keep the directory chain crash-consistent before creating the lock
		// sidecar or journal. The sidecar itself is not the logical fence record.
		if err := ensureDurableDirectory(filepath.Dir(s.path)); err != nil {
			return err
		}
	}
	acquireLease := s.acquireJournalLease
	if !createJournal {
		acquireLease = s.acquireExistingJournalLease
	}
	if acquireLease == nil {
		if createJournal {
			acquireLease = durable.AcquireJournalLease
		} else {
			acquireLease = durable.AcquireExistingJournalLease
		}
	}
	lease, err := acquireLease(s.path)
	if err != nil {
		var missing *durable.JournalNotFoundError
		if !createJournal && errors.As(err, &missing) {
			if missing.CleanupErr == nil {
				lease = missing.TakeHeldLease()
				if lease == nil {
					s.appendFailure = errors.New("handoff fence journal missing lease was not retained")
					return errors.Join(err, s.appendFailure)
				}
			} else {
				s.appendFailure = fmt.Errorf("handoff fence journal lease cleanup is uncertain: %w", missing.CleanupErr)
				return errors.Join(err, s.appendFailure)
			}
		} else {
			wrapped := fmt.Errorf("acquire handoff fence journal lease: %w", err)
			s.appendFailure = wrapped
			return wrapped
		}
	}
	if created, ok := lease.(interface{ CreatedJournal() bool }); ok {
		// Keep this per-handle marker across cooperative operations. The lease
		// creates a zero-length journal before the first operation can know
		// whether it is read-only; a new handle still rejects an unexplained
		// pre-existing empty journal at restart.
		s.allowEmptyJournal = s.allowEmptyJournal || created.CreatedJournal()
	}
	defer func() {
		if releaseErr := lease.Close(); releaseErr != nil {
			releaseErr = fmt.Errorf("release handoff fence journal lease: %w", releaseErr)
			// A failed unlock or close makes the lifecycle outcome uncertain. The
			// handle must never regain signing authority, even if the action
			// itself returned an error or released a candidate signature.
			s.appendFailure = releaseErr
			if err == nil {
				err = releaseErr
			} else {
				err = errors.Join(err, releaseErr)
			}
		}
	}()
	// Never trust a cache populated before another handle or process acquired
	// the lease. The shared state only avoids duplicate in-process maps; the
	// journal is the authority.
	s.state.loaded = false
	s.state.sequence = 0
	s.state.records = make(map[types.SigningDomain]types.HandoffFenceRecord)
	if err := s.loadLocked(); err != nil {
		return err
	}
	// An already-visible frame must establish a fresh file-sync and
	// directory-sync boundary before an exact retry or signature can be
	// eligible. Repeating this after every reload also detects an append made by
	// another process whose descriptor outcome was uncertain.
	if len(s.state.records) > 0 {
		if err := s.confirmJournalDurabilityLocked(); err != nil {
			s.appendFailure = fmt.Errorf("handoff fence journal durability is uncertain: %w", err)
			return s.appendFailure
		}
	}
	return action()
}

func (s *FileHandoffFenceStore) loadLocked() error {
	if s.appendFailure != nil {
		return s.appendFailure
	}
	if s.state.loaded {
		return nil
	}
	payload, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.state.records = make(map[types.SigningDomain]types.HandoffFenceRecord)
		s.state.sequence = 0
		s.state.loaded = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("read handoff fence journal: %w", err)
	}
	if len(payload) == 0 && !s.allowEmptyJournal {
		return errors.New("handoff fence journal is empty")
	}
	if len(payload) == 0 {
		s.state.records = make(map[types.SigningDomain]types.HandoffFenceRecord)
		s.state.sequence = 0
		s.state.loaded = true
		return nil
	}
	complete := payload
	tornTail := false
	if payload[len(payload)-1] != '\n' {
		lastNewline := bytes.LastIndexByte(payload, '\n')
		if lastNewline < 0 {
			return errors.New("handoff fence journal contains only a torn frame")
		}
		complete = payload[:lastNewline+1]
		tornTail = true
	}
	records := make(map[types.SigningDomain]types.HandoffFenceRecord)
	var previousSequence uint64
	for lineNumber, line := range bytes.Split(complete, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var frame handoffFenceFrame
		if err := json.Unmarshal(line, &frame); err != nil {
			return fmt.Errorf("decode handoff fence frame %d: %w", lineNumber+1, err)
		}
		if frame.Version != handoffFenceFrameVersion || frame.Sequence == 0 || (previousSequence == 0 && frame.Sequence != 1) || (previousSequence != 0 && frame.Sequence != previousSequence+1) {
			return fmt.Errorf("handoff fence frame %d has invalid version or sequence", lineNumber+1)
		}
		if err := types.ValidateHandoffFenceRecord(frame.Record); err != nil {
			return fmt.Errorf("handoff fence frame %d is invalid: %w", lineNumber+1, err)
		}
		canonical, err := json.Marshal(handoffFenceFramePayload{Version: frame.Version, Sequence: frame.Sequence, Record: frame.Record})
		if err != nil {
			return err
		}
		digest := sha256.Sum256(canonical)
		provided, err := hex.DecodeString(frame.ChecksumHex)
		if err != nil || !bytes.Equal(provided, digest[:]) {
			return fmt.Errorf("handoff fence frame %d checksum mismatch", lineNumber+1)
		}
		if existing, duplicate := records[frame.Record.OldDomain]; duplicate && !handoffFenceRecordsEqual(existing, frame.Record) {
			return fmt.Errorf("handoff fence frame %d conflicts with an earlier domain fence", lineNumber+1)
		}
		records[frame.Record.OldDomain] = cloneHandoffFenceRecord(frame.Record)
		previousSequence = frame.Sequence
	}
	if previousSequence == 0 {
		return errors.New("handoff fence journal has no complete frame")
	}
	if tornTail {
		if err := truncateAndSyncFile(s.path, int64(len(complete))); err != nil {
			return err
		}
	}
	s.state.records = records
	s.state.sequence = previousSequence
	s.state.loaded = true
	return nil
}

func (s *FileHandoffFenceStore) reconcileAfterAppendFailureLocked(cause error) error {
	// A write, file sync, close, or directory sync error leaves the append
	// outcome uncertain. Re-read the complete journal instead of relying on the
	// pre-append cache. If a complete frame is present, reopen and sync the file
	// and then repeat the directory sync before making the frame usable for an
	// exact retry.
	s.state.loaded = false
	s.state.sequence = 0
	s.state.records = make(map[types.SigningDomain]types.HandoffFenceRecord)
	if err := s.loadLocked(); err != nil {
		s.appendFailure = fmt.Errorf("handoff fence journal append outcome is uncertain: reconcile: %w", err)
		return errors.Join(cause, s.appendFailure)
	}
	if len(s.state.records) == 0 {
		s.appendFailure = errors.New("handoff fence journal append outcome is uncertain: no complete frame to recover")
		return errors.Join(cause, s.appendFailure)
	}
	if err := s.confirmJournalDurabilityLocked(); err != nil {
		s.appendFailure = fmt.Errorf("handoff fence journal append outcome is uncertain: file durability: %w", err)
		return errors.Join(cause, s.appendFailure)
	}
	return cause
}

func (s *FileHandoffFenceStore) CompareAndFence(record types.HandoffFenceRecord) error {
	if s == nil || s.state == nil {
		return errors.New("handoff fence store is nil")
	}
	if err := types.ValidateHandoffFenceRecord(record); err != nil {
		return err
	}
	return s.withLockedJournal(func() error {
		return s.compareAndFenceLocked(record)
	})
}

func (s *FileHandoffFenceStore) compareAndFenceLocked(record types.HandoffFenceRecord) error {
	if err := s.loadLocked(); err != nil {
		return err
	}
	if existing, ok := s.state.records[record.OldDomain]; ok {
		if handoffFenceRecordsEqual(existing, record) {
			return nil
		}
		return errors.New("conflicting handoff fence already exists for signing domain")
	}
	if err := ensureDurableDirectory(filepath.Dir(s.path)); err != nil {
		return err
	}
	sequence := s.state.sequence + 1
	payload := handoffFenceFramePayload{Version: handoffFenceFrameVersion, Sequence: sequence, Record: cloneHandoffFenceRecord(record)}
	canonical, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(canonical)
	frameBytes, err := json.Marshal(handoffFenceFrame{Version: payload.Version, Sequence: sequence, Record: payload.Record, ChecksumHex: hex.EncodeToString(digest[:])})
	if err != nil {
		return err
	}
	openFn := s.openFile
	if openFn == nil {
		openFn = os.OpenFile
	}
	file, err := openFn(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open handoff fence journal: %w", err)
	}
	writeFn := s.writeFile
	if writeFn == nil {
		writeFn = func(file *os.File, payload []byte) (int, error) { return file.Write(payload) }
	}
	syncFn := s.syncFile
	if syncFn == nil {
		syncFn = func(file *os.File) error { return file.Sync() }
	}
	closeFn := s.closeFile
	if closeFn == nil {
		closeFn = func(file *os.File) error { return file.Close() }
	}
	frameLine := append(append([]byte(nil), frameBytes...), '\n')
	writeErr := error(nil)
	if written, err := writeFn(file, frameLine); err != nil {
		writeErr = err
	} else if written != len(frameLine) {
		writeErr = io.ErrShortWrite
	} else if err := syncFn(file); err != nil {
		writeErr = err
	}
	closeErr := closeFn(file)
	if writeErr != nil {
		cause := fmt.Errorf("persist handoff fence: %w", writeErr)
		if closeErr != nil {
			cause = errors.Join(cause, fmt.Errorf("close handoff fence journal: %w", closeErr))
		}
		return s.reconcileAfterAppendFailureLocked(cause)
	}
	if closeErr != nil {
		return s.reconcileAfterAppendFailureLocked(fmt.Errorf("close handoff fence journal: %w", closeErr))
	}
	if sequence == 1 {
		directorySyncFn := s.syncDirectory
		if directorySyncFn == nil {
			directorySyncFn = syncDirectory
		}
		if err := directorySyncFn(filepath.Dir(s.path)); err != nil {
			return s.reconcileAfterAppendFailureLocked(err)
		}
	}
	s.state.records[record.OldDomain] = cloneHandoffFenceRecord(record)
	s.state.sequence = sequence
	return nil
}

// confirmJournalDurabilityLocked establishes a fresh local durability boundary
// for a frame that is already visible in the journal. It deliberately reopens
// the file instead of trusting the descriptor whose Sync/Close result was
// uncertain, then syncs the containing directory before returning success.
func (s *FileHandoffFenceStore) confirmJournalDurabilityLocked() error {
	openFn := s.openFile
	if openFn == nil {
		openFn = os.OpenFile
	}
	file, err := openFn(s.path, os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("reopen handoff fence journal: %w", err)
	}
	syncFn := s.syncFile
	if syncFn == nil {
		syncFn = func(file *os.File) error { return file.Sync() }
	}
	closeFn := s.closeFile
	if closeFn == nil {
		closeFn = func(file *os.File) error { return file.Close() }
	}
	syncErr := syncFn(file)
	closeErr := closeFn(file)
	if syncErr != nil && closeErr != nil {
		return errors.Join(fmt.Errorf("sync reopened handoff fence journal: %w", syncErr), fmt.Errorf("close reopened handoff fence journal: %w", closeErr))
	}
	if syncErr != nil {
		return fmt.Errorf("sync reopened handoff fence journal: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close reopened handoff fence journal: %w", closeErr)
	}
	directorySyncFn := s.syncDirectory
	if directorySyncFn == nil {
		directorySyncFn = syncDirectory
	}
	if err := directorySyncFn(filepath.Dir(s.path)); err != nil {
		return fmt.Errorf("sync reopened handoff fence directory: %w", err)
	}
	return nil
}

func (s *FileHandoffFenceStore) SignIfUnfenced(domain types.SigningDomain, sign func() (types.DomainSignature, error)) (types.DomainSignature, error) {
	if s == nil || s.state == nil || sign == nil {
		return types.DomainSignature{}, errors.New("handoff fence store or signing operation is unavailable")
	}
	if err := domain.Validate(); err != nil {
		return types.DomainSignature{}, err
	}
	var signature types.DomainSignature
	err := s.withLockedJournalMode(false, func() error {
		if record, ok := s.state.records[domain]; ok {
			return fmt.Errorf("consensus signer is durably fenced at transition %d rank %d", record.TransitionVersion, record.ActivationRank)
		}
		var err error
		signature, err = sign()
		return err
	})
	if err != nil {
		return types.DomainSignature{}, err
	}
	return signature, err
}

func (s *FileHandoffFenceStore) FenceAndSign(record types.HandoffFenceRecord, sign func() (types.DomainSignature, error)) (types.DomainSignature, error) {
	if s == nil || s.state == nil || sign == nil {
		return types.DomainSignature{}, errors.New("handoff fence store or signing operation is unavailable")
	}
	if err := types.ValidateHandoffFenceRecord(record); err != nil {
		return types.DomainSignature{}, err
	}
	var signature types.DomainSignature
	err := s.withLockedJournal(func() error {
		if err := s.compareAndFenceLocked(record); err != nil {
			return err
		}
		var err error
		signature, err = sign()
		return err
	})
	if err != nil {
		return types.DomainSignature{}, err
	}
	return signature, err
}

func truncateAndSyncFile(path string, size int64) error {
	file, err := os.OpenFile(path, os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open torn handoff fence journal: %w", err)
	}
	operationErr := file.Truncate(size)
	if operationErr == nil {
		operationErr = file.Sync()
	}
	closeErr := file.Close()
	if operationErr != nil {
		if closeErr != nil {
			return errors.Join(
				fmt.Errorf("truncate torn handoff fence journal: %w", operationErr),
				fmt.Errorf("close torn handoff fence journal: %w", closeErr),
			)
		}
		return fmt.Errorf("truncate torn handoff fence journal: %w", operationErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close truncated handoff fence journal: %w", closeErr)
	}
	return nil
}

// ensureDurableDirectory creates the complete directory chain and syncs every
// newly created component from leaf to the nearest pre-existing ancestor. The
// platform implementation of syncDirectory must return an error when it
// cannot establish a real durability boundary; a Windows no-op is forbidden.
func ensureDurableDirectory(path string) error {
	clean := filepath.Clean(path)
	if path == "" {
		return errors.New("handoff fence directory path is empty")
	}
	missing := make([]string, 0)
	cursor := clean
	for {
		_, err := os.Stat(cursor)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("stat handoff fence directory: %w", err)
		}
		missing = append(missing, cursor)
		parent := filepath.Dir(cursor)
		if parent == cursor {
			break
		}
		cursor = parent
	}
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return fmt.Errorf("create handoff fence directory: %w", err)
	}
	if len(missing) == 0 {
		if err := syncDirectory(clean); err != nil {
			return err
		}
		return nil
	}
	for _, directory := range missing {
		if err := syncDirectory(directory); err != nil {
			return err
		}
		parent := filepath.Dir(directory)
		if parent != directory {
			if err := syncDirectory(parent); err != nil {
				return err
			}
		}
	}
	return nil
}
