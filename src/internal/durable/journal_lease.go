package durable

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

// JournalLease is the cross-process serialization point for one durable
// journal. The sidecar file remains on disk, while the operating system lock
// is released automatically if the owning process exits unexpectedly.
//
// Callers intentionally receive only this small capability. They cannot
// inspect or replace the lock file and must close it through the same
// idempotent lifecycle used by every safety journal.
type JournalLease interface {
	Close() error
}

// JournalNotFoundError reports that no journal object exists after the
// bootstrap sidecar was acquired. It preserves os.ErrNotExist for callers
// that can safely treat a missing object as an empty read, while exposing
// cleanup errors so they cannot be mistaken for a clean absence.
type JournalNotFoundError struct {
	Path       string
	Cause      error
	CleanupErr error
	heldLease  JournalLease
}

const journalProvenanceFormatVersion uint64 = 1

// journalProvenance is a small, checksummed-by-filesystem sidecar that keeps
// the creation cut visible after the lease that created the journal is gone.
// The journal path and object identity bind the sidecar to one object; a
// replacement at the same path therefore cannot silently inherit stale
// directory authority.
type journalProvenance struct {
	FormatVersion      uint64   `json:"format_version"`
	JournalPath        string   `json:"journal_path"`
	JournalIdentity    string   `json:"journal_identity"`
	CreatedDirectories []string `json:"created_directories"`
}

func (e *JournalNotFoundError) Error() string {
	if e == nil {
		return "durable: journal not found"
	}
	if e.CleanupErr != nil {
		return fmt.Sprintf("durable: journal %q not found; cleanup: %v", e.Path, e.CleanupErr)
	}
	if e.Cause != nil {
		return fmt.Sprintf("durable: journal %q not found: %v", e.Path, e.Cause)
	}
	return fmt.Sprintf("durable: journal %q not found", e.Path)
}

func (e *JournalNotFoundError) Unwrap() []error {
	if e == nil {
		return nil
	}
	causes := []error{os.ErrNotExist}
	if e.Cause != nil {
		causes = append(causes, e.Cause)
	}
	if e.CleanupErr != nil {
		causes = append(causes, e.CleanupErr)
	}
	return causes
}

// TakeHeldLease transfers the missing-file bootstrap lease to the caller.
// AcquireExistingJournalLease uses this only when the journal is still absent
// after the sidecar was acquired; the caller must close the returned lease
// after its read/signing action so a creator cannot pass the bootstrap window.
func (e *JournalNotFoundError) TakeHeldLease() JournalLease {
	if e == nil {
		return nil
	}
	lease := e.heldLease
	e.heldLease = nil
	return lease
}

type journalLease struct {
	// file is the journal object itself. Locking this handle, rather than only
	// a path-derived sidecar, makes hard-link, reparse-point, and 8.3 aliases
	// contend on the same operating-system file object.
	file          *os.File
	bootstrapFile *os.File
	created       bool
	// createdDirectories contains the directory components that had to be
	// published before the journal object could be created.  The entries are
	// ordered from the leaf towards the nearest pre-existing ancestor.  A
	// first frame must sync the journal's containing directory and each parent
	// entry named by this list; os.Stat after the lease is acquired cannot
	// recover this provenance.
	createdDirectories []string
	releaseOnce        sync.Once
	releaseErr         error
}

// These narrow hooks keep acquisition/release cleanup testable without
// weakening the production path. They are package variables rather than
// fields on JournalLease so callers cannot replace the lock implementation.
var (
	journalLeaseOpenFile   = func(path string, flag int, perm os.FileMode) (*os.File, error) { return os.OpenFile(path, flag, perm) }
	journalLeaseLockFile   = lockJournalFile
	journalLeaseUnlockFile = unlockJournalFile
	journalLeaseCloseFile  = func(file *os.File) error { return file.Close() }
)

const journalProvenanceSuffix = ".provenance"

func journalProvenancePath(cleanPath string) string {
	return cleanPath + journalProvenanceSuffix
}

func journalObjectIdentity(file *os.File) (string, error) {
	if file == nil {
		return "", errors.New("durable: journal identity handle is nil")
	}
	return journalObjectIdentityPlatform(file)
}

func verifyJournalObjectIdentity(cleanPath string, file *os.File) (string, error) {
	if cleanPath == "" || filepath.Clean(cleanPath) == "." {
		return "", errors.New("durable: journal path is empty")
	}
	if file == nil {
		return "", errors.New("durable: journal identity handle is nil")
	}
	pathInfo, err := os.Stat(cleanPath)
	if err != nil {
		return "", fmt.Errorf("durable: stat journal path for identity: %w", err)
	}
	fileInfo, err := file.Stat()
	if err != nil {
		return "", fmt.Errorf("durable: stat journal handle for identity: %w", err)
	}
	if !os.SameFile(pathInfo, fileInfo) {
		return "", errors.New("durable: journal path was replaced after identity lock")
	}
	return journalObjectIdentity(file)
}

func rejectJournalSymlink(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("durable: inspect journal path: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("durable: journal path is a symlink")
	}
	return nil
}

func validateJournalProvenance(provenance journalProvenance, cleanPath, identity string) ([]string, error) {
	if provenance.FormatVersion != journalProvenanceFormatVersion {
		return nil, fmt.Errorf("durable: unsupported journal provenance version %d", provenance.FormatVersion)
	}
	if provenance.JournalPath != cleanPath {
		return nil, errors.New("durable: journal provenance path does not match journal")
	}
	if provenance.JournalIdentity == "" || provenance.JournalIdentity != identity {
		return nil, errors.New("durable: journal provenance identity does not match journal")
	}
	if len(provenance.CreatedDirectories) == 0 {
		return nil, errors.New("durable: journal provenance has no created directory chain")
	}
	want := filepath.Dir(cleanPath)
	seen := make(map[string]struct{}, len(provenance.CreatedDirectories))
	for index, directory := range provenance.CreatedDirectories {
		cleanDirectory := filepath.Clean(directory)
		if directory == "" || cleanDirectory == "." || cleanDirectory != directory {
			return nil, fmt.Errorf("durable: journal provenance directory %d is not clean", index)
		}
		if cleanDirectory != want {
			return nil, fmt.Errorf("durable: journal provenance directory %d is not the expected ancestor", index)
		}
		if _, exists := seen[cleanDirectory]; exists {
			return nil, errors.New("durable: journal provenance directory chain repeats an entry")
		}
		seen[cleanDirectory] = struct{}{}
		parent := filepath.Dir(cleanDirectory)
		if parent == cleanDirectory {
			break
		}
		want = parent
	}
	return append([]string(nil), provenance.CreatedDirectories...), nil
}

func loadJournalProvenance(cleanPath string, file *os.File) ([]string, error) {
	identity, err := journalObjectIdentity(file)
	if err != nil {
		return nil, err
	}
	path := journalProvenancePath(cleanPath)
	if info, lstatErr := os.Lstat(path); lstatErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("durable: journal provenance sidecar is a symlink")
		}
	} else if !errors.Is(lstatErr, os.ErrNotExist) {
		return nil, fmt.Errorf("durable: inspect journal provenance sidecar: %w", lstatErr)
	}
	payload, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("durable: read journal provenance sidecar: %w", err)
	}
	if len(payload) == 0 {
		return nil, errors.New("durable: journal provenance sidecar is empty")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var provenance journalProvenance
	if err := decoder.Decode(&provenance); err != nil {
		return nil, fmt.Errorf("durable: decode journal provenance sidecar: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("durable: journal provenance sidecar has trailing data")
		}
		return nil, fmt.Errorf("durable: journal provenance sidecar has trailing data: %w", err)
	}
	return validateJournalProvenance(provenance, cleanPath, identity)
}

func writeJournalProvenance(cleanPath string, file *os.File, createdDirectories []string) error {
	if len(createdDirectories) == 0 {
		return nil
	}
	identity, err := verifyJournalObjectIdentity(cleanPath, file)
	if err != nil {
		return err
	}
	provenance := journalProvenance{
		FormatVersion:      journalProvenanceFormatVersion,
		JournalPath:        cleanPath,
		JournalIdentity:    identity,
		CreatedDirectories: append([]string(nil), createdDirectories...),
	}
	if _, err := validateJournalProvenance(provenance, cleanPath, identity); err != nil {
		return err
	}
	path := journalProvenancePath(cleanPath)
	if info, lstatErr := os.Lstat(path); lstatErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("durable: journal provenance sidecar is a symlink")
		}
		return errors.New("durable: journal provenance sidecar already exists")
	} else if !errors.Is(lstatErr, os.ErrNotExist) {
		return fmt.Errorf("durable: inspect journal provenance sidecar: %w", lstatErr)
	}
	payload, err := json.Marshal(provenance)
	if err != nil {
		return fmt.Errorf("durable: encode journal provenance sidecar: %w", err)
	}
	sidecar, err := journalLeaseOpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("durable: create journal provenance sidecar: %w", err)
	}
	writeErr := error(nil)
	if _, err := sidecar.Write(append(payload, '\n')); err != nil {
		writeErr = err
	} else if err := sidecar.Sync(); err != nil {
		writeErr = err
	}
	closeErr := journalLeaseCloseFile(sidecar)
	if writeErr != nil || closeErr != nil {
		return errors.Join(
			wrapJournalLeaseError("durable: persist journal provenance sidecar", writeErr),
			wrapJournalLeaseError("durable: close journal provenance sidecar", closeErr),
		)
	}
	return nil
}

func orphanedJournalProvenance(cleanPath string) error {
	path := journalProvenancePath(cleanPath)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("durable: inspect orphaned journal provenance: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("durable: orphaned journal provenance is a symlink")
	}
	return errors.New("durable: journal provenance exists without journal")
}

func wrapJournalLeaseError(prefix string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", prefix, err)
}

// AcquireJournalLease acquires the exclusive lease for journalPath.  The
// lease is held until Close is called.
func AcquireJournalLease(journalPath string) (JournalLease, error) {
	return acquireJournalLease(journalPath, true)
}

// AcquireExistingJournalLease acquires the object-identity lease without
// creating the journal. It is used by read-only safety paths so inspecting a
// missing journal cannot publish an empty file. If a creator is racing with
// this call, the bootstrap sidecar is acquired and the journal is rechecked
// before returning.
func AcquireExistingJournalLease(journalPath string) (JournalLease, error) {
	return acquireJournalLease(journalPath, false)
}

// AcquireJournalBootstrapLease reserves the missing-journal creation window
// without materializing the journal object.  It is intended for coordination
// code that must hold the same bootstrap lock as AcquireJournalLease while a
// creator is still deciding what first frame to publish (for example, a
// cross-process test or an external transaction coordinator).  If the object
// already exists while the bootstrap lock is held, the returned lease also
// locks that concrete object identity before releasing the bootstrap window.
func AcquireJournalBootstrapLease(journalPath string) (JournalLease, error) {
	cleanPath := filepath.Clean(journalPath)
	if journalPath == "" || cleanPath == "." {
		return nil, errors.New("durable: journal path is empty")
	}
	if err := rejectJournalSymlink(cleanPath); err != nil {
		return nil, err
	}
	lockPath, err := journalBootstrapLockPath(cleanPath)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, fmt.Errorf("durable: create journal-lock directory: %w", err)
	}
	bootstrapFile, err := journalLeaseOpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("durable: open journal lock: %w", err)
	}
	if err := journalLeaseLockFile(bootstrapFile); err != nil {
		return nil, closeAcquisitionFailure("journal bootstrap lock after lock failure", bootstrapFile, fmt.Errorf("durable: lock journal bootstrap: %w", err))
	}
	journalFile, openErr := journalLeaseOpenFile(cleanPath, os.O_RDWR, 0o600)
	if errors.Is(openErr, os.ErrNotExist) {
		return &journalLease{bootstrapFile: bootstrapFile}, nil
	}
	if openErr != nil {
		return nil, cleanupAcquisitionFailure(fmt.Errorf("durable: open existing journal: %w", openErr), acquiredLeaseFile{name: "journal bootstrap", file: bootstrapFile, locked: true})
	}
	if err := journalLeaseLockFile(journalFile); err != nil {
		return nil, cleanupAcquisitionFailure(fmt.Errorf("durable: lock journal: %w", err), acquiredLeaseFile{name: "journal", file: journalFile}, acquiredLeaseFile{name: "journal bootstrap", file: bootstrapFile, locked: true})
	}
	if _, err := verifyJournalObjectIdentity(cleanPath, journalFile); err != nil {
		return nil, cleanupAcquisitionFailure(err, acquiredLeaseFile{name: "journal", file: journalFile, locked: true}, acquiredLeaseFile{name: "journal bootstrap", file: bootstrapFile, locked: true})
	}
	return &journalLease{file: journalFile, bootstrapFile: bootstrapFile}, nil
}

func acquireJournalLease(journalPath string, create bool) (JournalLease, error) {
	cleanPath := filepath.Clean(journalPath)
	if journalPath == "" || cleanPath == "." {
		return nil, errors.New("durable: journal path is empty")
	}
	if err := rejectJournalSymlink(cleanPath); err != nil {
		return nil, err
	}
	// Existing journals are locked by object identity. A sidecar is needed
	// only for the missing-file bootstrap race; it is retained in the lease
	// until Close so no alias can observe the transition half-complete.
	journalFile, err := journalLeaseOpenFile(cleanPath, os.O_RDWR, 0o600)
	if err == nil {
		if err := journalLeaseLockFile(journalFile); err != nil {
			return nil, closeAcquisitionFailure("journal after lock failure", journalFile, fmt.Errorf("durable: lock journal: %w", err))
		}
		if _, identityErr := verifyJournalObjectIdentity(cleanPath, journalFile); identityErr != nil {
			return nil, cleanupAcquisitionFailure(identityErr, acquiredLeaseFile{name: "journal", file: journalFile, locked: true})
		}
		createdDirectories, provenanceErr := loadJournalProvenance(cleanPath, journalFile)
		if provenanceErr != nil {
			return nil, cleanupAcquisitionFailure(provenanceErr, acquiredLeaseFile{name: "journal", file: journalFile, locked: true})
		}
		return &journalLease{file: journalFile, createdDirectories: createdDirectories}, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("durable: open journal: %w", err)
	}
	if !create {
		return acquireExistingJournalAfterBootstrap(cleanPath)
	}
	lockPath, err := journalBootstrapLockPath(cleanPath)
	if err != nil {
		return nil, err
	}
	createdDirectories, err := missingDirectoryChain(filepath.Dir(cleanPath))
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, fmt.Errorf("durable: create journal-lock directory: %w", err)
	}
	bootstrapFile, err := journalLeaseOpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("durable: open journal lock: %w", err)
	}
	if err := journalLeaseLockFile(bootstrapFile); err != nil {
		return nil, closeAcquisitionFailure("journal bootstrap lock after lock failure", bootstrapFile, fmt.Errorf("durable: lock journal bootstrap: %w", err))
	}
	if err := orphanedJournalProvenance(cleanPath); err != nil {
		return nil, cleanupAcquisitionFailure(err, acquiredLeaseFile{name: "journal bootstrap", file: bootstrapFile, locked: true})
	}
	// O_CREATE alone cannot establish creation provenance: a non-cooperating
	// writer may have published the object after the initial missing check but
	// before this sidecar was acquired.  First try O_EXCL, then open the
	// already-existing object without claiming that this lease created it.
	journalFile, err = journalLeaseOpenFile(cleanPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	created := err == nil
	if errors.Is(err, os.ErrExist) {
		journalFile, err = journalLeaseOpenFile(cleanPath, os.O_RDWR, 0o600)
	}
	if err != nil {
		return nil, cleanupAcquisitionFailure(
			fmt.Errorf("durable: create or open journal: %w", err),
			acquiredLeaseFile{name: "journal bootstrap", file: bootstrapFile, locked: true},
		)
	}
	if err := journalLeaseLockFile(journalFile); err != nil {
		return nil, cleanupAcquisitionFailure(
			fmt.Errorf("durable: lock journal: %w", err),
			acquiredLeaseFile{name: "journal", file: journalFile},
			acquiredLeaseFile{name: "journal bootstrap", file: bootstrapFile, locked: true},
		)
	}
	if _, identityErr := verifyJournalObjectIdentity(cleanPath, journalFile); identityErr != nil {
		return nil, cleanupAcquisitionFailure(identityErr,
			acquiredLeaseFile{name: "journal", file: journalFile, locked: true},
			acquiredLeaseFile{name: "journal bootstrap", file: bootstrapFile, locked: true},
		)
	} else if created {
		if err := writeJournalProvenance(cleanPath, journalFile, createdDirectories); err != nil {
			return nil, cleanupAcquisitionFailure(err,
				acquiredLeaseFile{name: "journal", file: journalFile, locked: true},
				acquiredLeaseFile{name: "journal bootstrap", file: bootstrapFile, locked: true},
			)
		}
	} else if _, provenanceErr := loadJournalProvenance(cleanPath, journalFile); provenanceErr != nil {
		return nil, cleanupAcquisitionFailure(provenanceErr,
			acquiredLeaseFile{name: "journal", file: journalFile, locked: true},
			acquiredLeaseFile{name: "journal bootstrap", file: bootstrapFile, locked: true},
		)
	}
	return &journalLease{file: journalFile, bootstrapFile: bootstrapFile, created: created, createdDirectories: createdDirectories}, nil
}

func acquireExistingJournalAfterBootstrap(cleanPath string) (JournalLease, error) {
	lockPath, err := journalBootstrapLockPath(cleanPath)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, fmt.Errorf("durable: create journal-lock directory: %w", err)
	}
	bootstrapFile, err := journalLeaseOpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("durable: open journal lock: %w", err)
	}
	if err := journalLeaseLockFile(bootstrapFile); err != nil {
		return nil, closeAcquisitionFailure("journal bootstrap after lock failure", bootstrapFile, fmt.Errorf("durable: lock journal bootstrap: %w", err))
	}
	journalFile, err := journalLeaseOpenFile(cleanPath, os.O_RDWR, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if provenanceErr := orphanedJournalProvenance(cleanPath); provenanceErr != nil {
				return nil, cleanupAcquisitionFailure(provenanceErr, acquiredLeaseFile{name: "journal bootstrap", file: bootstrapFile, locked: true})
			}
			return nil, &JournalNotFoundError{
				Path:      cleanPath,
				Cause:     err,
				heldLease: &journalLease{bootstrapFile: bootstrapFile},
			}
		}
		cleanupErr := cleanupAcquisitionFiles(
			acquiredLeaseFile{name: "journal bootstrap", file: bootstrapFile, locked: true},
		)
		cause := fmt.Errorf("durable: open existing journal: %w", err)
		if cleanupErr != nil {
			return nil, errors.Join(cause, cleanupErr)
		}
		return nil, cause
	}
	if err := journalLeaseLockFile(journalFile); err != nil {
		return nil, cleanupAcquisitionFailure(
			fmt.Errorf("durable: lock existing journal: %w", err),
			acquiredLeaseFile{name: "journal", file: journalFile},
			acquiredLeaseFile{name: "journal bootstrap", file: bootstrapFile, locked: true},
		)
	}
	if _, identityErr := verifyJournalObjectIdentity(cleanPath, journalFile); identityErr != nil {
		return nil, cleanupAcquisitionFailure(identityErr,
			acquiredLeaseFile{name: "journal", file: journalFile, locked: true},
			acquiredLeaseFile{name: "journal bootstrap", file: bootstrapFile, locked: true},
		)
	}
	createdDirectories, provenanceErr := loadJournalProvenance(cleanPath, journalFile)
	if provenanceErr != nil {
		return nil, cleanupAcquisitionFailure(provenanceErr,
			acquiredLeaseFile{name: "journal", file: journalFile, locked: true},
			acquiredLeaseFile{name: "journal bootstrap", file: bootstrapFile, locked: true},
		)
	}
	return &journalLease{file: journalFile, bootstrapFile: bootstrapFile, createdDirectories: createdDirectories}, nil
}

const journalBootstrapLockName = ".evolvbft-journal-bootstrap.lock"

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
	return false
}

// journalBootstrapLockPath returns a stable parent-directory lock for the
// missing-file bootstrap window. Resolving the existing parent makes symlink,
// reparse-point, and 8.3 parent aliases contend on one sidecar; a fixed name
// also keeps aliases of a still-missing final journal component together.
func journalBootstrapLockPath(cleanPath string) (string, error) {
	parent := filepath.Dir(cleanPath)
	resolved, err := canonicalizeDirectoryPath(parent)
	if err != nil {
		return "", fmt.Errorf("durable: resolve journal-lock directory: %w", err)
	}
	return filepath.Join(resolved, journalBootstrapLockName), nil
}

// CreatedJournal reports whether this lease had to create the journal object
// while holding the bootstrap sidecar. It is an optional lifecycle detail for
// callers that distinguish a fresh empty journal from a pre-existing empty
// (and therefore potentially corrupt) journal.
func (l *journalLease) CreatedJournal() bool {
	return l != nil && l.created
}

// CreatedDirectories reports the directory components created while this
// lease bootstrapped a missing journal.  It is an optional provenance detail;
// callers must copy the returned slice before retaining it beyond the lease.
func (l *journalLease) CreatedDirectories() []string {
	if l == nil || len(l.createdDirectories) == 0 {
		return nil
	}
	return append([]string(nil), l.createdDirectories...)
}

// missingDirectoryChain returns the non-existent suffix of directory in leaf
// to parent order.  It performs no writes; the caller can therefore acquire
// the bootstrap lock before creating the chain while retaining the exact
// provenance needed for the first-frame directory durability cut.
func missingDirectoryChain(directory string) ([]string, error) {
	clean := filepath.Clean(directory)
	if directory == "" || clean == "." {
		return nil, errors.New("durable: directory path is empty")
	}
	missing := make([]string, 0)
	for cursor := clean; ; cursor = filepath.Dir(cursor) {
		_, err := os.Stat(cursor)
		if err == nil {
			return missing, nil
		}
		if isAccessDenied(err) {
			return missing, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("durable: stat directory %q: %w", cursor, err)
		}
		missing = append(missing, cursor)
		parent := filepath.Dir(cursor)
		if parent == cursor {
			return nil, errors.New("durable: directory has no existing ancestor")
		}
	}
}

// Close releases the operating-system lease and closes its sidecar handle.
// It is idempotent so callers can safely use it from a deferred cleanup path.
func (l *journalLease) Close() error {
	if l == nil {
		return nil
	}
	l.releaseOnce.Do(func() {
		var releaseErrs []error
		for _, leased := range []struct {
			name string
			file *os.File
		}{
			{name: "journal", file: l.file},
			{name: "journal bootstrap", file: l.bootstrapFile},
		} {
			if leased.file == nil {
				continue
			}
			if err := journalLeaseUnlockFile(leased.file); err != nil {
				releaseErrs = append(releaseErrs, fmt.Errorf("durable: unlock %s: %w", leased.name, err))
			}
			if err := journalLeaseCloseFile(leased.file); err != nil {
				releaseErrs = append(releaseErrs, fmt.Errorf("durable: close %s lock: %w", leased.name, err))
			}
		}
		l.releaseErr = errors.Join(releaseErrs...)
	})
	return l.releaseErr
}

type acquiredLeaseFile struct {
	name   string
	file   *os.File
	locked bool
}

func closeAcquisitionFailure(name string, file *os.File, cause error) error {
	if file == nil {
		return cause
	}
	if err := journalLeaseCloseFile(file); err != nil {
		return errors.Join(cause, fmt.Errorf("durable: close %s: %w", name, err))
	}
	return cause
}

func cleanupAcquisitionFailure(cause error, files ...acquiredLeaseFile) error {
	cleanupErr := cleanupAcquisitionFiles(files...)
	if cleanupErr == nil {
		return cause
	}
	return errors.Join(cause, cleanupErr)
}

func cleanupAcquisitionFiles(files ...acquiredLeaseFile) error {
	var cleanupErrs []error
	for index := len(files) - 1; index >= 0; index-- {
		leased := files[index]
		if leased.file == nil {
			continue
		}
		if leased.locked {
			if err := journalLeaseUnlockFile(leased.file); err != nil {
				cleanupErrs = append(cleanupErrs, fmt.Errorf("durable: unlock %s during acquisition cleanup: %w", leased.name, err))
			}
		}
		if err := journalLeaseCloseFile(leased.file); err != nil {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("durable: close %s during acquisition cleanup: %w", leased.name, err))
		}
	}
	if len(cleanupErrs) == 0 {
		return nil
	}
	return errors.Join(cleanupErrs...)
}
