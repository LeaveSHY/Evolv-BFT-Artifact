package reconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"evolvbft/internal/durable"
)

var ErrFullCutConflict = errors.New("reconfig: fixed full cut cannot be replaced")
var ErrFullCutRecovery = errors.New("reconfig: full cut journal requires recovery")

const maximumFullCutJournal = 64 << 20

// FileFullCutStore keeps one original attempt object. Fix does not grant
// control authority or execution qualification; the independent certificate
// must authenticate these exact bytes at the calling protocol boundary.
type FileFullCutStore struct {
	path string
	// Fault injection is package-local; production always uses the real flush.
	syncDirectory func(string) error
}

type fullCutFrame struct {
	Version uint64          `json:"version"`
	Cut     json.RawMessage `json:"cut"`
	Digest  []byte          `json:"digest"`
}

type fullCutCommit struct {
	Version uint64 `json:"version"`
	Commit  []byte `json:"commit"`
}

func NewFileFullCutStore(path string) (*FileFullCutStore, error) {
	if path == "" || filepath.Clean(path) == "." {
		return nil, errors.New("reconfig: empty full cut path")
	}
	return &FileFullCutStore{path: filepath.Clean(path), syncDirectory: durable.SyncDirectory}, nil
}

func readFullCutFile(file *os.File) (frame fullCutFrame, committed bool, err error) {
	if _, err = file.Seek(0, io.SeekStart); err != nil {
		return
	}
	raw, readErr := io.ReadAll(io.LimitReader(file, maximumFullCutJournal+1))
	if readErr != nil {
		err = readErr
		return
	}
	if len(raw) > maximumFullCutJournal {
		err = ErrFullCutRecovery
		return
	}
	if len(raw) == 0 {
		return
	}
	lines := bytes.Split(raw, []byte{'\n'})
	if len(lines) < 2 || len(lines) > 3 || len(lines[len(lines)-1]) != 0 {
		err = ErrFullCutRecovery
		return
	}
	if decodeAttemptObject(lines[0], &frame) != nil || frame.Version != FullCutFormatVersion || len(frame.Digest) != sha256.Size {
		err = ErrFullCutRecovery
		return
	}
	digest := sha256.Sum256(frame.Cut)
	var cut FullMigrationCut
	if !bytes.Equal(frame.Digest, digest[:]) || decodeAttemptObject(frame.Cut, &cut) != nil || cut.ValidateShape() != nil {
		err = ErrFullCutRecovery
		return
	}
	canonical, encodeErr := CanonicalFullCutBytes(cut)
	if encodeErr != nil || !bytes.Equal(canonical, frame.Cut) {
		err = ErrFullCutRecovery
		return
	}
	if len(lines) == 3 {
		var commit fullCutCommit
		if decodeAttemptObject(lines[1], &commit) != nil || commit.Version != frame.Version || !bytes.Equal(commit.Commit, frame.Digest) {
			err = ErrFullCutRecovery
			return
		}
		committed = true
	}
	return
}

func (store *FileFullCutStore) withLease(create bool, action func(*os.File, bool) error) (err error) {
	if store == nil {
		return ErrFullCutRecovery
	}
	var lease durable.JournalLease
	if create {
		lease, err = durable.AcquireJournalLease(store.path)
	} else {
		lease, err = durable.AcquireExistingJournalLease(store.path)
	}
	if err != nil {
		var missing *durable.JournalNotFoundError
		if errors.As(err, &missing) {
			if held := missing.TakeHeldLease(); held != nil {
				err = errors.Join(err, held.Close())
			}
		}
		return err
	}
	defer func() { err = errors.Join(err, lease.Close()) }()
	file, err := os.OpenFile(store.path, os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	created := false
	if source, ok := lease.(interface{ CreatedJournal() bool }); ok {
		created = source.CreatedJournal()
	}
	if err := action(file, created); err != nil {
		return err
	}
	// Recheck publication even on exact replay after an earlier flush failure.
	var directories []string
	if source, ok := lease.(interface{ CreatedDirectories() []string }); ok {
		directories = source.CreatedDirectories()
	}
	return durable.SyncCreatedDirectoryChain(store.path, directories, store.syncDirectory)
}

func (store *FileFullCutStore) Fix(cut FullMigrationCut) error {
	canonical, err := CanonicalFullCutBytes(cut)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(canonical)
	frameBytes, err := json.Marshal(fullCutFrame{Version: FullCutFormatVersion, Cut: canonical, Digest: digest[:]})
	if err != nil {
		return err
	}
	commitBytes, err := json.Marshal(fullCutCommit{Version: FullCutFormatVersion, Commit: digest[:]})
	if err != nil {
		return err
	}
	if len(frameBytes)+len(commitBytes)+2 > maximumFullCutJournal {
		return errors.New("reconfig: full cut exceeds journal size limit")
	}
	return store.withLease(true, func(file *os.File, created bool) error {
		frame, committed, err := readFullCutFile(file)
		if err != nil {
			return err
		}
		if len(frame.Cut) == 0 {
			if !created {
				return ErrFullCutRecovery
			}
			if _, err := file.Write(append(frameBytes, '\n')); err != nil {
				return err
			}
		} else if !bytes.Equal(frame.Cut, canonical) {
			return ErrFullCutConflict
		}
		// First barrier publishes the exact frame before its separate commit.
		if err := file.Sync(); err != nil {
			return err
		}
		if !committed {
			if _, err := file.Seek(0, io.SeekEnd); err != nil {
				return err
			}
			if _, err := file.Write(append(commitBytes, '\n')); err != nil {
				return err
			}
		}
		return file.Sync()
	})
}

// Load returns only a complete committed object after publication barriers.
// A complete frame without its commit is recoverable by Fix of that same cut,
// while a torn, inconsistent, legacy, or substituted record remains isolated.
func (store *FileFullCutStore) Load() (*FullMigrationCut, error) {
	var cut FullMigrationCut
	err := store.withLease(false, func(file *os.File, _ bool) error {
		frame, committed, err := readFullCutFile(file)
		if err != nil {
			return err
		}
		if !committed {
			return ErrFullCutRecovery
		}
		if err := file.Sync(); err != nil {
			return err
		}
		return decodeAttemptObject(frame.Cut, &cut)
	})
	if err != nil {
		return nil, err
	}
	return &cut, nil
}
