package durable

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
)

var ErrImmutableConflict = errors.New("durable: immutable record conflict")
var ErrImmutableRecovery = errors.New("durable: immutable record requires recovery")

// ImmutableRecord stores one original object, with a separately synced commit.
// The caller supplies a semantic format label; unrelated formats cannot share
// a file. Load never treats a frame without its commit as published evidence.
type ImmutableRecord struct {
	Path   string
	Format string
	// SyncDirectory is a per-instance fault-injection seam. Nil uses the OS.
	SyncDirectory func(string) error
	// AfterFrame is called after the first file barrier, before the commit.
	AfterFrame func() error
}

type immutableFrame struct {
	Format string          `json:"format"`
	Object json.RawMessage `json:"object"`
	Digest [32]byte        `json:"digest"`
}

type immutableCommit struct {
	Format string   `json:"format"`
	Commit [32]byte `json:"commit"`
}

const maximumImmutableRecord = 64 << 20

func canonicalJSON(raw []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil {
		return ErrImmutableRecovery
	}
	encoded, err := json.Marshal(target)
	if err != nil || !bytes.Equal(encoded, raw) {
		return ErrImmutableRecovery
	}
	return nil
}

func (record ImmutableRecord) read(file *os.File) (immutableFrame, bool, error) {
	var frame immutableFrame
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return frame, false, err
	}
	raw, err := io.ReadAll(io.LimitReader(file, maximumImmutableRecord+1))
	if err != nil {
		return frame, false, err
	}
	if len(raw) == 0 {
		return frame, false, nil
	}
	lines := bytes.Split(raw, []byte{'\n'})
	if len(raw) > maximumImmutableRecord || len(lines) < 2 || len(lines) > 3 || len(lines[len(lines)-1]) != 0 {
		return frame, false, ErrImmutableRecovery
	}
	if canonicalJSON(lines[0], &frame) != nil || frame.Format != record.Format || !json.Valid(frame.Object) || sha256.Sum256(frame.Object) != frame.Digest {
		return frame, false, ErrImmutableRecovery
	}
	if len(lines) == 2 {
		return frame, false, nil
	}
	var commit immutableCommit
	if canonicalJSON(lines[1], &commit) != nil || commit.Format != frame.Format || commit.Commit != frame.Digest {
		return frame, false, ErrImmutableRecovery
	}
	return frame, true, nil
}

func (record ImmutableRecord) withFile(create bool, action func(*os.File, bool) error) (err error) {
	if record.Path == "" || filepath.Clean(record.Path) == "." || record.Format == "" {
		return ErrImmutableRecovery
	}
	var lease JournalLease
	if create {
		lease, err = AcquireJournalLease(record.Path)
	} else {
		lease, err = AcquireExistingJournalLease(record.Path)
	}
	if err != nil {
		var missing *JournalNotFoundError
		if errors.As(err, &missing) {
			if held := missing.TakeHeldLease(); held != nil {
				err = errors.Join(err, held.Close())
			}
		}
		return err
	}
	defer func() { err = errors.Join(err, lease.Close()) }()
	file, err := os.OpenFile(record.Path, os.O_RDWR, 0o600)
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
	var directories []string
	if source, ok := lease.(interface{ CreatedDirectories() []string }); ok {
		directories = source.CreatedDirectories()
	}
	flush := record.SyncDirectory
	if flush == nil {
		flush = SyncDirectory
	}
	return SyncCreatedDirectoryChain(record.Path, directories, flush)
}

// Save preserves the exact first object. A retry may finish that object's
// missing commit or directory barriers, but cannot replace its bytes.
func (record ImmutableRecord) Save(raw []byte) error {
	if !json.Valid(raw) {
		return ErrImmutableRecovery
	}
	// RawMessage is compacted and HTML-escaped by the enclosing Marshal.
	// Reject encodings it would change, rather than hash one representation
	// and persist another or silently replace the caller's original bytes.
	encodedObject, err := json.Marshal(json.RawMessage(raw))
	if err != nil || !bytes.Equal(encodedObject, raw) {
		return ErrImmutableRecovery
	}
	raw = bytes.Clone(raw)
	frame := immutableFrame{Format: record.Format, Object: raw, Digest: sha256.Sum256(raw)}
	encoded, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	commit, err := json.Marshal(immutableCommit{Format: record.Format, Commit: frame.Digest})
	if err != nil {
		return err
	}
	if len(encoded)+len(commit)+2 > maximumImmutableRecord {
		return ErrImmutableRecovery
	}
	return record.withFile(true, func(file *os.File, created bool) error {
		old, committed, err := record.read(file)
		if err != nil {
			return err
		}
		if len(old.Object) == 0 {
			if !created {
				return ErrImmutableRecovery
			}
			if _, err = file.Write(append(encoded, '\n')); err != nil {
				return err
			}
		} else if !bytes.Equal(old.Object, raw) {
			return ErrImmutableConflict
		}
		if err := file.Sync(); err != nil {
			return err
		}
		if !committed {
			if record.AfterFrame != nil {
				if err := record.AfterFrame(); err != nil {
					return err
				}
			}
			if _, err := file.Seek(0, io.SeekEnd); err != nil {
				return err
			}
			if _, err := file.Write(append(commit, '\n')); err != nil {
				return err
			}
		}
		return file.Sync()
	})
}

func (record ImmutableRecord) Load() ([]byte, error) {
	var raw []byte
	err := record.withFile(false, func(file *os.File, _ bool) error {
		frame, committed, err := record.read(file)
		if err != nil {
			return err
		}
		if !committed {
			return ErrImmutableRecovery
		}
		if err := file.Sync(); err != nil {
			return err
		}
		raw = bytes.Clone(frame.Object)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// InspectFrame is only recovery input. Its false committed result must never
// be used as completion evidence. Torn or conflicting encodings still fail.
func (record ImmutableRecord) InspectFrame() ([]byte, bool, error) {
	var raw []byte
	var committed bool
	err := record.withFile(false, func(file *os.File, _ bool) error {
		frame, complete, err := record.read(file)
		if err != nil {
			return err
		}
		if len(frame.Object) == 0 {
			return ErrImmutableRecovery
		}
		raw, committed = bytes.Clone(frame.Object), complete
		return nil
	})
	return raw, committed, err
}
