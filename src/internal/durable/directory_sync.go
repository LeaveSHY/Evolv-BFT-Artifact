package durable

import (
	"errors"
	"path/filepath"
)

// SyncParentDirectory durably synchronizes the directory containing path.
// Unix filesystems require a directory sync after publishing or removing a
// durable entry. Windows uses FlushFileBuffers on a directory handle and
// returns an error when the filesystem does not support that operation. A
// successful no-op is never a valid durability result.
func SyncParentDirectory(path string) error {
	if path == "" || filepath.Clean(path) == "." {
		return errors.New("durable: path is empty")
	}
	return SyncDirectory(filepath.Dir(filepath.Clean(path)))
}

// SyncDirectory synchronizes an already-existing directory.  It is kept
// public for callers that already have a directory path, while
// SyncParentDirectory provides the file-path-oriented API used by journals.
func SyncDirectory(path string) error {
	if path == "" {
		return errors.New("durable: directory path is empty")
	}
	return syncDirectoryHandle(filepath.Clean(path))
}

// SyncCreatedDirectoryChain completes the metadata durability cut for a
// journal whose containing directory was created during lease bootstrap.
// createdDirectories must be the leaf-to-parent provenance returned by a
// JournalLease.  The journal's containing directory is synced first; each
// additional sync then flushes the parent entry that published a newly
// created directory.  A nil synchronizer is an error rather than an implicit
// no-op so callers cannot mint a durable prefix without a real boundary.
func SyncCreatedDirectoryChain(journalPath string, createdDirectories []string, syncDirectory func(string) error) error {
	if journalPath == "" || filepath.Clean(journalPath) == "." {
		return errors.New("durable: journal path is empty")
	}
	if syncDirectory == nil {
		return errors.New("durable: directory synchronizer is unavailable")
	}
	if err := syncDirectory(filepath.Dir(filepath.Clean(journalPath))); err != nil {
		return err
	}
	for _, createdDirectory := range createdDirectories {
		clean := filepath.Clean(createdDirectory)
		if createdDirectory == "" || clean == "." {
			return errors.New("durable: created directory path is empty")
		}
		parent := filepath.Dir(clean)
		if parent == clean {
			continue
		}
		if err := syncDirectory(parent); err != nil {
			return err
		}
	}
	return nil
}
