//go:build !windows

package durable

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func lockJournalFile(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_EX)
}

func unlockJournalFile(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
}

func canonicalizeDirectoryPath(path string) (string, error) {
	clean := filepath.Clean(path)
	resolved, err := filepath.EvalSymlinks(clean)
	if err == nil {
		return resolved, nil
	}
	if isAccessDenied(err) || errors.Is(err, os.ErrNotExist) {
		return clean, nil
	}
	return "", err
}
