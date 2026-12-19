//go:build windows

package durable

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestJournalBootstrapLockPathCanonicalizesMissingWindowsShortNameAlias(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "long-directory-name-for-handoff-fence")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	longPath := filepath.Join(dir, "long-journal-name-for-handoff-fence.journal")
	if err := os.WriteFile(longPath, []byte("seed"), 0o600); err != nil {
		t.Fatal(err)
	}
	shortPath, err := journalLeaseWindowsShortPath(longPath)
	if err != nil || shortPath == longPath {
		t.Skipf("8.3 short-name alias unavailable on this volume: path=%q err=%v", shortPath, err)
	}
	if err := os.Remove(longPath); err != nil {
		t.Fatal(err)
	}

	longLock, err := journalBootstrapLockPath(longPath)
	if err != nil {
		t.Fatal(err)
	}
	shortLock, err := journalBootstrapLockPath(shortPath)
	if err != nil {
		t.Fatal(err)
	}
	if longLock != shortLock {
		t.Fatalf("missing long/8.3 aliases selected different bootstrap sidecars: long=%q short=%q", longLock, shortLock)
	}
}

func journalLeaseWindowsShortPath(path string) (string, error) {
	longPath, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	buffer := make([]uint16, 32768)
	n, err := windows.GetShortPathName(longPath, &buffer[0], uint32(len(buffer)))
	if err != nil {
		return "", err
	}
	if n == 0 {
		return "", errors.New("GetShortPathName returned zero")
	}
	if n >= uint32(len(buffer)) {
		buffer = make([]uint16, n+1)
		n, err = windows.GetShortPathName(longPath, &buffer[0], uint32(len(buffer)))
		if err != nil {
			return "", err
		}
	}
	return windows.UTF16ToString(buffer[:n]), nil
}
