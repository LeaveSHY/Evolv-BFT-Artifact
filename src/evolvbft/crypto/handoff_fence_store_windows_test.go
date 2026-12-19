//go:build windows

package crypto

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"evolvbft/evolvbft/types"
	"golang.org/x/sys/windows"
)

func TestWindowsHandoffFenceDirectorySyncChecksTheHandleOperation(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if err := syncDirectory(missing); err == nil {
		t.Fatal("directory sync returned nil for a missing directory")
	}
}

func TestWindowsHandoffFenceNewJournalCreationUsesRealDirectoryFlush(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "created", "fence.journal")
	store, err := NewFileHandoffFenceStore(path)
	if err != nil {
		t.Fatal(err)
	}
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 38, Epoch: 38, Lane: 2}
	if err := store.CompareAndFence(v10HandoffFenceRecord(domain, "windows-new-file")); err != nil {
		t.Fatalf("create and fence new Windows journal: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("new Windows journal was not published: %v", err)
	}
	if err := syncDirectory(filepath.Dir(path)); err != nil {
		t.Fatalf("real Windows directory flush failed after journal creation: %v", err)
	}
}

func TestWindowsHandoffFenceInjectedDirectorySyncFailureRetriesBeforeExactReplay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "handoff", "fence.journal")
	store, err := NewFileHandoffFenceStore(path)
	if err != nil {
		t.Fatal(err)
	}
	injected := errors.New("injected Windows directory-sync failure")
	var calls atomic.Int32
	store.syncDirectory = func(directory string) error {
		if calls.Add(1) == 1 {
			return injected
		}
		return syncDirectory(directory)
	}
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 39, Epoch: 39, Lane: 2}
	record := v10HandoffFenceRecord(domain, "windows-directory-retry")
	if err := store.CompareAndFence(record); !errors.Is(err, injected) {
		t.Fatalf("first directory-sync failure was not returned: %v", err)
	}
	if calls.Load() < 2 {
		t.Fatalf("directory sync was not retried during reconciliation: calls=%d", calls.Load())
	}
	if err := store.CompareAndFence(record); err != nil {
		t.Fatalf("exact replay after directory-sync recovery failed: %v", err)
	}
}

func TestWindowsHandoffFenceShortNameAliasUsesJournalObjectLease(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "long-directory-name-for-handoff-fence")
	path := filepath.Join(dir, "long-journal-name-for-handoff-fence.journal")
	store, err := NewFileHandoffFenceStore(path)
	if err != nil {
		t.Fatal(err)
	}
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 45, Epoch: 45, Lane: 2}
	if err := store.CompareAndFence(v10HandoffFenceRecord(domain, "short-name-seed")); err != nil {
		t.Fatalf("seed short-name journal: %v", err)
	}
	shortPath, err := windowsShortPath(path)
	if err != nil || shortPath == path {
		t.Skipf("8.3 short-name alias unavailable on this volume: path=%q err=%v", shortPath, err)
	}
	aliasStore, err := NewFileHandoffFenceStore(shortPath)
	if err != nil {
		t.Fatal(err)
	}
	conflicting := v10HandoffFenceRecord(domain, "short-name-conflict")
	if err := aliasStore.CompareAndFence(conflicting); err == nil || !strings.Contains(err.Error(), "conflicting handoff fence") {
		t.Fatalf("short-name alias bypassed object-identity fence: %v", err)
	}
}

func windowsShortPath(path string) (string, error) {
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
