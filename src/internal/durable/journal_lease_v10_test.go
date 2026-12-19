package durable

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestAcquireJournalLeaseLockFailureReportsCleanupCloseFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fence.journal")
	if err := os.WriteFile(path, []byte("journal"), 0o600); err != nil {
		t.Fatal(err)
	}
	lockErr := errors.New("injected lock failure")
	closeErr := errors.New("injected cleanup close failure")
	oldOpen, oldLock, oldClose := journalLeaseOpenFile, journalLeaseLockFile, journalLeaseCloseFile
	t.Cleanup(func() {
		journalLeaseOpenFile, journalLeaseLockFile, journalLeaseCloseFile = oldOpen, oldLock, oldClose
	})
	journalLeaseLockFile = func(*os.File) error { return lockErr }
	journalLeaseCloseFile = func(file *os.File) error {
		_ = file.Close()
		return closeErr
	}
	_, err := AcquireJournalLease(path)
	if err == nil || !errors.Is(err, lockErr) || !errors.Is(err, closeErr) {
		t.Fatalf("acquisition failure dropped lock/cleanup errors: %v", err)
	}
	if !strings.Contains(err.Error(), "close") {
		t.Fatalf("acquisition failure did not identify cleanup close: %v", err)
	}
}

func TestJournalLeaseCloseReportsUnlockAndCloseFailuresAndIsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fence.journal")
	if err := os.WriteFile(path, []byte("journal"), 0o600); err != nil {
		t.Fatal(err)
	}
	lease, err := AcquireJournalLease(path)
	if err != nil {
		t.Fatal(err)
	}
	unlockErr := errors.New("injected unlock failure")
	closeErr := errors.New("injected lease close failure")
	var unlockCalls, closeCalls atomic.Int32
	oldUnlock, oldClose := journalLeaseUnlockFile, journalLeaseCloseFile
	t.Cleanup(func() { journalLeaseUnlockFile, journalLeaseCloseFile = oldUnlock, oldClose })
	journalLeaseUnlockFile = func(*os.File) error {
		unlockCalls.Add(1)
		return unlockErr
	}
	// Ensure the test's injected close path does not leave the native handle
	// open; the lifecycle assertion concerns error propagation/idempotence.
	journalLeaseCloseFile = func(file *os.File) error {
		closeCalls.Add(1)
		_ = file.Close()
		return closeErr
	}
	firstErr := lease.Close()
	secondErr := lease.Close()
	if firstErr == nil || !errors.Is(firstErr, unlockErr) || !errors.Is(firstErr, closeErr) {
		t.Fatalf("lease close dropped unlock/close failures: %v", firstErr)
	}
	if secondErr == nil || !errors.Is(secondErr, unlockErr) || !errors.Is(secondErr, closeErr) {
		t.Fatalf("idempotent lease close changed its error: %v", secondErr)
	}
	if unlockCalls.Load() != 1 || closeCalls.Load() != 1 {
		t.Fatalf("lease close was not idempotent: unlocks=%d closes=%d", unlockCalls.Load(), closeCalls.Load())
	}
}

func TestAcquireExistingJournalLeaseDoesNotClassifyNonNotExistAsMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "handoff", "fence.journal")
	openErr := errors.New("injected existing-journal permission failure")
	var openCalls atomic.Int32
	oldOpen, oldLock, oldUnlock, oldClose := journalLeaseOpenFile, journalLeaseLockFile, journalLeaseUnlockFile, journalLeaseCloseFile
	t.Cleanup(func() {
		journalLeaseOpenFile, journalLeaseLockFile, journalLeaseUnlockFile, journalLeaseCloseFile = oldOpen, oldLock, oldUnlock, oldClose
	})
	journalLeaseOpenFile = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		switch openCalls.Add(1) {
		case 1:
			return nil, os.ErrNotExist
		case 2:
			return os.OpenFile(name, flag, perm)
		default:
			return nil, openErr
		}
	}
	journalLeaseLockFile = func(*os.File) error { return nil }
	journalLeaseUnlockFile = func(*os.File) error { return nil }
	lease, err := AcquireExistingJournalLease(path)
	if lease != nil {
		t.Fatalf("non-missing open error returned a lease: %+v", lease)
	}
	if err == nil || !errors.Is(err, openErr) {
		t.Fatalf("non-missing open error was not returned: %v", err)
	}
	var missing *JournalNotFoundError
	if errors.As(err, &missing) || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("non-missing open error was classified as missing: %v", err)
	}
}

func TestJournalBootstrapLockPathCanonicalizesParentAlias(t *testing.T) {
	root := t.TempDir()
	canonicalDir := filepath.Join(root, "handoff")
	if err := os.MkdirAll(canonicalDir, 0o700); err != nil {
		t.Fatal(err)
	}
	aliasDir := filepath.Join(root, "handoff-alias")
	if err := os.Symlink(canonicalDir, aliasDir); err != nil {
		t.Skipf("OS does not permit the symlink alias required by this test: %v", err)
	}
	canonicalPath, err := journalBootstrapLockPath(filepath.Join(canonicalDir, "fence.journal"))
	if err != nil {
		t.Fatal(err)
	}
	aliasPath, err := journalBootstrapLockPath(filepath.Join(aliasDir, "fence.journal"))
	if err != nil {
		t.Fatal(err)
	}
	if canonicalPath != aliasPath {
		t.Fatalf("parent aliases selected different bootstrap sidecars: canonical=%q alias=%q", canonicalPath, aliasPath)
	}
	if filepath.Base(canonicalPath) != journalBootstrapLockName {
		t.Fatalf("bootstrap sidecar name=%q, want %q", filepath.Base(canonicalPath), journalBootstrapLockName)
	}
}
