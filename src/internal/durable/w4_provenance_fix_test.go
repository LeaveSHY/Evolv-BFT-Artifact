package durable

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestW4JournalLeasePersistsCreatedDirectoryProvenanceAcrossRestart(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "level-one", "level-two", "journal.jsonl")
	lease, err := AcquireJournalLease(path)
	if err != nil {
		t.Fatal(err)
	}
	provenance, ok := lease.(interface{ CreatedDirectories() []string })
	if !ok {
		_ = lease.Close()
		t.Fatalf("lease does not expose directory provenance: %T", lease)
	}
	want := []string{
		filepath.Join(root, "level-one", "level-two"),
		filepath.Join(root, "level-one"),
	}
	if got := provenance.CreatedDirectories(); !reflect.DeepEqual(got, want) {
		_ = lease.Close()
		t.Fatalf("initial directory provenance=%#v, want %#v", got, want)
	}

	syncErr := errors.New("injected ancestor directory sync failure")
	var firstCalls []string
	if err := SyncCreatedDirectoryChain(path, want, func(directory string) error {
		firstCalls = append(firstCalls, directory)
		if directory == want[1] {
			return syncErr
		}
		return nil
	}); !errors.Is(err, syncErr) {
		_ = lease.Close()
		t.Fatalf("first directory-chain sync error=%v, want %v", err, syncErr)
	}
	if wantCalls := []string{want[0], want[1]}; !reflect.DeepEqual(firstCalls, wantCalls) {
		_ = lease.Close()
		t.Fatalf("first directory-chain calls=%#v, want %#v", firstCalls, wantCalls)
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}

	// A fresh handle models a process restart. The lease must retain the exact
	// creation chain so the failed ancestor cut can be completed rather than
	// degrading to a leaf-only sync.
	restarted, err := AcquireJournalLease(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = restarted.Close() }()
	restartedProvenance, ok := restarted.(interface{ CreatedDirectories() []string })
	if !ok {
		t.Fatalf("restarted lease does not expose directory provenance: %T", restarted)
	}
	if got := restartedProvenance.CreatedDirectories(); !reflect.DeepEqual(got, want) {
		t.Fatalf("restarted directory provenance=%#v, want persisted %#v", got, want)
	}
	var restartCalls []string
	if err := SyncCreatedDirectoryChain(path, restartedProvenance.CreatedDirectories(), func(directory string) error {
		restartCalls = append(restartCalls, directory)
		return nil
	}); err != nil {
		t.Fatalf("restart directory-chain retry: %v", err)
	}
	wantRestartCalls := []string{want[0], want[1], root}
	if !reflect.DeepEqual(restartCalls, wantRestartCalls) {
		t.Fatalf("restart directory-chain calls=%#v, want %#v", restartCalls, wantRestartCalls)
	}
}

func TestW4JournalLeaseRejectsObjectReplacementAfterLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	if err := os.WriteFile(path, []byte("original\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	replacement := path + ".replacement"
	if err := os.WriteFile(replacement, []byte("replacement\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldOpen, oldLock := journalLeaseOpenFile, journalLeaseLockFile
	t.Cleanup(func() { journalLeaseOpenFile, journalLeaseLockFile = oldOpen, oldLock })
	firstOpen := true
	journalLeaseOpenFile = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		if name == path && firstOpen {
			firstOpen = false
			return os.OpenFile(replacement, flag, perm)
		}
		return os.OpenFile(name, flag, perm)
	}
	journalLeaseLockFile = func(*os.File) error { return nil }
	t.Cleanup(func() {
		_ = os.Remove(path)
		_ = os.Remove(replacement)
	})

	lease, err := AcquireJournalLease(path)
	if lease != nil {
		_ = lease.Close()
	}
	if err == nil {
		t.Fatal("journal replacement after identity lock was accepted")
	}
	if firstOpen {
		t.Fatal("replacement hook did not run")
	}
}
