package durable

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestAcquireJournalLeasePreservesProvenanceAfterExclusiveCreationRace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fence.journal")
	var pathFlags []int
	oldOpen, oldLock, oldUnlock := journalLeaseOpenFile, journalLeaseLockFile, journalLeaseUnlockFile
	t.Cleanup(func() {
		journalLeaseOpenFile, journalLeaseLockFile, journalLeaseUnlockFile = oldOpen, oldLock, oldUnlock
	})

	journalLeaseOpenFile = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		if name != path {
			return os.OpenFile(name, flag, perm)
		}
		pathFlags = append(pathFlags, flag)
		switch len(pathFlags) {
		case 1:
			return nil, os.ErrNotExist
		case 2:
			if flag&os.O_CREATE == 0 || flag&os.O_EXCL == 0 {
				t.Errorf("exclusive creation attempt flags=%#x, want O_CREATE|O_EXCL", flag)
			}
			if err := os.WriteFile(name, []byte("published by competing creator"), perm); err != nil {
				return nil, err
			}
			return nil, os.ErrExist
		case 3:
			if flag != os.O_RDWR {
				t.Errorf("existing-journal fallback flags=%#x, want O_RDWR", flag)
			}
			return os.OpenFile(name, flag, perm)
		default:
			return nil, errors.New("unexpected journal open after exclusive race")
		}
	}
	journalLeaseLockFile = func(*os.File) error { return nil }
	journalLeaseUnlockFile = func(*os.File) error { return nil }

	lease, err := AcquireJournalLease(path)
	if err != nil {
		t.Fatal(err)
	}
	marker, ok := lease.(interface{ CreatedJournal() bool })
	if !ok {
		t.Fatalf("lease does not expose creation provenance: %T", lease)
	}
	if marker.CreatedJournal() {
		t.Fatal("lease classified a competing creator's journal as self-created")
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if len(pathFlags) != 3 || pathFlags[1]&os.O_EXCL == 0 {
		t.Fatalf("journal creation/fallback sequence=%#v, want missing, exclusive-create, existing-open", pathFlags)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "published by competing creator" {
		t.Fatalf("fallback did not preserve competing journal contents: %q", data)
	}
}

func TestAcquireJournalLeaseReportsNestedCreatedDirectoryChain(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "level-one", "level-two", "fence.journal")
	lease, err := AcquireJournalLease(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lease.Close() }()

	created, ok := lease.(interface{ CreatedJournal() bool })
	if !ok || !created.CreatedJournal() {
		t.Fatalf("nested missing journal was not marked self-created: %T", lease)
	}
	provenance, ok := lease.(interface{ CreatedDirectories() []string })
	if !ok {
		t.Fatalf("lease does not expose directory provenance: %T", lease)
	}
	want := []string{
		filepath.Join(root, "level-one", "level-two"),
		filepath.Join(root, "level-one"),
	}
	got := provenance.CreatedDirectories()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("created directory chain=%#v, want leaf-to-parent %#v", got, want)
	}
	got[0] = "mutated"
	if again := provenance.CreatedDirectories(); !reflect.DeepEqual(again, want) {
		t.Fatalf("created directory provenance was not copied: got=%#v want=%#v", again, want)
	}
}
