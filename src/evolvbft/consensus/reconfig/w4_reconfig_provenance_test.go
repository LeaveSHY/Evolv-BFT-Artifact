package reconfig

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestW4ReconfigMissingReadDoesNotMaterializeJournal(t *testing.T) {
	cases := []struct {
		name string
		load func(string) error
	}{
		{
			name: "cluster-activation",
			load: func(path string) error {
				store, err := NewFileClusterActivationStore(path)
				if err != nil {
					return err
				}
				_, err = store.Load()
				return err
			},
		},
		{
			name: "activation",
			load: func(path string) error {
				store, err := NewFileActivationStore(path)
				if err != nil {
					return err
				}
				_, err = store.Load()
				return err
			},
		},
		{
			name: "transition",
			load: func(path string) error {
				journal, err := NewCertifiedTransitionJournal(path)
				if err != nil {
					return err
				}
				_, err = journal.Load()
				return err
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "missing", "nested", "journal.jsonl")
			if err := tc.load(path); err != nil {
				t.Fatalf("missing read returned an error: %v", err)
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("missing read materialized journal: %v", err)
			}
			if _, err := os.Stat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("missing read materialized parent directory: %v", err)
			}
		})
	}
}

func TestW4ReconfigPreExistingZeroByteJournalFailsClosed(t *testing.T) {
	cases := []struct {
		name string
		load func(string) error
	}{
		{
			name: "cluster-activation",
			load: func(path string) error {
				store, err := NewFileClusterActivationStore(path)
				if err != nil {
					return err
				}
				_, err = store.Load()
				return err
			},
		},
		{
			name: "activation",
			load: func(path string) error {
				store, err := NewFileActivationStore(path)
				if err != nil {
					return err
				}
				_, err = store.Load()
				return err
			},
		},
		{
			name: "transition",
			load: func(path string) error {
				journal, err := NewCertifiedTransitionJournal(path)
				if err != nil {
					return err
				}
				_, err = journal.Load()
				return err
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "journal.jsonl")
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := tc.load(path); err == nil {
				t.Fatal("pre-existing zero-byte journal was accepted")
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Size() != 0 {
				t.Fatalf("zero-byte journal changed size: %d", info.Size())
			}
		})
	}
}

func TestW4ReconfigClusterActivationFirstFrameProvenanceSurvivesRestart(t *testing.T) {
	first, _ := durableClusterStoreRecords(t)
	path := filepath.Join(t.TempDir(), "level-one", "level-two", "cluster.jsonl")
	store, err := NewFileClusterActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	want := w4ReconfigFirstFrameDirectorySyncFailure(t, filepath.Dir(filepath.Dir(path)), func(syncDirectory func(string) error) {
		store.syncDirectory = syncDirectory
	})
	if err := store.CompareAndInstall(first.Request.TransitionVersion-1, first); !errors.Is(err, want.err) {
		t.Fatalf("first cluster activation frame directory-sync failure=%v, want %v", err, want.err)
	}
	wantCalls := []string{filepath.Dir(path), filepath.Dir(filepath.Dir(path))}
	if !reflect.DeepEqual(want.calls, wantCalls) {
		t.Fatalf("cluster first-frame sync calls=%v, want %v", want.calls, wantCalls)
	}
	w4ReconfigAssertProvenanceSidecar(t, path)

	restarted, err := NewFileClusterActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	restartCalls := w4ReconfigInstallDirectorySyncRecorder(t, nil, func(syncDirectory func(string) error) {
		restarted.syncDirectory = syncDirectory
	})
	if _, err := restarted.Load(); err != nil {
		t.Fatalf("cluster restart load after first-frame sync failure: %v", err)
	}
	wantRestart := []string{filepath.Dir(path), filepath.Dir(filepath.Dir(path)), filepath.Dir(filepath.Dir(filepath.Dir(path)))}
	if !reflect.DeepEqual(*restartCalls, wantRestart) {
		t.Fatalf("cluster restart lost first-frame provenance: calls=%v, want %v", *restartCalls, wantRestart)
	}
}

func TestW4ReconfigActivationFirstFrameProvenanceSurvivesRestart(t *testing.T) {
	memory := NewMemoryActivationStore()
	manager := configureDurableTestManager(t, memory)
	certificate := driveValidActivation(t, manager)
	record, err := memory.Load()
	if err != nil || record == nil {
		t.Fatalf("build activation record: record=%v err=%v", record, err)
	}
	path := filepath.Join(t.TempDir(), "level-one", "level-two", "activation.jsonl")
	store, err := NewFileActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	want := w4ReconfigFirstFrameDirectorySyncFailure(t, filepath.Dir(filepath.Dir(path)), func(syncDirectory func(string) error) {
		store.syncDirectory = syncDirectory
	})
	if err := store.CompareAndInstall(certificate.TransitionVersion-1, *record); !errors.Is(err, want.err) {
		t.Fatalf("first activation frame directory-sync failure=%v, want %v", err, want.err)
	}
	wantCalls := []string{filepath.Dir(path), filepath.Dir(filepath.Dir(path))}
	if !reflect.DeepEqual(want.calls, wantCalls) {
		t.Fatalf("activation first-frame sync calls=%v, want %v", want.calls, wantCalls)
	}
	w4ReconfigAssertProvenanceSidecar(t, path)

	restarted, err := NewFileActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	restartCalls := w4ReconfigInstallDirectorySyncRecorder(t, nil, func(syncDirectory func(string) error) {
		restarted.syncDirectory = syncDirectory
	})
	if _, err := restarted.Load(); err != nil {
		t.Fatalf("activation restart load after first-frame sync failure: %v", err)
	}
	wantRestart := []string{filepath.Dir(path), filepath.Dir(filepath.Dir(path)), filepath.Dir(filepath.Dir(filepath.Dir(path)))}
	if !reflect.DeepEqual(*restartCalls, wantRestart) {
		t.Fatalf("activation restart lost first-frame provenance: calls=%v, want %v", *restartCalls, wantRestart)
	}
}

func TestW4ReconfigTransitionFirstFrameProvenanceSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "level-one", "level-two", "transition.jsonl")
	journal, err := NewCertifiedTransitionJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	certificate := journalTestCertificate(t, 1, 1, []uint64{1, 2, 3, 4, 5}, "w4-provenance")
	want := w4ReconfigFirstFrameDirectorySyncFailure(t, filepath.Dir(filepath.Dir(path)), func(syncDirectory func(string) error) {
		journal.syncDirectory = syncDirectory
	})
	if err := journal.AppendPending(certificate); !errors.Is(err, want.err) {
		t.Fatalf("first transition frame directory-sync failure=%v, want %v", err, want.err)
	}
	wantCalls := []string{filepath.Dir(path), filepath.Dir(filepath.Dir(path))}
	if !reflect.DeepEqual(want.calls, wantCalls) {
		t.Fatalf("transition first-frame sync calls=%v, want %v", want.calls, wantCalls)
	}
	w4ReconfigAssertProvenanceSidecar(t, path)

	restarted, err := NewCertifiedTransitionJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	restartCalls := w4ReconfigInstallDirectorySyncRecorder(t, nil, func(syncDirectory func(string) error) {
		restarted.syncDirectory = syncDirectory
	})
	if _, err := restarted.Load(); err != nil {
		t.Fatalf("transition restart load after first-frame sync failure: %v", err)
	}
	wantRestart := []string{filepath.Dir(path), filepath.Dir(filepath.Dir(path)), filepath.Dir(filepath.Dir(filepath.Dir(path)))}
	if !reflect.DeepEqual(*restartCalls, wantRestart) {
		t.Fatalf("transition restart lost first-frame provenance: calls=%v, want %v", *restartCalls, wantRestart)
	}
}

type w4ReconfigSyncFailure struct {
	err   error
	calls []string
}

func w4ReconfigFirstFrameDirectorySyncFailure(t *testing.T, failDirectory string, setSyncDirectory func(func(string) error)) *w4ReconfigSyncFailure {
	t.Helper()
	result := &w4ReconfigSyncFailure{err: errors.New("injected reconfiguration first-frame directory sync failure")}
	setSyncDirectory(func(directory string) error {
		result.calls = append(result.calls, directory)
		if directory == failDirectory {
			return result.err
		}
		return nil
	})
	return result
}

func w4ReconfigInstallDirectorySyncRecorder(t *testing.T, calls *[]string, setSyncDirectory func(func(string) error)) *[]string {
	t.Helper()
	if calls == nil {
		calls = new([]string)
	}
	*calls = (*calls)[:0]
	setSyncDirectory(func(directory string) error {
		*calls = append(*calls, directory)
		return nil
	})
	return calls
}

func w4ReconfigAssertProvenanceSidecar(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path + ".provenance"); err != nil {
		t.Fatalf("first-frame provenance sidecar missing: %v", err)
	}
}
