package reconfig

import (
	"errors"
	"path/filepath"
	"testing"
)

// failInstalledTransitionJournal injects a single post-record journal write
// failure.  It deliberately leaves the underlying durable journal untouched
// so the test can distinguish a recoverable Prepared boundary from a terminal
// RecoveryRequired tombstone.
type failInstalledTransitionJournal struct {
	inner *FileCertifiedTransitionJournal
	fail  bool
}

func (j *failInstalledTransitionJournal) LoadTransitionJournal() (TransitionJournalSnapshot, error) {
	return j.inner.LoadTransitionJournal()
}

func (j *failInstalledTransitionJournal) AppendTransitionState(expectedTailDigest []byte, next TransitionStateRecord) error {
	if j.fail && next.State == TransitionJournalInstalled {
		j.fail = false
		return errors.New("injected installed journal append failure")
	}
	return j.inner.AppendTransitionState(expectedTailDigest, next)
}

func TestW3PostRecordInstalledJournalFailureRemainsRecoverable(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	root := t.TempDir()
	config := w3CoordinatorJournalConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts), root)
	baseLaneZero, ok := config.TransitionJournalsByLane[0].(*FileCertifiedTransitionJournal)
	if !ok || baseLaneZero == nil {
		t.Fatal("lane zero journal is not the expected file implementation")
	}
	config.TransitionJournalsByLane[0] = &failInstalledTransitionJournal{inner: baseLaneZero, fail: true}
	first, err := NewCertifiedActivationCoordinator(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.AuthorizeAndInstall(fixture.request); err == nil || !IsRecoveryRequired(err) {
		t.Fatalf("post-record installed journal failure=%v, want RecoveryRequired", err)
	}
	if durable, loadErr := store.Load(); loadErr != nil || durable == nil {
		t.Fatalf("installed journal failure must follow durable cluster record: record=%v err=%v", durable, loadErr)
	}
	if !first.IsFenced() {
		t.Fatal("post-record journal failure must keep the coordinator fenced")
	}
	for lane, journal := range config.TransitionJournalsByLane {
		snapshot, loadErr := journal.LoadTransitionJournal()
		if loadErr != nil {
			t.Fatalf("load lane %d journal after injected failure: %v", lane, loadErr)
		}
		if snapshot.RecoveryFence || (snapshot.State != TransitionJournalPrepared && snapshot.State != TransitionJournalInstalled) {
			t.Fatalf("lane %d journal state=%s fence=%v, want recoverable Prepared/Installed without tombstone", lane, snapshot.State, snapshot.RecoveryFence)
		}
	}

	// Reopen through fresh handles to model a process restart.  The one-shot
	// failure has been consumed, so recovery may finalize every Prepared lane.
	reopened := make(map[uint64]CertifiedTransitionJournal, len(config.TransitionJournalsByLane))
	for lane := range config.TransitionJournalsByLane {
		journal, openErr := NewFileCertifiedTransitionJournal(filepath.Join(root, "transition-lane-"+itoaForW3(lane)+".jsonl"))
		if openErr != nil {
			t.Fatalf("reopen lane %d journal: %v", lane, openErr)
		}
		reopened[lane] = journal
	}
	restartConfig := coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(func(record ClusterActivationRecord, contexts map[uint64]LaneSecurityContext, recovering bool) error {
		if !recovering {
			return errors.New("restart recovery used live installer mode")
		}
		return activateCoordinatorContexts(record, contexts, true)
	}))
	restartConfig.RequireCertifiedTransitionJournal = true
	restartConfig.TransitionJournalsByLane = reopened
	second, err := NewCertifiedActivationCoordinator(restartConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Recover(); err != nil {
		t.Fatalf("restart recovery from post-record Prepared journals: %v", err)
	}
	if second.IsFenced() {
		t.Fatal("successful restart recovery left coordinator fenced")
	}
	for lane, journal := range reopened {
		snapshot, loadErr := journal.LoadTransitionJournal()
		if loadErr != nil {
			t.Fatalf("load recovered lane %d journal: %v", lane, loadErr)
		}
		if snapshot.RecoveryFence || snapshot.State != TransitionJournalInstalled {
			t.Fatalf("lane %d recovered state=%s fence=%v, want Installed/unfenced", lane, snapshot.State, snapshot.RecoveryFence)
		}
	}
}
