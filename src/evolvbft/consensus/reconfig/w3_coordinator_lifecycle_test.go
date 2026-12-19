package reconfig

import (
	"errors"
	"path/filepath"
	"testing"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

// w3CoordinatorJournalConfig builds the strict production-shaped coordinator
// configuration used by the lifecycle tests.  Each lane gets its own durable
// journal path; the restart test deliberately reopens those paths through new
// handles so it exercises durable reload rather than an in-memory cache.
func w3CoordinatorJournalConfig(t *testing.T, fixture coordinatorFixture, store ClusterActivationStore, installer ClusterActivationInstaller, root string) CertifiedActivationCoordinatorConfig {
	t.Helper()
	config := coordinatorConfig(t, fixture, store, installer)
	config.RequireCertifiedTransitionJournal = true
	config.TransitionJournalsByLane = make(map[uint64]CertifiedTransitionJournal, len(fixture.installed))
	for lane := range fixture.installed {
		journal, err := NewFileCertifiedTransitionJournal(filepath.Join(root, "transition-lane-"+itoaForW3(lane)+".jsonl"))
		if err != nil {
			t.Fatalf("create lane %d transition journal: %v", lane, err)
		}
		config.TransitionJournalsByLane[lane] = journal
	}
	return config
}

// Keep the helper independent of fmt so the test's path construction remains
// deterministic and small.
func itoaForW3(value uint64) string {
	if value == 0 {
		return "0"
	}
	var digits [20]byte
	index := len(digits)
	for value > 0 {
		index--
		digits[index] = byte('0' + value%10)
		value /= 10
	}
	return string(digits[index:])
}

func TestW3CoordinatorInstallerFailureKeepsPreparedForRestartRecovery(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	journalRoot := t.TempDir()
	firstConfig := w3CoordinatorJournalConfig(t, fixture, store, ClusterActivationInstallerFunc(func(ClusterActivationRecord, map[uint64]LaneSecurityContext, bool) error {
		return errors.New("injected consumer installer failure")
	}), journalRoot)
	first, err := NewCertifiedActivationCoordinator(firstConfig)
	if err != nil {
		t.Fatal(err)
	}
	installErr := first.AuthorizeAndInstall(fixture.request)
	if installErr == nil {
		t.Fatal("consumer installer failure must be reported")
	}
	if durable, err := store.Load(); err != nil || durable == nil {
		t.Fatalf("consumer failure must follow durable cluster record: install_err=%v record=%v err=%v", installErr, durable, err)
	}
	if !first.IsFenced() {
		t.Fatal("consumer installer failure must keep the coordinator fenced")
	}
	for lane, journal := range firstConfig.TransitionJournalsByLane {
		snapshot, loadErr := journal.LoadTransitionJournal()
		if loadErr != nil {
			t.Fatalf("load lane %d journal after consumer failure: %v", lane, loadErr)
		}
		if snapshot.RecoveryFence || snapshot.State != TransitionJournalPrepared {
			t.Fatalf("lane %d journal state=%s fence=%v, want Prepared without terminal recovery fence", lane, snapshot.State, snapshot.RecoveryFence)
		}
		for _, record := range snapshot.History {
			if record.FormatVersion == transitionJournalRecoveryFormatVersion {
				if record.Irreversible != recoverableJournalIrreversible(record.State) {
					t.Fatalf("lane %d recovery phase has incorrect irreversibility", lane)
				}
				continue
			}
			switch record.State {
			case TransitionJournalPending, TransitionJournalAnchored, TransitionJournalPrepared:
				if record.Irreversible {
					t.Fatalf("lane %d non-terminal state %s was marked irreversible", lane, record.State)
				}
			case TransitionJournalInstalled, TransitionJournalRecoveryRequired:
				if !record.Irreversible {
					t.Fatalf("lane %d terminal state %s was not marked irreversible", lane, record.State)
				}
			}
		}
	}

	// Reopen every lane journal to model a process restart. Recovery must invoke
	// the certified installer in recovery mode and only then publish Installed.
	reopened := make(map[uint64]CertifiedTransitionJournal, len(firstConfig.TransitionJournalsByLane))
	for lane := range firstConfig.TransitionJournalsByLane {
		journal, openErr := NewFileCertifiedTransitionJournal(filepath.Join(journalRoot, "transition-lane-"+itoaForW3(lane)+".jsonl"))
		if openErr != nil {
			t.Fatalf("reopen lane %d transition journal: %v", lane, openErr)
		}
		reopened[lane] = journal
	}
	secondConfig := coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(func(record ClusterActivationRecord, contexts map[uint64]LaneSecurityContext, recovering bool) error {
		if !recovering {
			return errors.New("restart recovery used live installer mode")
		}
		return activateCoordinatorContexts(record, contexts, true)
	}))
	secondConfig.RequireCertifiedTransitionJournal = true
	secondConfig.TransitionJournalsByLane = reopened
	second, err := NewCertifiedActivationCoordinator(secondConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Recover(); err != nil {
		t.Fatalf("restart recovery from Prepared journals: %v", err)
	}
	if second.IsFenced() {
		t.Fatal("successful restart reconciliation left coordinator fenced")
	}
	for lane, journal := range reopened {
		snapshot, loadErr := journal.LoadTransitionJournal()
		if loadErr != nil {
			t.Fatalf("load recovered lane %d journal: %v", lane, loadErr)
		}
		if snapshot.State != TransitionJournalInstalled || snapshot.RecoveryFence {
			t.Fatalf("lane %d recovered journal state=%s fence=%v, want Installed/unfenced", lane, snapshot.State, snapshot.RecoveryFence)
		}
	}
}

func TestW3CoordinatorHandoffFailureKeepsAuthenticatedAttemptForEveryLane(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	config := w3CoordinatorJournalConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts), t.TempDir())
	config.HandoffAuthority = HandoffFenceAuthorityFunc(func(typesStatement types.HandoffFenceStatement, oldMembers []uint64, quorum int, registry *ebcrypto.KeyRegistry) (HandoffFenceCertificate, error) {
		return HandoffFenceCertificate{}, errors.New("injected pre-record handoff failure")
	})
	coordinator, err := NewCertifiedActivationCoordinator(config)
	if err != nil {
		t.Fatal(err)
	}
	err = coordinator.AuthorizeAndInstall(fixture.request)
	if err == nil || !IsRecoveryRequired(err) {
		t.Fatalf("pre-record handoff failure=%v, want RecoveryRequired", err)
	}
	if durable, loadErr := store.Load(); loadErr != nil || durable != nil {
		t.Fatalf("pre-record handoff failure must not publish cluster record: record=%v err=%v", durable, loadErr)
	}
	if !coordinator.IsFenced() {
		t.Fatal("pre-record handoff failure must keep coordinator fenced")
	}
	for lane, journal := range config.TransitionJournalsByLane {
		snapshot, loadErr := journal.LoadTransitionJournal()
		if loadErr != nil {
			t.Fatalf("load lane %d journal after pre-record failure: %v", lane, loadErr)
		}
		if snapshot.RecoveryFence || (snapshot.State != TransitionJournalAnchored && snapshot.State != TransitionJournalHandoffStarted) || len(snapshot.Record.RecoveryMaterial) == 0 || len(snapshot.Record.RecoveryGBC) == 0 {
			t.Fatalf("lane %d lost its authenticated recoverable phase: state=%s", lane, snapshot.State)
		}
	}
}
