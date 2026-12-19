package reconfig

import (
	"bytes"
	"errors"
	"testing"

	"evolvbft/evolvbft/types"
)

// A coordinator that has failed its error-bearing unfence callback is already
// past a consumer/recovery boundary.  Re-entering AuthorizeAndInstall must
// not turn that method into an implicit recovery path: only Recover may clear
// the fence after reloading all durable state.
func TestW3FencedCoordinatorCannotAuthorizeEvenAnIdempotentActivation(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	unfenceCalls := 0
	config := coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts))
	config.UnfenceWithError = func() error {
		unfenceCalls++
		if unfenceCalls == 1 {
			return errors.New("injected consumer reconciliation failure")
		}
		return nil
	}
	coordinator, err := NewCertifiedActivationCoordinator(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.AuthorizeAndInstall(fixture.request); err == nil || !IsRecoveryRequired(err) {
		t.Fatalf("initial error-bearing unfence failure=%v, want RecoveryRequired", err)
	}
	if !coordinator.IsFenced() {
		t.Fatal("initial consumer reconciliation failure did not leave coordinator fenced")
	}

	if err := coordinator.AuthorizeAndInstall(fixture.request); err == nil || !IsRecoveryRequired(err) {
		t.Fatalf("fenced idempotent authorization=%v, want RecoveryRequired", err)
	}
	if !coordinator.IsFenced() {
		t.Fatal("AuthorizeAndInstall cleared a fence without an explicit Recover")
	}
	if unfenceCalls != 1 {
		t.Fatalf("fenced authorization retried the unfence callback %d times, want 1", unfenceCalls)
	}
}

// A successor-configured node does not enter the full ActivationManager
// replay path during recovery.  The persisted-evidence gate must therefore
// bind every V2 statement field to the durable lane cut itself; otherwise an
// attacker can replace a request/prefix/root tuple, update the detached key
// certificate digest, and present a self-consistent but different snapshot.
func TestW3PersistedSuccessorRecoveryRejectsStateSyncTupleOutsideLaneCut(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	coordinator, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.AuthorizeAndInstall(fixture.request); err != nil {
		t.Fatal(err)
	}
	record, err := store.Load()
	if err != nil || record == nil {
		t.Fatalf("load durable activation: record=%v err=%v", record, err)
	}

	lane := cloneClusterActivationRecord(*record).Lanes[0]
	candidate := cloneStateSyncCertificates(lane.Certificate.StateSyncCertificates)[0]
	v2, err := candidate.V2Certificate()
	if err != nil {
		t.Fatal(err)
	}
	v2.Statement.RequestID = append([]byte(nil), v2.Statement.RequestID...)
	v2.Statement.RequestID[0] ^= 0x80
	// NewStateSyncReceiptV2 checks the receipt/statement relation but does not
	// manufacture an authority signature.  The old acknowledgement is kept so
	// this test isolates the missing durable-cut binding rather than a crypto
	// forgery check.
	v2.Receipt, err = types.NewStateSyncReceiptV2(v2.Statement, v2.TargetAcknowledgement, v2.Statement.StateRoot, v2.Statement.SnapshotDigest, true)
	if err != nil {
		t.Fatal(err)
	}
	candidate.V2 = &v2
	lane.Certificate.StateSyncCertificates[0] = candidate
	stateSyncDigest := types.StateSyncCertificateDigest(candidate)
	lane.EpochKeyCertificates[0].StateSyncDigest = append([]byte(nil), stateSyncDigest[:]...)
	if err := types.SignEpochKeyCertificate(&lane.EpochKeyCertificates[0], fixture.authorityPrivate); err != nil {
		t.Fatal(err)
	}

	coordinator.mu.Lock()
	registry := coordinator.registriesByLane[lane.Lane]
	coordinator.mu.Unlock()
	if registry == nil {
		t.Fatal("missing installed lane registry")
	}
	if err := validatePersistedLaneAuthorityEvidence(registry, lane.PreviousInstalled, record.Request, record.GBC, lane, fixture.authorityKeys); err == nil {
		t.Fatal("persisted successor recovery accepted a V2 request identity outside the durable lane cut")
	} else if bytes.Equal(v2.Statement.RequestID, lane.Cut.RequestID) {
		t.Fatal("test mutation did not leave the lane cut request identity unchanged")
	}
}
