package reconfig

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
)

type exactActivationAckDigestProvider interface {
	DurableActivationDigestsFor(rank uint64, blockHash []byte) (ActivationAckDigests, error)
}

type activationAckDigestValidator interface {
	ValidateActivationAckDigests(rank uint64, blockHash []byte, candidate ActivationAckDigests) error
}

// ackHistoryStore is deliberately read-only: the ACK lookup must validate the
// complete durable history it reads, rather than relying on a coordinator's
// mutable installed view.
type ackHistoryStore struct {
	records []ClusterActivationRecord
}

func (s *ackHistoryStore) Load() (*ClusterActivationRecord, error) {
	if s == nil {
		return nil, errors.New("nil ACK history store")
	}
	if len(s.records) == 0 {
		return nil, nil
	}
	record := cloneClusterActivationRecord(s.records[len(s.records)-1])
	return &record, nil
}

func (s *ackHistoryStore) LoadHistory() ([]ClusterActivationRecord, error) {
	if s == nil {
		return nil, errors.New("nil ACK history store")
	}
	history := make([]ClusterActivationRecord, len(s.records))
	for index, record := range s.records {
		history[index] = cloneClusterActivationRecord(record)
	}
	return history, nil
}

func (s *ackHistoryStore) CompareAndInstall(uint64, ClusterActivationRecord) error {
	return errors.New("ACK history store is read-only")
}

func exactActivationAckProviderForTest(t *testing.T, coordinator *CertifiedActivationCoordinator) exactActivationAckDigestProvider {
	t.Helper()
	provider, ok := any(coordinator).(exactActivationAckDigestProvider)
	if !ok {
		t.Fatal("coordinator must expose the exact activation ACK digest contract")
	}
	return provider
}

func activationAckDigestValidatorForTest(t *testing.T, coordinator *CertifiedActivationCoordinator) activationAckDigestValidator {
	t.Helper()
	validator, ok := any(coordinator).(activationAckDigestValidator)
	if !ok {
		t.Fatal("coordinator must expose the coordinator-owned activation ACK validator")
	}
	return validator
}

func cloneActivationAckDigestsForTest(digests ActivationAckDigests) ActivationAckDigests {
	digests.BlockHash = append([]byte(nil), digests.BlockHash...)
	digests.ActivationRecordDigest = append([]byte(nil), digests.ActivationRecordDigest...)
	digests.LaneCutDigest = append([]byte(nil), digests.LaneCutDigest...)
	digests.GBCCommitDigest = append([]byte(nil), digests.GBCCommitDigest...)
	digests.TransitionDigest = append([]byte(nil), digests.TransitionDigest...)
	return digests
}

func installAckFixture(t *testing.T, store ClusterActivationStore) (*CertifiedActivationCoordinator, ClusterActivationRecord, coordinatorFixture) {
	t.Helper()
	fixture := newCoordinatorFixture(t)
	coordinator, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.AuthorizeAndInstall(fixture.request); err != nil {
		t.Fatalf("install activation fixture: %v", err)
	}
	record, err := store.Load()
	if err != nil || record == nil {
		t.Fatalf("load activation fixture: record=%v err=%v", record, err)
	}
	return coordinator, *record, fixture
}

func expectedActivationAckDigests(t *testing.T, record ClusterActivationRecord) ActivationAckDigests {
	t.Helper()
	cuts := make([]CertifiedLaneCut, 0, len(record.Lanes))
	for _, lane := range record.Lanes {
		cuts = append(cuts, lane.Cut)
	}
	laneCutDigest, err := LaneCutsDigest(cuts)
	if err != nil {
		t.Fatal(err)
	}
	return ActivationAckDigests{
		Rank:                   record.Request.ActivationRank,
		BlockHash:              append([]byte(nil), record.Request.CommittedBlockHash...),
		ActivationRecordDigest: append([]byte(nil), record.RecordDigest...),
		LaneCutDigest:          append([]byte(nil), laneCutDigest[:]...),
		GBCCommitDigest:        append([]byte(nil), record.GBC.Digest...),
		TransitionDigest:       append([]byte(nil), record.GBC.PayloadDigest...),
	}
}

func TestDurableActivationDigestsForReturnsAllExactAckFields(t *testing.T) {
	store := NewMemoryClusterActivationStore()
	coordinator, record, _ := installAckFixture(t, store)
	provider := exactActivationAckProviderForTest(t, coordinator)

	got, err := provider.DurableActivationDigestsFor(record.Request.ActivationRank, record.Request.CommittedBlockHash)
	if err != nil {
		t.Fatalf("lookup exact activation ACK digests: %v", err)
	}
	want := expectedActivationAckDigests(t, record)
	if got.Rank != want.Rank || !bytes.Equal(got.BlockHash, want.BlockHash) ||
		!bytes.Equal(got.ActivationRecordDigest, want.ActivationRecordDigest) ||
		!bytes.Equal(got.LaneCutDigest, want.LaneCutDigest) ||
		!bytes.Equal(got.GBCCommitDigest, want.GBCCommitDigest) ||
		!bytes.Equal(got.TransitionDigest, want.TransitionDigest) {
		t.Fatalf("exact activation ACK digests=%+v, want=%+v", got, want)
	}
}

func TestDurableActivationDigestsForReturnsOwnedCopies(t *testing.T) {
	coordinator, record, _ := installAckFixture(t, NewMemoryClusterActivationStore())
	provider := exactActivationAckProviderForTest(t, coordinator)
	got, err := provider.DurableActivationDigestsFor(record.Request.ActivationRank, record.Request.CommittedBlockHash)
	if err != nil {
		t.Fatal(err)
	}
	got.BlockHash[0] ^= 0xff
	got.ActivationRecordDigest[0] ^= 0xff
	got.LaneCutDigest[0] ^= 0xff
	got.GBCCommitDigest[0] ^= 0xff
	got.TransitionDigest[0] ^= 0xff
	reloaded, err := provider.DurableActivationDigestsFor(record.Request.ActivationRank, record.Request.CommittedBlockHash)
	if err != nil {
		t.Fatal(err)
	}
	want := expectedActivationAckDigests(t, record)
	if !activationAckDigestsEqual(reloaded, want) {
		t.Fatalf("mutating returned ACK digests changed durable evidence: got=%+v want=%+v", reloaded, want)
	}
}

func TestValidateActivationAckDigestsRejectsCandidateSubstitution(t *testing.T) {
	coordinator, record, _ := installAckFixture(t, NewMemoryClusterActivationStore())
	want := expectedActivationAckDigests(t, record)
	mutations := map[string]func(*ActivationAckDigests){
		"record": func(candidate *ActivationAckDigests) {
			candidate.ActivationRecordDigest[0] ^= 0xff
		},
		"lane-cut": func(candidate *ActivationAckDigests) {
			candidate.LaneCutDigest[0] ^= 0xff
		},
		"gbc": func(candidate *ActivationAckDigests) {
			candidate.GBCCommitDigest[0] ^= 0xff
		},
		"transition": func(candidate *ActivationAckDigests) {
			candidate.TransitionDigest[0] ^= 0xff
		},
		"rank": func(candidate *ActivationAckDigests) {
			candidate.Rank++
		},
		"block-hash": func(candidate *ActivationAckDigests) {
			candidate.BlockHash[0] ^= 0xff
		},
	}
	validator := activationAckDigestValidatorForTest(t, coordinator)
	if err := validator.ValidateActivationAckDigests(record.Request.ActivationRank, record.Request.CommittedBlockHash, want); err != nil {
		t.Fatalf("valid candidate activation ACK rejected: %v", err)
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := cloneActivationAckDigestsForTest(want)
			mutate(&candidate)
			err := validator.ValidateActivationAckDigests(record.Request.ActivationRank, record.Request.CommittedBlockHash, candidate)
			if err == nil {
				t.Fatal("candidate activation ACK substitution was accepted")
			}
			if !IsRecoveryRequired(err) {
				t.Fatalf("candidate substitution error=%v, class=%s; want RecoveryRequired", err, Classify(err))
			}
		})
	}
}

func TestDurableActivationDigestsForOlderActivationDoesNotBindLatestTransition(t *testing.T) {
	pathStore := NewMemoryClusterActivationStore()
	firstCoordinator, firstRecord, fixture := installAckFixture(t, pathStore)
	secondFixture := newSuccessorCoordinatorFixture(t, firstCoordinator, fixture)
	secondCoordinator, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, secondFixture, pathStore, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
	if err != nil {
		t.Fatal(err)
	}
	if err := secondCoordinator.AuthorizeAndInstall(secondFixture.request); err != nil {
		t.Fatalf("install second activation: %v", err)
	}
	latestRecord, err := pathStore.Load()
	if err != nil || latestRecord == nil {
		t.Fatalf("load latest activation: record=%v err=%v", latestRecord, err)
	}
	if bytes.Equal(firstRecord.RecordDigest, latestRecord.RecordDigest) {
		t.Fatal("fixture did not create two distinct activation records")
	}

	got, err := exactActivationAckProviderForTest(t, firstCoordinator).DurableActivationDigestsFor(firstRecord.Request.ActivationRank, firstRecord.Request.CommittedBlockHash)
	if err != nil {
		t.Fatalf("lookup older activation ACK digests: %v", err)
	}
	want := expectedActivationAckDigests(t, firstRecord)
	if !bytes.Equal(got.ActivationRecordDigest, want.ActivationRecordDigest) ||
		!bytes.Equal(got.LaneCutDigest, want.LaneCutDigest) ||
		!bytes.Equal(got.GBCCommitDigest, want.GBCCommitDigest) ||
		!bytes.Equal(got.TransitionDigest, want.TransitionDigest) {
		t.Fatalf("older activation ACK digests=%+v, want=%+v (latest=%x)", got, want, latestRecord.RecordDigest)
	}
}

func TestDurableActivationDigestsForRejectsAnyDurableDigestSubstitution(t *testing.T) {
	mutations := map[string]func(*ClusterActivationRecord){
		"record": func(record *ClusterActivationRecord) {
			record.RecordDigest[0] ^= 0xff
		},
		"gbc-commit": func(record *ClusterActivationRecord) {
			record.GBC.Digest[0] ^= 0xff
		},
		"transition": func(record *ClusterActivationRecord) {
			record.GBC.PayloadDigest[0] ^= 0xff
		},
		"lane-cut": func(record *ClusterActivationRecord) {
			record.Lanes[0].Cut.StateRoot[0] ^= 0xff
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			coordinator, record, _ := installAckFixture(t, NewMemoryClusterActivationStore())
			mutated := cloneClusterActivationRecord(record)
			mutate(&mutated)
			coordinator.store = &ackHistoryStore{records: []ClusterActivationRecord{mutated}}

			_, err := exactActivationAckProviderForTest(t, coordinator).DurableActivationDigestsFor(record.Request.ActivationRank, record.Request.CommittedBlockHash)
			if err == nil {
				t.Fatal("digest substitution was accepted")
			}
			if !IsRecoveryRequired(err) {
				t.Fatalf("digest substitution error=%v, class=%s; want RecoveryRequired", err, Classify(err))
			}
		})
	}
}

func TestDurableActivationDigestsForRejectsDuplicateRankHashHistory(t *testing.T) {
	coordinator, record, _ := installAckFixture(t, NewMemoryClusterActivationStore())
	duplicate := cloneClusterActivationRecord(record)
	coordinator.store = &ackHistoryStore{records: []ClusterActivationRecord{record, duplicate}}

	_, err := exactActivationAckProviderForTest(t, coordinator).DurableActivationDigestsFor(record.Request.ActivationRank, record.Request.CommittedBlockHash)
	if err == nil {
		t.Fatal("duplicate rank/hash history was accepted")
	}
	if !IsRecoveryRequired(err) {
		t.Fatalf("duplicate rank/hash error=%v, class=%s; want RecoveryRequired", err, Classify(err))
	}
}

func TestDurableActivationDigestsForRejectsMissingAndHashMismatch(t *testing.T) {
	coordinator, record, _ := installAckFixture(t, NewMemoryClusterActivationStore())
	provider := exactActivationAckProviderForTest(t, coordinator)
	if _, err := provider.DurableActivationDigestsFor(record.Request.ActivationRank+1, record.Request.CommittedBlockHash); err == nil || !IsRecoveryRequired(err) {
		t.Fatalf("missing activation error=%v, class=%s; want RecoveryRequired", err, Classify(err))
	}
	wrongHash := append([]byte(nil), record.Request.CommittedBlockHash...)
	wrongHash[0] ^= 0xff
	if _, err := provider.DurableActivationDigestsFor(record.Request.ActivationRank, wrongHash); err == nil || !IsRecoveryRequired(err) {
		t.Fatalf("hash mismatch error=%v, class=%s; want RecoveryRequired", err, Classify(err))
	}
}

func TestDurableActivationDigestsForRejectsSameRankDifferentHashHistory(t *testing.T) {
	coordinator, record, _ := installAckFixture(t, NewMemoryClusterActivationStore())
	conflict := cloneClusterActivationRecord(record)
	conflict.Request.CommittedBlockHash[0] ^= 0xff
	cuts := make([]CertifiedLaneCut, 0, len(conflict.Lanes))
	for _, lane := range conflict.Lanes {
		cuts = append(cuts, lane.Cut)
	}
	payload, err := CanonicalMembershipTransitionBytes(conflict.Request, conflict.AuthorityState, cuts)
	if err != nil {
		t.Fatal(err)
	}
	payloadDigest := sha256.Sum256(payload)
	conflict.GBC.Payload = payload
	conflict.GBC.PayloadDigest = payloadDigest[:]
	gbcDigest := gbcCommitCertificateDigest(conflict.GBC)
	for laneIndex := range conflict.Lanes {
		conflict.Lanes[laneIndex].Certificate.GBC = cloneGBCCert(conflict.GBC)
		statement := &conflict.Lanes[laneIndex].Certificate.HandoffFence.Statement
		statement.GBCPayloadDigest = append([]byte(nil), conflict.GBC.PayloadDigest...)
		statement.GBCCertificateDigest = append([]byte(nil), gbcDigest[:]...)
		activationDigest := activationCertificateDigest(conflict.Lanes[laneIndex].Certificate)
		conflict.Lanes[laneIndex].ActivationDigest = append([]byte(nil), activationDigest[:]...)
	}
	// Keep the frame otherwise syntactically valid to exercise the lookup's
	// rank uniqueness fence rather than a malformed-record shortcut.
	finalizeClusterActivationRecord(&conflict)
	if err := conflict.Validate(); err != nil {
		t.Fatalf("build same-rank/different-hash fixture: %v", err)
	}
	coordinator.store = &ackHistoryStore{records: []ClusterActivationRecord{record, conflict}}

	_, err = exactActivationAckProviderForTest(t, coordinator).DurableActivationDigestsFor(record.Request.ActivationRank, record.Request.CommittedBlockHash)
	if err == nil {
		t.Fatal("same-rank/different-hash history was accepted")
	}
	if !IsRecoveryRequired(err) {
		t.Fatalf("same-rank/different-hash error=%v, class=%s; want RecoveryRequired", err, Classify(err))
	}
}

func TestDurableActivationDigestsForReportsUsefulFailureContext(t *testing.T) {
	coordinator, record, _ := installAckFixture(t, NewMemoryClusterActivationStore())
	coordinator.store = &ackHistoryStore{records: nil}
	_, err := exactActivationAckProviderForTest(t, coordinator).DurableActivationDigestsFor(record.Request.ActivationRank, record.Request.CommittedBlockHash)
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte(fmt.Sprintf("rank %d", record.Request.ActivationRank))) {
		t.Fatalf("missing lookup error=%v does not identify rank", err)
	}
}
