package gbc

import (
	"encoding/hex"
	"errors"
	"reflect"
	"testing"

	"evolvbft/evolvbft/types"
)

// TestDurableAuthorityRejectsSelfConsistentCertificateFieldSubstitutions is
// intentionally a red test against the old context-free rotation path.  Each
// mutation below is re-signed by the fixture, so the candidate certificate is
// internally self-consistent.  The durable authority seed still names only
// the original entry digest; a certificate cannot replace the verifier-owned
// StateSync V2 tuple by replacing a field and signing the replacement.
func TestDurableAuthorityRejectsSelfConsistentCertificateFieldSubstitutions(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*types.StateSyncStatementV2)
	}{
		{
			name: "committed-block-hash",
			mutate: func(statement *types.StateSyncStatementV2) {
				statement.CommittedBlockHash = digestBytes("authority-integration-block-substitution")
			},
		},
		{
			name: "state-root",
			mutate: func(statement *types.StateSyncStatementV2) {
				statement.StateRoot = digestBytes("authority-integration-state-root-substitution")
			},
		},
		{
			name: "snapshot-range",
			mutate: func(statement *types.StateSyncStatementV2) {
				statement.SnapshotStart = 7
				statement.SnapshotEnd = 9
			},
		},
		{
			name: "snapshot-digest",
			mutate: func(statement *types.StateSyncStatementV2) {
				statement.SnapshotDigest = digestBytes("authority-integration-snapshot-substitution")
			},
		},
		{
			name: "request-id",
			mutate: func(statement *types.StateSyncStatementV2) {
				statement.RequestID = digestBytes("authority-integration-request-substitution")
			},
		},
		{
			name: "transition-digest",
			mutate: func(statement *types.StateSyncStatementV2) {
				statement.TransitionDigest = digestBytes("authority-integration-transition-substitution")
			},
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			fixture := newG1ARotationFixture(t)
			store := NewMemoryNodeStateStore()
			provider := NewDurableStateSyncAuthorityProvider(store)
			node, err := NewNodeWithStateStore(NodeConfig{
				NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
				Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
				KeyRegistry: fixture.registry, RequireCertifiedKeyLifecycle: true,
				StateSyncAuthorityProvider: provider,
			}, NewChannelTransportSet(1, 8)[0], store)
			if err != nil {
				t.Fatal(err)
			}
			target := fixture.nextCommittee.MemberIDs[0]
			seed, err := PrepareRotationAuthoritySeedV1(rotationAuthoritySeedQueryForTest(fixture, target), fixture.contexts[target])
			if err != nil {
				t.Fatal(err)
			}
			if err := node.AppendRotationAuthoritySeed(seed); err != nil {
				t.Fatalf("append original authority seed: %v", err)
			}
			beforeRegistry, err := fixture.registry.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			beforeDurable, err := store.Load()
			if err != nil || beforeDurable == nil {
				t.Fatalf("load durable state before substitution: %v", err)
			}
			mutated := fixture.mutatedEntry(t, test.mutate)

			node.mu.Lock()
			err = node.applyCommittedEntryLocked(mutated)
			node.mu.Unlock()
			if err == nil {
				t.Fatal("self-consistent certificate field substitution was accepted")
			}
			if !errors.Is(err, ErrStateSyncAuthorityUnavailable) {
				t.Fatalf("substitution was rejected for an unrelated reason: %v", err)
			}
			if node.log.Height() != 1 || node.committee.Version != fixture.oldCommittee.Version || len(node.rotationAuthorityRecords) != 0 {
				t.Fatalf("rejected substitution changed GBC state: height=%d committee=%d records=%d err=%v", node.log.Height(), node.committee.Version, len(node.rotationAuthorityRecords), err)
			}
			afterRegistry, err := fixture.registry.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(beforeRegistry, afterRegistry) {
				t.Fatal("rejected substitution changed the live key registry")
			}
			afterDurable, err := store.Load()
			if err != nil || afterDurable == nil {
				t.Fatalf("load durable state after substitution: %v", err)
			}
			if !reflect.DeepEqual(beforeDurable, afterDurable) {
				t.Fatal("rejected substitution changed durable GBC state")
			}
		})
	}
}

func TestDurableAuthorityRejectsDuplicateAndConflictingSeedRecordSources(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	target := fixture.nextCommittee.MemberIDs[0]
	query := rotationAuthoritySeedQueryForTest(fixture, target)
	seed, err := PrepareRotationAuthoritySeedV1(query, fixture.contexts[target])
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := fixture.record.StateSyncCertificates[0].V2Certificate()
	if err != nil {
		t.Fatal(err)
	}
	record, err := newRotationAuthorityRecordV1(fixture.entry, fixture.contexts[target], fixture.nextCommittee.GenesisDigest, certificate)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		state NodeState
	}{
		{name: "duplicate-seed", state: NodeState{RotationAuthoritySeeds: []RotationAuthoritySeedV1{seed, seed}}},
		{name: "duplicate-record", state: NodeState{RotationAuthorityRecords: []RotationAuthorityRecordV1{record, record}}},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			store := NewMemoryNodeStateStore()
			if err := store.Save(test.state); err != nil {
				t.Fatal(err)
			}
			provider := NewDurableStateSyncAuthorityProvider(store)
			if _, err := provider.ResolveStateSyncAuthorityContext(query); err == nil {
				t.Fatal("duplicate durable authority source was accepted")
			}
		})
	}

	// Keep the record internally self-consistent while changing a verifier-
	// owned field.  This is stronger than merely corrupting its checksum: the
	// provider must reject two independently durable authority sources that
	// name one selector but disagree on the expected StateSync tuple.
	conflictingContext := cloneStateSyncAuthorityContext(fixture.contexts[target])
	conflictingContext.StateRoot = digestBytes("authority-integration-conflicting-root")
	conflictingRecord := record
	conflictingRecord.Context = conflictingContext
	conflictingRecordDigest, err := conflictingRecord.recordDigest()
	if err != nil {
		t.Fatal(err)
	}
	conflictingRecord.RecordDigestHex = hex.EncodeToString(conflictingRecordDigest[:])
	conflictingChecksum, err := conflictingRecord.checksumDigest()
	if err != nil {
		t.Fatal(err)
	}
	conflictingRecord.ChecksumHex = hex.EncodeToString(conflictingChecksum[:])
	if err := conflictingRecord.Validate(); err != nil {
		t.Fatalf("test conflict is not a self-consistent durable record: %v", err)
	}
	store := NewMemoryNodeStateStore()
	if err := store.Save(NodeState{
		RotationAuthoritySeeds:   []RotationAuthoritySeedV1{seed},
		RotationAuthorityRecords: []RotationAuthorityRecordV1{conflictingRecord},
	}); err != nil {
		t.Fatal(err)
	}
	provider := NewDurableStateSyncAuthorityProvider(store)
	if _, err := provider.ResolveStateSyncAuthorityContext(query); err == nil {
		t.Fatal("conflicting seed and certificate-bound record were accepted")
	}
}

func TestDurableAuthorityDoesNotReverseConstructContextFromCandidateCertificate(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	entryDigest := digestForEntry(fixture.entry)
	certificate, err := fixture.record.StateSyncCertificates[0].V2Certificate()
	if err != nil {
		t.Fatal(err)
	}
	query := CommitteeRotationAuthorityQuery{
		EntryDigest: append([]byte(nil), entryDigest[:]...), EntryHeight: fixture.entry.Height,
		PredecessorHeight:       certificate.Statement.CommittedHeight,
		PredecessorPrefixDigest: append([]byte(nil), certificate.Statement.PredecessorPrefixDigest...),
		OldCommitteeVersion:     fixture.oldCommittee.Version, NewCommitteeVersion: fixture.nextCommittee.Version,
		NewCommitteeDigest: append([]byte(nil), fixture.nextCommittee.GenesisDigest...),
		TargetIdentity:     certificate.Statement.TargetIdentity,
	}
	store := NewMemoryNodeStateStore()
	if err := store.Save(NodeState{CommittedEntries: []Entry{fixture.entry}}); err != nil {
		t.Fatal(err)
	}
	provider := NewDurableStateSyncAuthorityProvider(store)
	if _, err := provider.ResolveStateSyncAuthorityContext(query); err == nil || !errors.Is(err, ErrStateSyncAuthorityUnavailable) {
		t.Fatalf("provider reverse-constructed context from candidate certificate: %v", err)
	}
}

func TestCertifiedRotationDurabilityIsAtomicOnPrePublicationFailure(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	store := newFailOnceNodeStateStore()
	provider := NewDurableStateSyncAuthorityProvider(store)
	node, err := NewNodeWithStateStore(NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
		Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
		KeyRegistry: fixture.registry, RequireCertifiedKeyLifecycle: true,
		StateSyncAuthorityProvider: provider,
	}, NewChannelTransportSet(1, 8)[0], store)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range fixture.nextCommittee.MemberIDs {
		seed, seedErr := PrepareRotationAuthoritySeedV1(rotationAuthoritySeedQueryForTest(fixture, target), fixture.contexts[target])
		if seedErr != nil {
			t.Fatal(seedErr)
		}
		if err := node.AppendRotationAuthoritySeed(seed); err != nil {
			t.Fatalf("append authority seed for target %d: %v", target, err)
		}
	}
	beforeRegistry, err := fixture.registry.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	beforeDurable, err := store.Load()
	if err != nil || beforeDurable == nil {
		t.Fatalf("load durable pre-commit state: %v", err)
	}
	store.FailNextSave()
	node.mu.Lock()
	err = node.applyCommittedEntryLocked(fixture.entry)
	node.mu.Unlock()
	if err == nil {
		t.Fatal("rotation succeeded despite an injected pre-publication durable failure")
	}
	if node.log.Height() != 1 || node.committee.Version != fixture.oldCommittee.Version || len(node.rotationAuthorityRecords) != 0 {
		t.Fatalf("failed rotation changed in-memory GBC state: height=%d committee=%d records=%d err=%v", node.log.Height(), node.committee.Version, len(node.rotationAuthorityRecords), err)
	}
	afterRegistry, err := fixture.registry.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(beforeRegistry, afterRegistry) {
		t.Fatal("failed rotation changed the live key registry")
	}
	afterDurable, err := store.Load()
	if err != nil || afterDurable == nil {
		t.Fatalf("load durable state after failed rotation: %v", err)
	}
	if !reflect.DeepEqual(beforeDurable, afterDurable) {
		t.Fatal("failed rotation changed durable state before publication")
	}
}

func TestCertifiedRotationDurabilityContainsOneAtomicPostCommitState(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	initialRegistry, err := fixture.registry.Clone()
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryNodeStateStore()
	provider := NewDurableStateSyncAuthorityProvider(store)
	node, err := NewNodeWithStateStore(NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
		Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
		KeyRegistry: fixture.registry, RequireCertifiedKeyLifecycle: true,
		StateSyncAuthorityProvider: provider,
	}, NewChannelTransportSet(1, 8)[0], store)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range fixture.nextCommittee.MemberIDs {
		seed, seedErr := PrepareRotationAuthoritySeedV1(rotationAuthoritySeedQueryForTest(fixture, target), fixture.contexts[target])
		if seedErr != nil {
			t.Fatal(seedErr)
		}
		if err := node.AppendRotationAuthoritySeed(seed); err != nil {
			t.Fatalf("append authority seed for target %d: %v", target, err)
		}
	}
	before, err := store.Load()
	if err != nil || before == nil {
		t.Fatalf("load pre-commit state: %v", err)
	}
	if len(before.CommittedEntries) != 0 || len(before.RotationAuthorityRecords) != 0 || len(before.Committees) != 1 || before.CurrentCommitteeVersion != fixture.oldCommittee.Version {
		t.Fatalf("pre-commit state already contains successor data: %+v", before)
	}
	node.mu.Lock()
	err = node.applyCommittedEntryLocked(fixture.entry)
	node.mu.Unlock()
	if err != nil {
		t.Fatalf("valid seed-backed rotation was rejected: %v", err)
	}
	after, err := store.Load()
	if err != nil || after == nil {
		t.Fatalf("load post-commit state: %v", err)
	}
	if len(after.CommittedEntries) != 1 || !reflect.DeepEqual(after.CommittedEntries[0], fixture.entry) {
		t.Fatalf("post-commit state has the wrong committed prefix: %+v", after.CommittedEntries)
	}
	if len(after.Committees) != 2 || after.CurrentCommitteeVersion != fixture.nextCommittee.Version || len(after.RotationAuthorityRecords) != len(fixture.nextCommittee.MemberIDs) || len(after.RotationAuthoritySeeds) != len(fixture.nextCommittee.MemberIDs) {
		t.Fatalf("post-commit state does not atomically contain committee and authority state: %+v", after)
	}
	if node.log.Height() != 2 || node.committee.Version != fixture.nextCommittee.Version || len(node.rotationAuthorityRecords) != len(fixture.nextCommittee.MemberIDs) {
		t.Fatalf("in-memory post-commit state disagrees with durable state: height=%d committee=%d records=%d", node.log.Height(), node.committee.Version, len(node.rotationAuthorityRecords))
	}
	for _, target := range fixture.nextCommittee.MemberIDs {
		if got := fixture.registry.State(target, fixture.newDomain); got != types.KeyStateInstalledVoting {
			t.Fatalf("successor target %d was not activated after durable commit: %s", target, got)
		}
	}

	restarted, err := NewNodeWithStateStore(NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
		Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
		KeyRegistry: initialRegistry, RequireCertifiedKeyLifecycle: true,
	}, NewChannelTransportSet(1, 8)[0], store)
	if err != nil {
		t.Fatalf("restart from atomic post-commit state failed: %v", err)
	}
	committee, ok := restarted.CommitteeConfig()
	if !ok || committee.Version != fixture.nextCommittee.Version || restarted.Log().Height() != 2 {
		t.Fatalf("restart did not reconstruct the committed rotation: committee=%+v height=%d", committee, restarted.Log().Height())
	}
}

func TestAuthorityRecordContextSubstitutionIsRejectedAfterRecompute(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	initialRegistry, err := fixture.registry.Clone()
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryNodeStateStore()
	provider := CommitteeRotationStateSyncAuthorityProviderFunc(func(query CommitteeRotationAuthorityQuery) (types.StateSyncAuthorityContextV2, error) {
		context, ok := fixture.contexts[query.TargetIdentity]
		if !ok {
			return types.StateSyncAuthorityContextV2{}, errors.New("unknown authority target")
		}
		return cloneStateSyncAuthorityContext(context), nil
	})
	node, err := NewNodeWithStateStore(NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
		Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
		KeyRegistry: fixture.registry, RequireCertifiedKeyLifecycle: true,
		StateSyncAuthorityProvider: provider,
	}, NewChannelTransportSet(1, 8)[0], store)
	if err != nil {
		t.Fatal(err)
	}
	node.mu.Lock()
	err = node.applyCommittedEntryLocked(fixture.entry)
	node.mu.Unlock()
	if err != nil {
		t.Fatalf("valid rotation was rejected: %v", err)
	}
	state, err := store.Load()
	if err != nil || state == nil || len(state.RotationAuthorityRecords) == 0 {
		t.Fatalf("load committed authority state: %v", err)
	}

	mutated := cloneRotationAuthorityRecord(state.RotationAuthorityRecords[0])
	mutated.Context.StateRoot = digestBytes("authority-integration-recomputed-root")
	recordDigest, err := mutated.recordDigest()
	if err != nil {
		t.Fatal(err)
	}
	mutated.RecordDigestHex = hex.EncodeToString(recordDigest[:])
	checksum, err := mutated.checksumDigest()
	if err != nil {
		t.Fatal(err)
	}
	mutated.ChecksumHex = hex.EncodeToString(checksum[:])
	if err := mutated.Validate(); err != nil {
		t.Fatalf("recomputed test record is not internally valid: %v", err)
	}
	state.RotationAuthorityRecords[0] = mutated
	if err := store.Save(*state); err != nil {
		t.Fatal(err)
	}

	if _, err := NewNodeWithStateStore(NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
		Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
		KeyRegistry: initialRegistry, RequireCertifiedKeyLifecycle: true,
	}, NewChannelTransportSet(1, 8)[0], store); err == nil {
		t.Fatal("self-consistent durable authority context substitution was accepted on replay")
	}

	// The original running node and registry are not changed by mutating a
	// cloned durable snapshot, which is the relevant pre-publication boundary.
	if node.log.Height() != 2 || node.committee.Version != fixture.nextCommittee.Version {
		t.Fatalf("tamper preparation changed the original node: height=%d committee=%d", node.log.Height(), node.committee.Version)
	}
}
