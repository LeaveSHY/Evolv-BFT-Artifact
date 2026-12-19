package gbc

import (
	"bytes"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"evolvbft/evolvbft/types"
)

func TestDurableStateSyncAuthorityProviderRejectsMissingRecord(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	entryDigest := digestForEntry(fixture.entry)
	certificate, err := fixture.record.StateSyncCertificates[0].V2Certificate()
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryNodeStateStore()
	if err := store.Save(NodeState{CommittedEntries: []Entry{fixture.entry}}); err != nil {
		t.Fatal(err)
	}
	provider := NewDurableStateSyncAuthorityProvider(store)
	if provider == nil {
		t.Fatal("durable state-sync authority provider is nil")
	}
	_, err = provider.ResolveStateSyncAuthorityContext(CommitteeRotationAuthorityQuery{
		EntryDigest:             append([]byte(nil), entryDigest[:]...),
		EntryHeight:             fixture.entry.Height,
		PredecessorHeight:       certificate.Statement.CommittedHeight,
		PredecessorPrefixDigest: append([]byte(nil), certificate.Statement.PredecessorPrefixDigest...),
		OldCommitteeVersion:     fixture.oldCommittee.Version,
		NewCommitteeVersion:     fixture.nextCommittee.Version,
		NewCommitteeDigest:      append([]byte(nil), fixture.nextCommittee.GenesisDigest...),
		TargetIdentity:          certificate.Statement.TargetIdentity,
	})
	if err == nil {
		t.Fatal("provider constructed authority context from a certificate without a durable record")
	}
	if !errors.Is(err, ErrStateSyncAuthorityUnavailable) {
		t.Fatalf("missing durable authority was not classified as unavailable: %v", err)
	}
}

// TestCertifiedRotationWithoutDurableAuthorityFailsClosedBeforeStateMutation
// covers the production ordering boundary: a fresh certified rotation must
// not manufacture its verifier-owned StateSync V2 context from the candidate
// certificate.  Until an independent transition/commit authority has
// durably recorded the context, the default provider rejects the rotation and
// leaves both the GBC log and the key registry untouched.
func TestCertifiedRotationWithoutDurableAuthorityFailsClosedBeforeStateMutation(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	statePath := filepath.Join(t.TempDir(), "gbc-state.jsonl")
	store, err := NewFileNodeStateStore(statePath)
	if err != nil {
		t.Fatal(err)
	}
	provider := NewDurableStateSyncAuthorityProvider(store)
	transports := NewChannelTransportSet(len(fixture.oldCommittee.MemberIDs), 8)
	node, err := NewNodeWithStateStore(NodeConfig{
		NodeID:                       fixture.oldCommittee.MemberIDs[0],
		DeploymentVersion:            fixture.oldDomain.DeploymentVersion,
		Epoch:                        fixture.oldDomain.Epoch,
		Committee:                    &fixture.oldCommittee,
		KeyRegistry:                  fixture.registry,
		RequireCertifiedKeyLifecycle: true,
		StateSyncAuthorityProvider:   provider,
		ConsensusSigner:              fixture.oldSigners[fixture.oldCommittee.MemberIDs[0]],
	}, transports[0], store)
	if err != nil {
		t.Fatal(err)
	}
	beforeHeight := node.log.Height()
	beforeCommittee := node.committee.Version
	beforeRecords := len(node.rotationAuthorityRecords)
	beforeRegistry, err := fixture.registry.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	beforeDurable, err := store.Load()
	if err != nil || beforeDurable == nil {
		t.Fatalf("load initial durable state: %v", err)
	}
	beforeStates := make(map[uint64]types.ReplicaKeyState, len(fixture.nextCommittee.MemberIDs))
	for _, identityID := range fixture.nextCommittee.MemberIDs {
		beforeStates[identityID] = fixture.registry.State(identityID, fixture.newDomain)
	}

	node.mu.Lock()
	err = node.applyCommittedEntryLocked(fixture.entry)
	node.mu.Unlock()
	if err == nil {
		t.Fatal("fresh certified rotation was accepted without an independent durable authority context")
	}
	if !errors.Is(err, ErrStateSyncAuthorityUnavailable) || !strings.Contains(err.Error(), "no durable state-sync authority record") {
		t.Fatalf("fresh-genesis rejection was not classified as missing durable authority: %v", err)
	}
	if node.log.Height() != beforeHeight || node.committee.Version != beforeCommittee || len(node.rotationAuthorityRecords) != beforeRecords {
		t.Fatalf("authority failure mutated GBC state: err=%v height=%d/%d committee=%d/%d records=%d/%d", err, node.log.Height(), beforeHeight, node.committee.Version, beforeCommittee, len(node.rotationAuthorityRecords), beforeRecords)
	}
	afterRegistry, err := fixture.registry.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(beforeRegistry, afterRegistry) {
		t.Fatal("fresh-genesis authority rejection mutated the live key registry")
	}
	afterDurable, err := store.Load()
	if err != nil || afterDurable == nil {
		t.Fatalf("load durable state after rejected rotation: %v", err)
	}
	if !reflect.DeepEqual(beforeDurable, afterDurable) {
		t.Fatal("fresh-genesis authority rejection mutated the durable GBC state")
	}
	for _, identityID := range fixture.nextCommittee.MemberIDs {
		if got := fixture.registry.State(identityID, fixture.newDomain); got != beforeStates[identityID] {
			t.Fatalf("authority failure staged successor key for identity %d: got %s want %s", identityID, got, beforeStates[identityID])
		}
	}
}

func TestDurableStateSyncAuthorityProviderResolvesUniqueRecordAndDeepCopiesContext(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	certificate, err := fixture.record.StateSyncCertificates[0].V2Certificate()
	if err != nil {
		t.Fatal(err)
	}
	target := certificate.Statement.TargetIdentity
	record, err := newRotationAuthorityRecordV1(fixture.entry, fixture.contexts[target], fixture.nextCommittee.GenesisDigest, certificate)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryNodeStateStore()
	if err := store.Save(NodeState{RotationAuthorityRecords: []RotationAuthorityRecordV1{record}}); err != nil {
		t.Fatal(err)
	}
	provider := NewDurableStateSyncAuthorityProvider(store)
	entryDigest := digestForEntry(fixture.entry)
	query := CommitteeRotationAuthorityQuery{
		EntryDigest:             append([]byte(nil), entryDigest[:]...),
		EntryHeight:             fixture.entry.Height,
		PredecessorHeight:       fixture.contexts[target].CommittedHeight,
		PredecessorPrefixDigest: append([]byte(nil), fixture.contexts[target].PredecessorPrefixDigest...),
		OldCommitteeVersion:     fixture.oldCommittee.Version,
		NewCommitteeVersion:     fixture.nextCommittee.Version,
		NewCommitteeDigest:      append([]byte(nil), fixture.nextCommittee.GenesisDigest...),
		TargetIdentity:          target,
	}
	resolved, err := provider.ResolveStateSyncAuthorityContext(query)
	if err != nil {
		t.Fatal(err)
	}
	expected := fixture.contexts[target]
	if !contextsEqualForTest(resolved, expected) {
		t.Fatalf("resolved context differs from durable record: got=%+v want=%+v", resolved, expected)
	}
	resolved.TransitionDigest[0] ^= 0xff
	resolved.CommittedBlockHash[0] ^= 0xff
	resolved.StateRoot[0] ^= 0xff
	resolved.SnapshotDigest[0] ^= 0xff
	resolved.PredecessorPrefixDigest[0] ^= 0xff
	resolved.RequestID[0] ^= 0xff
	resolved.OldMembers[0] = ^resolved.OldMembers[0]
	second, err := provider.ResolveStateSyncAuthorityContext(query)
	if err != nil {
		t.Fatal(err)
	}
	if !contextsEqualForTest(second, expected) {
		t.Fatal("provider returned a context backed by mutable durable-record storage")
	}
}

func TestDurableStateSyncAuthorityProviderRejectsDuplicateRecords(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	certificate, err := fixture.record.StateSyncCertificates[0].V2Certificate()
	if err != nil {
		t.Fatal(err)
	}
	target := certificate.Statement.TargetIdentity
	record, err := newRotationAuthorityRecordV1(fixture.entry, fixture.contexts[target], fixture.nextCommittee.GenesisDigest, certificate)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryNodeStateStore()
	if err := store.Save(NodeState{RotationAuthorityRecords: []RotationAuthorityRecordV1{record, record}}); err != nil {
		t.Fatal(err)
	}
	provider := NewDurableStateSyncAuthorityProvider(store)
	entryDigest := digestForEntry(fixture.entry)
	_, err = provider.ResolveStateSyncAuthorityContext(CommitteeRotationAuthorityQuery{
		EntryDigest: append([]byte(nil), entryDigest[:]...), EntryHeight: fixture.entry.Height,
		PredecessorHeight:       fixture.contexts[target].CommittedHeight,
		PredecessorPrefixDigest: append([]byte(nil), fixture.contexts[target].PredecessorPrefixDigest...),
		OldCommitteeVersion:     fixture.oldCommittee.Version, NewCommitteeVersion: fixture.nextCommittee.Version,
		NewCommitteeDigest: append([]byte(nil), fixture.nextCommittee.GenesisDigest...), TargetIdentity: target,
	})
	if err == nil {
		t.Fatal("provider accepted duplicate durable authority records")
	}
}

func TestDurableStateSyncAuthorityProviderRejectsDigestOrValidationConflict(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	certificate, err := fixture.record.StateSyncCertificates[0].V2Certificate()
	if err != nil {
		t.Fatal(err)
	}
	target := certificate.Statement.TargetIdentity
	record, err := newRotationAuthorityRecordV1(fixture.entry, fixture.contexts[target], fixture.nextCommittee.GenesisDigest, certificate)
	if err != nil {
		t.Fatal(err)
	}
	record.EntryDigestHex = strings.Repeat("00", 32)
	store := NewMemoryNodeStateStore()
	if err := store.Save(NodeState{RotationAuthorityRecords: []RotationAuthorityRecordV1{record}}); err != nil {
		t.Fatal(err)
	}
	provider := NewDurableStateSyncAuthorityProvider(store)
	entryDigest := digestForEntry(fixture.entry)
	_, err = provider.ResolveStateSyncAuthorityContext(CommitteeRotationAuthorityQuery{
		EntryDigest: append([]byte(nil), entryDigest[:]...), EntryHeight: fixture.entry.Height,
		PredecessorHeight:       fixture.contexts[target].CommittedHeight,
		PredecessorPrefixDigest: append([]byte(nil), fixture.contexts[target].PredecessorPrefixDigest...),
		OldCommitteeVersion:     fixture.oldCommittee.Version, NewCommitteeVersion: fixture.nextCommittee.Version,
		NewCommitteeDigest: append([]byte(nil), fixture.nextCommittee.GenesisDigest...), TargetIdentity: target,
	})
	if err == nil {
		t.Fatal("provider accepted a durable record with a conflicting digest")
	}
}

func TestDurableStateSyncAuthorityProviderPropagatesLoadFailure(t *testing.T) {
	provider := NewDurableStateSyncAuthorityProvider(failingAuthorityStateStore{err: errors.New("load failed")})
	_, err := provider.ResolveStateSyncAuthorityContext(CommitteeRotationAuthorityQuery{
		EntryDigest: make([]byte, 32), EntryHeight: 2, PredecessorHeight: 1,
		PredecessorPrefixDigest: make([]byte, 32), OldCommitteeVersion: 1,
		NewCommitteeVersion: 2, NewCommitteeDigest: make([]byte, 32), TargetIdentity: 7,
	})
	if err == nil || !errors.Is(err, ErrStateSyncAuthorityUnavailable) || !strings.Contains(err.Error(), "load durable state") {
		t.Fatalf("provider did not fail closed on store load error: %v", err)
	}
}

type failingAuthorityStateStore struct{ err error }

func (s failingAuthorityStateStore) Load() (*NodeState, error) { return nil, s.err }

func (s failingAuthorityStateStore) Save(NodeState) error { return nil }

func contextsEqualForTest(left, right types.StateSyncAuthorityContextV2) bool {
	return left.TransitionVersion == right.TransitionVersion && left.OldConfigID == right.OldConfigID &&
		left.NewConfigID == right.NewConfigID && left.OldDomain == right.OldDomain && left.NewDomain == right.NewDomain &&
		bytes.Equal(left.TransitionDigest, right.TransitionDigest) && left.CommittedHeight == right.CommittedHeight &&
		bytes.Equal(left.CommittedBlockHash, right.CommittedBlockHash) && bytes.Equal(left.StateRoot, right.StateRoot) &&
		left.SnapshotStart == right.SnapshotStart && left.SnapshotEnd == right.SnapshotEnd &&
		bytes.Equal(left.SnapshotDigest, right.SnapshotDigest) && bytes.Equal(left.PredecessorPrefixDigest, right.PredecessorPrefixDigest) &&
		left.TargetIdentity == right.TargetIdentity && bytes.Equal(left.RequestID, right.RequestID) &&
		reflect.DeepEqual(left.OldMembers, right.OldMembers) && left.ExpectedQuorum == right.ExpectedQuorum
}
