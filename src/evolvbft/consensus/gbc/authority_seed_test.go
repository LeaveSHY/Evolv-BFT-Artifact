package gbc

import (
	"bytes"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDurableStateSyncAuthorityProviderResolvesExactPreRotationSeed(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	entryDigest := digestForEntry(fixture.entry)
	target := fixture.nextCommittee.MemberIDs[0]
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
	seed, err := PrepareRotationAuthoritySeedV1(query, fixture.contexts[target])
	if err != nil {
		t.Fatalf("prepare pre-rotation authority seed: %v", err)
	}
	store := NewMemoryNodeStateStore()
	if err := store.Save(NodeState{RotationAuthoritySeeds: []RotationAuthoritySeedV1{seed}}); err != nil {
		t.Fatal(err)
	}
	provider := NewDurableStateSyncAuthorityProvider(store)
	resolved, err := provider.ResolveStateSyncAuthorityContext(query)
	if err != nil {
		t.Fatalf("resolve exact pre-rotation seed: %v", err)
	}
	if !reflect.DeepEqual(resolved, fixture.contexts[target]) {
		t.Fatalf("resolved context differs from pre-rotation seed: got=%+v want=%+v", resolved, fixture.contexts[target])
	}

	mutated := cloneCommitteeRotationAuthorityQuery(query)
	mutated.EntryDigest[0] ^= 0xff
	if _, err := provider.ResolveStateSyncAuthorityContext(mutated); err == nil || !errors.Is(err, ErrStateSyncAuthorityUnavailable) {
		t.Fatalf("entry-digest substitution was accepted: %v", err)
	}
	resolved.TransitionDigest[0] ^= 0xff
	if bytes.Equal(resolved.TransitionDigest, fixture.contexts[target].TransitionDigest) {
		t.Fatal("provider returned a context aliasing the durable seed")
	}
	again, err := provider.ResolveStateSyncAuthorityContext(query)
	if err != nil || !reflect.DeepEqual(again, fixture.contexts[target]) {
		t.Fatalf("seed lookup changed after caller mutation: err=%v context=%+v", err, again)
	}
}

func TestAppendRotationAuthoritySeedRejectsDuplicateConflictAndStale(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	target := fixture.nextCommittee.MemberIDs[0]
	query := rotationAuthoritySeedQueryForTest(fixture, target)
	seed, err := PrepareRotationAuthoritySeedV1(query, fixture.contexts[target])
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryNodeStateStore()
	node, err := NewNodeWithStateStore(NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
		Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
	}, NewChannelTransportSet(1, 8)[0], store)
	if err != nil {
		t.Fatal(err)
	}
	if err := node.AppendRotationAuthoritySeed(seed); err != nil {
		t.Fatalf("append first seed: %v", err)
	}
	before, err := store.Load()
	if err != nil || before == nil {
		t.Fatalf("load state before rejected seeds: %v", err)
	}
	if err := node.AppendRotationAuthoritySeed(seed); err == nil {
		t.Fatal("duplicate rotation authority seed was accepted")
	}
	conflictingContext := cloneStateSyncAuthorityContext(fixture.contexts[target])
	conflictingContext.StateRoot = digestBytes("g1a-conflicting-seed-root")
	conflicting, err := PrepareRotationAuthoritySeedV1(query, conflictingContext)
	if err != nil {
		t.Fatal(err)
	}
	if err := node.AppendRotationAuthoritySeed(conflicting); err == nil {
		t.Fatal("conflicting rotation authority seed was accepted")
	}
	staleQuery := cloneCommitteeRotationAuthorityQuery(query)
	staleQuery.EntryHeight++
	staleQuery.PredecessorHeight++
	staleContext := cloneStateSyncAuthorityContext(fixture.contexts[target])
	staleContext.CommittedHeight++
	stale, err := PrepareRotationAuthoritySeedV1(staleQuery, staleContext)
	if err != nil {
		t.Fatal(err)
	}
	if err := node.AppendRotationAuthoritySeed(stale); err == nil {
		t.Fatal("stale rotation authority seed was accepted")
	}
	after, err := store.Load()
	if err != nil || after == nil {
		t.Fatalf("load state after rejected seeds: %v", err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("rejected seed changed durable state: before=%+v after=%+v", before, after)
	}
}

func TestAppendRotationAuthoritySeedRejectsFutureHeightGap(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	target := fixture.nextCommittee.MemberIDs[0]
	query := rotationAuthoritySeedQueryForTest(fixture, target)
	query.EntryHeight = 2
	query.PredecessorHeight = 1
	context := cloneStateSyncAuthorityContext(fixture.contexts[target])
	context.CommittedHeight = query.PredecessorHeight
	seed, err := PrepareRotationAuthoritySeedV1(query, context)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryNodeStateStore()
	if err := store.Save(NodeState{}); err != nil {
		t.Fatal(err)
	}
	before, err := store.Load()
	if err != nil || before == nil {
		t.Fatalf("load initial durable state: %v", err)
	}
	if err := AppendRotationAuthoritySeed(store, seed); err == nil {
		t.Fatal("generic seed append accepted a future-height gap on an empty state")
	}
	after, err := store.Load()
	if err != nil || after == nil {
		t.Fatalf("load durable state after rejected gap seed: %v", err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("rejected gap seed changed durable state: before=%+v after=%+v", before, after)
	}
}

func TestCertifiedRotationWithPreRotationSeedsPublishesCertificateBoundRecords(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	statePath := filepath.Join(t.TempDir(), "gbc-state.jsonl")
	store, err := NewFileNodeStateStore(statePath)
	if err != nil {
		t.Fatal(err)
	}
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
			t.Fatalf("append seed for target %d: %v", target, err)
		}
	}
	before, err := store.Load()
	if err != nil || before == nil || len(before.RotationAuthoritySeeds) != len(fixture.nextCommittee.MemberIDs) {
		t.Fatalf("pre-rotation seeds were not durable: state=%+v err=%v", before, err)
	}
	node.mu.Lock()
	err = node.applyCommittedEntryLocked(fixture.entry)
	node.mu.Unlock()
	if err != nil {
		t.Fatalf("seed-backed certified rotation was rejected: %v", err)
	}
	state, err := store.Load()
	if err != nil || state == nil {
		t.Fatalf("load post-rotation state: %v", err)
	}
	if len(state.RotationAuthoritySeeds) != len(fixture.nextCommittee.MemberIDs) || len(state.RotationAuthorityRecords) != len(fixture.nextCommittee.MemberIDs) {
		t.Fatalf("rotation did not retain seeds and append certificate-bound records: %+v", state)
	}
	for _, target := range fixture.nextCommittee.MemberIDs {
		resolved, resolveErr := provider.ResolveStateSyncAuthorityContext(rotationAuthoritySeedQueryForTest(fixture, target))
		if resolveErr != nil || !reflect.DeepEqual(resolved, fixture.contexts[target]) {
			t.Fatalf("post-rotation authority lookup changed for target %d: err=%v context=%+v", target, resolveErr, resolved)
		}
	}
}

func TestPreRotationAuthoritySeedSurvivesDurableStoreRestart(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	statePath := filepath.Join(t.TempDir(), "gbc-state.jsonl")
	store, err := NewFileNodeStateStore(statePath)
	if err != nil {
		t.Fatal(err)
	}
	node, err := NewNodeWithStateStore(NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
		Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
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
		t.Fatal(err)
	}
	restartedStore, err := NewFileNodeStateStore(statePath)
	if err != nil {
		t.Fatal(err)
	}
	restartedProvider := NewDurableStateSyncAuthorityProvider(restartedStore)
	resolved, err := restartedProvider.ResolveStateSyncAuthorityContext(rotationAuthoritySeedQueryForTest(fixture, target))
	if err != nil || !reflect.DeepEqual(resolved, fixture.contexts[target]) {
		t.Fatalf("restart lost durable pre-rotation authority seed: err=%v context=%+v", err, resolved)
	}
}

func rotationAuthoritySeedQueryForTest(fixture *g1ARotationFixture, target uint64) CommitteeRotationAuthorityQuery {
	entryDigest := digestForEntry(fixture.entry)
	context := fixture.contexts[target]
	return CommitteeRotationAuthorityQuery{
		EntryDigest: append([]byte(nil), entryDigest[:]...), EntryHeight: fixture.entry.Height,
		PredecessorHeight: context.CommittedHeight, PredecessorPrefixDigest: append([]byte(nil), context.PredecessorPrefixDigest...),
		OldCommitteeVersion: fixture.oldCommittee.Version, NewCommitteeVersion: fixture.nextCommittee.Version,
		NewCommitteeDigest: append([]byte(nil), fixture.nextCommittee.GenesisDigest...), TargetIdentity: target,
	}
}
