package gbc

import (
	"errors"
	"reflect"
	"sync"
	"testing"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

// syncPublicationStore lets these tests stop at the Save boundary without
// changing the production NodeStateStore contract.  The delegate is already
// initialized by the node constructor, so only the synchronized batch is
// observed by the injected behavior.
type syncPublicationStore struct {
	delegate        NodeStateStore
	entered         chan struct{}
	release         chan struct{}
	blockNext       bool
	beforeSave      func(NodeState)
	failBeforeSave  error
	returnAfterSave error
	mu              sync.Mutex
}

func (s *syncPublicationStore) Load() (*NodeState, error) {
	return s.delegate.Load()
}

func (s *syncPublicationStore) Save(state NodeState) error {
	s.mu.Lock()
	block := s.blockNext
	if block {
		s.blockNext = false
		close(s.entered)
	}
	failBeforeSave := s.failBeforeSave
	returnAfterSave := s.returnAfterSave
	s.mu.Unlock()

	if block {
		<-s.release
	}
	if s.beforeSave != nil {
		s.beforeSave(state)
	}
	if failBeforeSave != nil {
		return failBeforeSave
	}
	if err := s.delegate.Save(state); err != nil {
		return err
	}
	return returnAfterSave
}

func syncPublicationNode(t *testing.T, fixture *g1ARotationFixture) (*Node, *MemoryNodeStateStore) {
	t.Helper()
	provider := CommitteeRotationStateSyncAuthorityProviderFunc(func(query CommitteeRotationAuthorityQuery) (types.StateSyncAuthorityContextV2, error) {
		context, ok := fixture.contexts[query.TargetIdentity]
		if !ok {
			return types.StateSyncAuthorityContextV2{}, errors.New("unknown test authority target")
		}
		return cloneStateSyncAuthorityContext(context), nil
	})
	base := NewMemoryNodeStateStore()
	node, err := NewNodeWithStateStore(NodeConfig{
		NodeID:                       99,
		Observer:                     true,
		DeploymentVersion:            fixture.oldDomain.DeploymentVersion,
		Epoch:                        fixture.oldDomain.Epoch,
		Committee:                    &fixture.oldCommittee,
		KeyRegistry:                  fixture.registry,
		RequireCertifiedKeyLifecycle: true,
		StateSyncAuthorityProvider:   provider,
	}, NewChannelTransportSet(len(fixture.oldCommittee.MemberIDs), 8)[0], base)
	if err != nil {
		t.Fatalf("construct synchronized publication node: %v", err)
	}
	return node, base
}

func replaceSyncPublicationStore(node *Node, store NodeStateStore) {
	node.mu.Lock()
	node.stateStore = store
	node.mu.Unlock()
}

func syncPublicationRegistrySnapshot(t *testing.T, registry *ebcrypto.KeyRegistry) ebcrypto.KeyRegistrySnapshot {
	t.Helper()
	snapshot, err := registry.Snapshot()
	if err != nil {
		t.Fatalf("snapshot registry: %v", err)
	}
	return snapshot
}

func TestSyncBatchSaveFailureDoesNotPublishLiveState(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	node, base := syncPublicationNode(t, fixture)
	beforeRegistry := syncPublicationRegistrySnapshot(t, fixture.registry)
	beforeState, err := base.Load()
	if err != nil || beforeState == nil {
		t.Fatalf("load initial durable state: %v", err)
	}
	replacement := &syncPublicationStore{delegate: base, failBeforeSave: errors.New("injected sync save failure")}
	replaceSyncPublicationStore(node, replacement)

	node.mu.Lock()
	applyErr := node.applySyncBatchLocked([]Entry{fixture.entry})
	node.mu.Unlock()
	if applyErr == nil {
		t.Fatal("synchronized batch succeeded after Save failed")
	}
	if got := node.log.Height(); got != 1 {
		t.Fatalf("failed synchronized Save advanced live log to height %d", got)
	}
	afterRegistry := syncPublicationRegistrySnapshot(t, fixture.registry)
	if !reflect.DeepEqual(afterRegistry, beforeRegistry) {
		t.Fatal("failed synchronized Save published staged registry")
	}
	if committee, ok := node.CommitteeConfig(); !ok || committee.Version != fixture.oldCommittee.Version {
		t.Fatalf("failed synchronized Save changed live committee: ok=%v committee=%+v", ok, committee)
	}
	afterState, err := base.Load()
	if err != nil || afterState == nil {
		t.Fatalf("load durable state after failed Save: %v", err)
	}
	if !reflect.DeepEqual(afterState, beforeState) {
		t.Fatal("failed synchronized Save changed durable state")
	}
	if node.PersistenceError() == nil {
		t.Fatal("failed synchronized Save did not fence the node")
	}
}

func TestSyncBatchDoesNotPublishBeforeSaveReturns(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	node, base := syncPublicationNode(t, fixture)
	beforeRegistry := syncPublicationRegistrySnapshot(t, fixture.registry)
	store := &syncPublicationStore{
		delegate:  base,
		entered:   make(chan struct{}),
		release:   make(chan struct{}),
		blockNext: true,
	}
	replaceSyncPublicationStore(node, store)

	result := make(chan error, 1)
	go func() {
		node.mu.Lock()
		result <- node.applySyncBatchLocked([]Entry{fixture.entry})
		node.mu.Unlock()
	}()
	<-store.entered

	if got := node.log.Height(); got != 1 {
		t.Fatalf("live log published while Save was blocked, height=%d", got)
	}
	duringSave := syncPublicationRegistrySnapshot(t, fixture.registry)
	if !reflect.DeepEqual(duringSave, beforeRegistry) {
		t.Fatal("live registry changed before Save returned")
	}
	for _, identityID := range fixture.nextCommittee.MemberIDs {
		if state := fixture.registry.State(identityID, fixture.newDomain); state != types.KeyStateUnknown {
			t.Fatalf("successor identity %d became live before Save returned: %s", identityID, state)
		}
	}

	close(store.release)
	if err := <-result; err != nil {
		t.Fatalf("synchronized batch after released Save: %v", err)
	}
	if got := node.log.Height(); got != 2 {
		t.Fatalf("successful synchronized batch did not publish log, height=%d", got)
	}
	if committee, ok := node.CommitteeConfig(); !ok || committee.Version != fixture.nextCommittee.Version {
		t.Fatalf("successful synchronized batch did not publish successor committee: ok=%v committee=%+v", ok, committee)
	}
	for _, identityID := range fixture.nextCommittee.MemberIDs {
		if state := fixture.registry.State(identityID, fixture.newDomain); state != types.KeyStateInstalledVoting {
			t.Fatalf("successor identity %d was not published after Save returned: %s", identityID, state)
		}
	}
}

func TestSyncBatchSaveErrorAfterDelegateWriteLeavesLiveStateOldAndFences(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	node, base := syncPublicationNode(t, fixture)
	beforeRegistry := syncPublicationRegistrySnapshot(t, fixture.registry)
	store := &syncPublicationStore{
		delegate:        base,
		returnAfterSave: errors.New("injected post-write sync save error"),
	}
	replaceSyncPublicationStore(node, store)

	node.mu.Lock()
	applyErr := node.applySyncBatchLocked([]Entry{fixture.entry})
	node.mu.Unlock()
	if applyErr == nil {
		t.Fatal("synchronized batch succeeded after Save returned an error")
	}
	if got := node.log.Height(); got != 1 {
		t.Fatalf("post-write Save error advanced live log to height %d", got)
	}
	if !reflect.DeepEqual(syncPublicationRegistrySnapshot(t, fixture.registry), beforeRegistry) {
		t.Fatal("post-write Save error published staged registry")
	}
	state, err := base.Load()
	if err != nil || state == nil {
		t.Fatalf("load state written before injected error: %v", err)
	}
	if len(state.CommittedEntries) != 1 || !sameEntry(state.CommittedEntries[0], fixture.entry) || state.CurrentCommitteeVersion != fixture.nextCommittee.Version {
		t.Fatalf("post-write Save error did not leave the complete successor snapshot durable: %+v", state)
	}
	if node.PersistenceError() == nil {
		t.Fatal("post-write Save error did not fence the node")
	}
}

func TestSyncBatchRegistryPublicationConflictFencesAfterDurableSave(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	node, base := syncPublicationNode(t, fixture)
	store := &syncPublicationStore{
		delegate: base,
		beforeSave: func(NodeState) {
			if err := fixture.registry.MarkCompromised(0, fixture.oldDomain); err != nil {
				t.Fatalf("mutate live registry during Save: %v", err)
			}
		},
	}
	replaceSyncPublicationStore(node, store)

	node.mu.Lock()
	applyErr := node.applySyncBatchLocked([]Entry{fixture.entry})
	node.mu.Unlock()
	if applyErr == nil {
		t.Fatal("synchronized batch succeeded after live registry changed during Save")
	}
	if got := node.log.Height(); got != 1 {
		t.Fatalf("registry publication conflict changed live log height to %d", got)
	}
	if committee, ok := node.CommitteeConfig(); !ok || committee.Version != fixture.oldCommittee.Version {
		t.Fatalf("registry publication conflict changed live committee: ok=%v committee=%+v", ok, committee)
	}
	if state := fixture.registry.State(0, fixture.oldDomain); state != types.KeyStateCompromised {
		t.Fatalf("registry publication conflict overwrote concurrent lifecycle state: %s", state)
	}
	state, err := base.Load()
	if err != nil || state == nil {
		t.Fatalf("load durable successor snapshot after registry conflict: %v", err)
	}
	if len(state.CommittedEntries) != 1 || !sameEntry(state.CommittedEntries[0], fixture.entry) || state.CurrentCommitteeVersion != fixture.nextCommittee.Version {
		t.Fatalf("registry conflict did not preserve durable successor snapshot: %+v", state)
	}
	if node.PersistenceError() == nil {
		t.Fatal("registry publication conflict did not fence the node")
	}
}

func TestSyncBatchAdoptionFailureRollsBackRegistryAfterDurableSave(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	node, base := syncPublicationNode(t, fixture)
	beforeRegistry := syncPublicationRegistrySnapshot(t, fixture.registry)
	node.mu.Lock()
	node.adoptLogFrom = func(*Log) error {
		return errors.New("injected synchronized log adoption failure")
	}
	node.mu.Unlock()

	node.mu.Lock()
	applyErr := node.applySyncBatchLocked([]Entry{fixture.entry})
	node.mu.Unlock()
	if applyErr == nil {
		t.Fatal("synchronized batch succeeded after log adoption failed")
	}
	if got := node.log.Height(); got != 1 {
		t.Fatalf("failed log adoption changed live log height to %d", got)
	}
	if !reflect.DeepEqual(syncPublicationRegistrySnapshot(t, fixture.registry), beforeRegistry) {
		t.Fatal("failed log adoption left the successor registry live")
	}
	if committee, ok := node.CommitteeConfig(); !ok || committee.Version != fixture.oldCommittee.Version {
		t.Fatalf("failed log adoption changed live committee: ok=%v committee=%+v", ok, committee)
	}
	state, err := base.Load()
	if err != nil || state == nil {
		t.Fatalf("load durable successor snapshot after adoption failure: %v", err)
	}
	if len(state.CommittedEntries) != 1 || !sameEntry(state.CommittedEntries[0], fixture.entry) || state.CurrentCommitteeVersion != fixture.nextCommittee.Version {
		t.Fatalf("adoption failure did not preserve durable successor snapshot: %+v", state)
	}
	if node.PersistenceError() == nil {
		t.Fatal("failed log adoption did not fence the node")
	}
}
