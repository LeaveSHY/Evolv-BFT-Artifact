package gbc

import (
	"errors"
	"sync"
	"testing"
	"time"
)

type failOnceNodeStateStore struct {
	mu       sync.Mutex
	delegate *MemoryNodeStateStore
	failNext bool
}

func newFailOnceNodeStateStore() *failOnceNodeStateStore {
	return &failOnceNodeStateStore{delegate: NewMemoryNodeStateStore()}
}

func (s *failOnceNodeStateStore) Load() (*NodeState, error) {
	return s.delegate.Load()
}

func (s *failOnceNodeStateStore) Save(state NodeState) error {
	s.mu.Lock()
	if s.failNext {
		s.failNext = false
		s.mu.Unlock()
		return errors.New("injected durable-state failure")
	}
	s.mu.Unlock()
	return s.delegate.Save(state)
}

func (s *failOnceNodeStateStore) FailNextSave() {
	s.mu.Lock()
	s.failNext = true
	s.mu.Unlock()
}

func TestCommittedEntryIsInvisibleUntilDurableStateSucceeds(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	store := newFailOnceNodeStateStore()
	node, err := NewNodeWithStateStore(NodeConfig{NodeID: 0, Committee: &committee, Epoch: 31}, NewChannelTransportSet(4, 64)[0], store)
	if err != nil {
		t.Fatalf("new durable node: %v", err)
	}

	entry := preparedEntryForTest(t, committee, 0, "must-not-publish-before-fsync", 0, 1, 2)
	commitDigest := commitDigestForEntry(entry)
	for _, signerID := range []uint64{0, 1, 2} {
		entry.CommitAttestations = append(entry.CommitAttestations, Attestation{
			SignerID:  signerID,
			Phase:     AttestationCommit,
			Signature: pseudoSignature(signerID, commitDigest),
		})
	}

	awaitResult := make(chan error, 1)
	go func() {
		_, _, awaitErr := node.AwaitCommitted(entry.Type, entry.Payload, 75*time.Millisecond)
		awaitResult <- awaitErr
	}()

	store.FailNextSave()
	node.mu.Lock()
	applyErr := node.applyCommittedEntryLocked(entry)
	node.mu.Unlock()
	if applyErr == nil {
		t.Fatal("commit unexpectedly succeeded after the durable state write failed")
	}
	if node.Height() != 1 {
		t.Fatalf("failed durable commit advanced the public log to height %d", node.Height())
	}
	if _, visible := node.Log().Retrieve(entry.Height); visible {
		t.Fatal("entry became visible even though its durable state write failed")
	}
	if awaitErr := <-awaitResult; awaitErr == nil {
		t.Fatal("AwaitCommitted observed a commit before durable publication")
	}
}
