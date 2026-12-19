package storage

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/types"
)

func g1StorageDomain() types.SigningDomain {
	return types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
}

func g1StorageBlock(domain types.SigningDomain, height uint64, data string) *types.Block {
	return types.NewBlockForDomain(height, bytes.Repeat([]byte{0}, 32), []byte(data), height, domain, 0, int64(height), nil, nil)
}

func TestG1SameHeightForkDoesNotOverwriteHeightIndex(t *testing.T) {
	sm := NewStorageManagerWithDomain(7, g1StorageDomain())
	first := g1StorageBlock(g1StorageDomain(), 1, "first")
	fork := g1StorageBlock(g1StorageDomain(), 1, "fork")
	if err := sm.PutBlock(first); err != nil {
		t.Fatal(err)
	}
	if err := sm.PutBlock(fork); err != nil {
		t.Fatal(err)
	}
	selected, err := sm.GetBlockByHeight(1)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(selected.Hash, first.Hash) {
		t.Fatalf("same-height fork replaced first height index: got %x want %x", selected.Hash, first.Hash)
	}
	all, err := sm.GetBlocksByHeight(1)
	if err != nil || len(all) != 2 {
		t.Fatalf("expected both same-height blocks retained, got len=%d err=%v", len(all), err)
	}
}

func TestG1SpeculativePutDoesNotAdvanceCommittedHeight(t *testing.T) {
	sm := NewStorageManagerWithDomain(8, g1StorageDomain())
	block := g1StorageBlock(g1StorageDomain(), 9, "speculative")
	if err := sm.PutBlock(block); err != nil {
		t.Fatal(err)
	}
	if got := sm.GetLatestBlockHeight(); got != 9 {
		t.Fatalf("observed height should include speculative block, got %d", got)
	}
	if got := sm.GetLatestCommittedHeight(); got != 0 {
		t.Fatalf("speculative block advanced committed height to %d", got)
	}
}

func TestG1DurableStorageRecoversTornTailAndRejectsInteriorCorruption(t *testing.T) {
	domain := g1StorageDomain()
	path := filepath.Join(t.TempDir(), "blocks.wal")
	sm, err := NewDurableStorageManager(9, path, domain)
	if err != nil {
		t.Fatal(err)
	}
	block := g1StorageBlock(domain, 1, "durable")
	if err := sm.PutBlock(block); err != nil {
		t.Fatal(err)
	}
	if err := sm.MarkCommitted(block); err != nil {
		t.Fatal(err)
	}
	complete, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(append([]byte(nil), complete...), []byte(`{"sequence":999`)...), 0o600); err != nil {
		t.Fatal(err)
	}
	recovered, err := NewDurableStorageManager(9, path, domain)
	if err != nil {
		t.Fatalf("torn final frame should be truncated and recovered: %v", err)
	}
	if recovered.GetLatestCommittedHeight() != 1 || !recovered.HasBlock(block.Hash) {
		t.Fatal("recovery lost the complete committed prefix")
	}
	trimmed, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(trimmed, complete) {
		t.Fatal("torn WAL suffix was not truncated to the last complete frame")
	}

	interior := append([]byte(nil), complete...)
	if len(interior) == 0 {
		t.Fatal("expected a non-empty WAL")
	}
	interior[0] = 'x'
	if err := os.WriteFile(path, interior, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewDurableStorageManager(9, path, domain); err == nil {
		t.Fatal("interior WAL corruption was accepted")
	}
}

func TestG1DomainScopedHeightIndexSurvivesTransitionAndRestart(t *testing.T) {
	oldDomain := g1StorageDomain()
	newDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 2, Epoch: 2, Lane: oldDomain.Lane}
	path := filepath.Join(t.TempDir(), "blocks.wal")

	oldStore, err := NewDurableStorageManager(10, path, oldDomain)
	if err != nil {
		t.Fatal(err)
	}
	oldBlock := g1StorageBlock(oldDomain, 40, "predecessor")
	if err := oldStore.PutBlock(oldBlock); err != nil {
		t.Fatal(err)
	}
	if err := oldStore.MarkCommitted(oldBlock); err != nil {
		t.Fatal(err)
	}

	newStore, err := NewDurableStorageManager(10, path, newDomain)
	if err != nil {
		t.Fatal(err)
	}
	if got := newStore.GetLatestBlockHeightForDomain(oldDomain); got != oldBlock.Height {
		t.Fatalf("old-domain height was not recovered: got %d want %d", got, oldBlock.Height)
	}
	if got := newStore.GetLatestCommittedHeightForDomain(oldDomain); got != oldBlock.Height {
		t.Fatalf("old-domain committed height was not recovered: got %d want %d", got, oldBlock.Height)
	}
	if got := newStore.GetLatestBlockHeightForDomain(newDomain); got != 0 {
		t.Fatalf("old-domain WAL polluted successor height: got %d", got)
	}
	if got := newStore.GetLatestCommittedHeightForDomain(newDomain); got != 0 {
		t.Fatalf("old-domain WAL polluted successor committed height: got %d", got)
	}

	successor := g1StorageBlock(newDomain, 41, "successor")
	if err := newStore.PutBlock(successor); err != nil {
		t.Fatal(err)
	}
	if got := newStore.GetLatestBlockHeightForDomain(newDomain); got != successor.Height {
		t.Fatalf("successor-domain height was not indexed: got %d want %d", got, successor.Height)
	}

	reopened, err := NewDurableStorageManager(10, path, newDomain)
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.GetLatestBlockHeightForDomain(oldDomain); got != oldBlock.Height {
		t.Fatalf("restart lost predecessor-domain height: got %d want %d", got, oldBlock.Height)
	}
	if got := reopened.GetLatestBlockHeightForDomain(newDomain); got != successor.Height {
		t.Fatalf("restart lost successor-domain height: got %d want %d", got, successor.Height)
	}
	if got := reopened.GetLatestCommittedHeight(); got != 0 {
		t.Fatalf("successor restart exposed predecessor committed height: got %d", got)
	}
}
