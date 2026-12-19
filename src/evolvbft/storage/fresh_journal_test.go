package storage

import (
	"os"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/types"
)

func TestDurableStorageFreshMissingJournalInitializesBeforeFirstBlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lane.wal")
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 3, Epoch: 3, Lane: 0}
	store, err := NewDurableStorageManager(7, path, domain)
	if err != nil {
		t.Fatalf("fresh missing journal must initialize: %v", err)
	}
	defer func() { _ = store.Close() }()
	block := types.NewBlockForDomain(1, nil, []byte("fresh"), 1, domain, 7, 1, nil, []byte("random"))
	if err := store.PutBlock(block); err != nil {
		t.Fatalf("first durable block after fresh initialization: %v", err)
	}
	if got := store.GetLatestCommittedHeightForDomain(domain); got != 0 {
		t.Fatalf("speculative first block unexpectedly committed: %d", got)
	}
}

func TestDurableStorageRejectsPreExistingEmptyJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lane.wal")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 3, Epoch: 3, Lane: 0}
	if _, err := NewDurableStorageManager(7, path, domain); err == nil {
		t.Fatal("pre-existing empty durable WAL was accepted as a fresh journal")
	}
}
