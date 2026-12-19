package storage

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/types"
)

func TestSetDomainDoesNotPublishAnEmptyWAL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lane", "blocks.wal")
	store, err := NewDurableStorageManager(7, path)
	if err != nil {
		t.Fatal(err)
	}
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 3, Epoch: 3, Lane: 0}
	if err := store.SetDomain(domain); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("SetDomain published a zero-byte WAL: %v", err)
	}
	block := types.NewBlockForDomain(1, nil, []byte("first"), 1, domain, 7, 1, nil, []byte("random"))
	if err := store.PutBlock(block); err != nil {
		t.Fatalf("first block after SetDomain failed: %v", err)
	}
}

func TestSetDomainPropagatesPreExistingEmptyWALAndPreservesActiveDomain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lane", "blocks.wal")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	oldDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 3, Epoch: 2, Lane: 0}
	newDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 3, Epoch: 3, Lane: 0}
	store := newStorageManager(7, path, &oldDomain)

	err := store.SetDomain(newDomain)
	if !errors.Is(err, errWALUninitialized) {
		t.Fatalf("SetDomain error=%v, want pre-existing empty-WAL error %v", err, errWALUninitialized)
	}
	got, ok := store.ActiveDomain()
	if !ok || !got.Equal(oldDomain) {
		t.Fatalf("SetDomain changed active domain after empty-WAL failure: got=%+v present=%v want=%+v", got, ok, oldDomain)
	}
}
