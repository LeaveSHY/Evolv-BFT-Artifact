package storage

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/types"
)

// TestG4TechnicalStorageCrashCutKeepsDomainWatermarksSeparate combines a
// predecessor/successor cut with a torn final WAL frame.  Recovery may retain
// historical blocks for audit, but it must not promote a predecessor
// committed height into the successor view or lose the complete successor
// prefix before the torn suffix.
func TestG4TechnicalStorageCrashCutKeepsDomainWatermarksSeparate(t *testing.T) {
	oldDomain := g1StorageDomain()
	newDomain := types.SigningDomain{DeploymentVersion: oldDomain.DeploymentVersion, ConfigID: oldDomain.ConfigID + 1, Epoch: oldDomain.Epoch + 1, Lane: oldDomain.Lane}
	path := filepath.Join(t.TempDir(), "g4-blocks.wal")

	store, err := NewDurableStorageManager(11, path, oldDomain)
	if err != nil {
		t.Fatal(err)
	}
	oldBlock := g1StorageBlock(oldDomain, 7, "g4-predecessor")
	if err := store.PutBlock(oldBlock); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkCommitted(oldBlock); err != nil {
		t.Fatal(err)
	}
	if err := store.SetDomain(newDomain); err != nil {
		t.Fatal(err)
	}
	successor := g1StorageBlock(newDomain, 1, "g4-successor")
	if err := store.PutBlock(successor); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkCommitted(successor); err != nil {
		t.Fatal(err)
	}

	complete, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte(`{"sequence":999`)); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	recovered, err := NewDurableStorageManager(11, path, newDomain)
	if err != nil {
		t.Fatalf("torn successor suffix was not recoverable: %v", err)
	}
	if got := recovered.GetLatestCommittedHeightForDomain(oldDomain); got != oldBlock.Height {
		t.Fatalf("predecessor committed watermark changed across crash cut: got %d want %d", got, oldBlock.Height)
	}
	if got := recovered.GetLatestCommittedHeightForDomain(newDomain); got != successor.Height {
		t.Fatalf("successor committed watermark was lost across crash cut: got %d want %d", got, successor.Height)
	}
	if got := recovered.GetLatestCommittedHeight(); got != successor.Height {
		t.Fatalf("active successor view exposed the wrong committed watermark: got %d want %d", got, successor.Height)
	}
	if got := recovered.GetLatestBlockHeightForDomain(oldDomain); got != oldBlock.Height {
		t.Fatalf("historical predecessor block was lost: got %d want %d", got, oldBlock.Height)
	}
	if got := recovered.GetLatestBlockHeightForDomain(newDomain); got != successor.Height {
		t.Fatalf("successor observed height was lost: got %d want %d", got, successor.Height)
	}

	trimmed, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(trimmed, complete) {
		t.Fatal("recovery did not truncate the torn WAL suffix")
	}
	if err := recovered.PutBlock(oldBlock); !errors.Is(err, ErrDomainMismatch) {
		t.Fatalf("predecessor block crossed the successor domain fence: %v", err)
	}

	fork := g1StorageBlock(newDomain, successor.Height, "g4-successor-fork")
	if err := recovered.PutBlock(fork); !errors.Is(err, ErrCommittedFork) {
		t.Fatalf("same-height committed successor fork was accepted: %v", err)
	}
}
