package storage

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/types"
)

func t2cStorageBlock(domain types.SigningDomain, height uint64, parent []byte, data string) *types.Block {
	var justify *types.QuorumCertificate
	if len(parent) != 0 && !bytes.Equal(parent, make([]byte, 32)) {
		justify = types.NewQuorumCertificateForDomain(parent, height-1, domain, types.PhasePrepare)
	}
	return types.NewBlockForDomain(height, parent, []byte(data), height, domain, 0, int64(height), justify, nil)
}

func TestT2CMarkCommittedRejectsMissingOrNonContiguousParent(t *testing.T) {
	domain := g1StorageDomain()
	store := NewStorageManagerWithDomain(42, domain)

	missing := t2cStorageBlock(domain, 2, bytes.Repeat([]byte{0xA1}, 32), "missing-parent")
	if err := store.PutBlock(missing); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkCommitted(missing); err == nil {
		t.Fatal("committed block with a missing parent was accepted")
	}

	parent := t2cStorageBlock(domain, 1, bytes.Repeat([]byte{0}, 32), "parent")
	if err := store.PutBlock(parent); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkCommitted(parent); err != nil {
		t.Fatal(err)
	}
	gap := t2cStorageBlock(domain, 3, parent.Hash, "height-gap")
	if err := store.PutBlock(gap); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkCommitted(gap); err == nil {
		t.Fatal("committed block with a non-contiguous parent height was accepted")
	}
	if errors.Is(store.MarkCommitted(gap), ErrCommittedFork) {
		t.Fatal("height-gap rejection was misclassified as a committed fork")
	}
}

func TestT2CCommittedPrefixExcludesSpeculativeBlocksAfterRestart(t *testing.T) {
	// This deliberately names the API that the restart path must expose: only
	// commit frames belong to the reconstructed prefix; put-only frames remain
	// speculative DAG state.
	path := filepath.Join(t.TempDir(), "blocks.wal")
	store, err := NewDurableStorageManager(43, path, g1StorageDomain())
	if err != nil {
		t.Fatal(err)
	}
	committed := t2cStorageBlock(g1StorageDomain(), 1, bytes.Repeat([]byte{0}, 32), "committed")
	if err := store.PutBlock(committed); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkCommitted(committed); err != nil {
		t.Fatal(err)
	}
	speculative := t2cStorageBlock(g1StorageDomain(), 99, bytes.Repeat([]byte{0}, 32), "speculative")
	if err := store.PutBlock(speculative); err != nil {
		t.Fatal(err)
	}
	recovered, err := NewDurableStorageManager(43, path, g1StorageDomain())
	if err != nil {
		t.Fatal(err)
	}
	prefix, err := recovered.GetCommittedBlocksForDomain(g1StorageDomain())
	if err != nil {
		t.Fatal(err)
	}
	if len(prefix) != 1 || !bytes.Equal(prefix[0].Hash, committed.Hash) {
		t.Fatalf("committed reconstruction included speculative state: %+v", prefix)
	}
}
