package storage

import (
	"bytes"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/types"
)

// A storage handle must not treat its first load as an authority boundary:
// another process/handle may have appended a complete WAL prefix since then.
func TestDurableStorageReloadsStaleHandleBeforeAppend(t *testing.T) {
	domain := g1StorageDomain()
	path := filepath.Join(t.TempDir(), "blocks.wal")
	writer, err := NewDurableStorageManager(91, path, domain)
	if err != nil {
		t.Fatal(err)
	}
	first := g1StorageBlock(domain, 1, "first")
	if err := writer.PutBlock(first); err != nil {
		t.Fatal(err)
	}
	stale, err := NewDurableStorageManager(91, path, domain)
	if err != nil {
		t.Fatal(err)
	}
	second := g1StorageBlock(domain, 2, "second")
	if err := writer.PutBlock(second); err != nil {
		t.Fatal(err)
	}
	third := g1StorageBlock(domain, 3, "third")
	if err := stale.PutBlock(third); err != nil {
		t.Fatalf("stale handle failed to append after reloading external prefix: %v", err)
	}
	reopened, err := NewDurableStorageManager(91, path, domain)
	if err != nil {
		t.Fatalf("reopen after stale-handle append: %v", err)
	}
	for _, block := range []*types.Block{first, second, third} {
		if !reopened.HasBlock(block.Hash) {
			t.Fatalf("reopened WAL lost block at height %d", block.Height)
		}
	}
}

func TestDurableStorageReloadsStaleHandleBeforeRead(t *testing.T) {
	domain := g1StorageDomain()
	path := filepath.Join(t.TempDir(), "blocks.wal")
	writer, err := NewDurableStorageManager(92, path, domain)
	if err != nil {
		t.Fatal(err)
	}
	first := g1StorageBlock(domain, 1, "first")
	if err := writer.PutBlock(first); err != nil {
		t.Fatal(err)
	}
	stale, err := NewDurableStorageManager(92, path, domain)
	if err != nil {
		t.Fatal(err)
	}
	second := g1StorageBlock(domain, 2, "second")
	if err := writer.PutBlock(second); err != nil {
		t.Fatal(err)
	}

	if !stale.HasBlock(second.Hash) {
		t.Fatal("stale handle did not reload an externally appended block before HasBlock")
	}
	got, err := stale.GetBlock(second.Hash)
	if err != nil {
		t.Fatalf("stale handle could not read an externally appended block: %v", err)
	}
	if got.Height != second.Height || string(got.Data) != string(second.Data) {
		t.Fatalf("stale handle returned the wrong externally appended block: got height=%d data=%q", got.Height, got.Data)
	}
	byHeight, err := stale.GetBlockByHeight(second.Height)
	if err != nil {
		t.Fatalf("stale handle could not read externally appended height index: %v", err)
	}
	if !bytes.Equal(byHeight.Hash, second.Hash) {
		t.Fatalf("stale height index returned hash %x, want %x", byHeight.Hash, second.Hash)
	}
	if got := stale.GetLatestBlockHeight(); got != second.Height {
		t.Fatalf("stale height query returned %d, want %d", got, second.Height)
	}
}

func TestDurableStoragePreservesCertifiedAnchorAcrossJournalReload(t *testing.T) {
	domain := g1StorageDomain()
	path := filepath.Join(t.TempDir(), "blocks.wal")
	store, err := NewDurableStorageManager(93, path, domain)
	if err != nil {
		t.Fatal(err)
	}
	anchor := bytes.Repeat([]byte{0x9e}, 32)
	if err := store.SetCertifiedAnchor(domain, anchor, 10); err != nil {
		t.Fatal(err)
	}
	child := types.NewBlockForDomain(11, anchor, []byte("successor"), 11, domain, 0, 11, nil, nil)
	if err := store.PutBlock(child); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkCommitted(child); err != nil {
		t.Fatalf("certified anchor was lost across durable journal reload: %v", err)
	}
	reopened, err := NewDurableStorageManager(93, path, domain)
	if err != nil {
		t.Fatal(err)
	}
	recoveredAnchor, ok := reopened.certifiedAnchors[domain]
	if !ok || recoveredAnchor.height != 10 || !bytes.Equal(recoveredAnchor.hash, anchor) {
		t.Fatalf("durable reload did not reconstruct certified anchor: %+v", recoveredAnchor)
	}
}
