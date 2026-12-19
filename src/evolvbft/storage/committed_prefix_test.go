package storage

import (
	"bytes"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/types"
)

func TestCommittedPrefixIsDomainScopedAcrossDurableCut(t *testing.T) {
	oldDomain := g1StorageDomain()
	newDomain := types.SigningDomain{
		DeploymentVersion: oldDomain.DeploymentVersion,
		ConfigID:          oldDomain.ConfigID + 1,
		Epoch:             oldDomain.Epoch + 1,
		Lane:              oldDomain.Lane,
	}
	path := filepath.Join(t.TempDir(), "committed-prefix.wal")

	store, err := NewDurableStorageManager(45, path, oldDomain)
	if err != nil {
		t.Fatal(err)
	}
	predecessor := g1StorageBlock(oldDomain, 5, "committed-predecessor")
	if err := store.PutBlock(predecessor); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkCommitted(predecessor); err != nil {
		t.Fatal(err)
	}
	if err := store.SetDomain(newDomain); err != nil {
		t.Fatal(err)
	}
	successor := g1StorageBlock(newDomain, 1, "committed-successor")
	if err := store.PutBlock(successor); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkCommitted(successor); err != nil {
		t.Fatal(err)
	}

	recovered, err := NewDurableStorageManager(45, path, newDomain)
	if err != nil {
		t.Fatal(err)
	}
	oldPrefix, err := recovered.GetCommittedPrefix(oldDomain)
	if err != nil {
		t.Fatal(err)
	}
	if oldPrefix.Height != predecessor.Height || !bytes.Equal(oldPrefix.Hash, predecessor.Hash) {
		t.Fatalf("durable predecessor prefix changed across cut: %+v", oldPrefix)
	}
	newPrefix, err := recovered.GetCommittedPrefix(newDomain)
	if err != nil {
		t.Fatal(err)
	}
	if newPrefix.Height != successor.Height || !bytes.Equal(newPrefix.Hash, successor.Hash) {
		t.Fatalf("successor prefix did not become the active durable cut: %+v", newPrefix)
	}
}

func TestCommittedPrefixIgnoresSpeculativeTail(t *testing.T) {
	domain := g1StorageDomain()
	store := NewStorageManagerWithDomain(46, domain)
	committed := g1StorageBlock(domain, 1, "committed-prefix")
	if err := store.PutBlock(committed); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkCommitted(committed); err != nil {
		t.Fatal(err)
	}
	speculative := g1StorageBlock(domain, 2, "speculative-tail")
	speculative.Parent = append([]byte(nil), committed.Hash...)
	speculative.Hash = speculative.ComputeHash()
	if err := store.PutBlock(speculative); err != nil {
		t.Fatal(err)
	}

	prefix, err := store.GetCommittedPrefix(domain)
	if err != nil {
		t.Fatal(err)
	}
	if prefix.Height != committed.Height || !bytes.Equal(prefix.Hash, committed.Hash) {
		t.Fatalf("speculative block crossed committed prefix: %+v", prefix)
	}
}
