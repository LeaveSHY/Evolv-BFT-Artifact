package gbc

import "testing"

// TestG3COrdererRejectsConflictingSameInstanceHeight ensures that a second
// block identity cannot be hidden behind the compatibility deduplication key.
// A same-instance/same-height submission with a different hash is an
// equivocation, not an idempotent retry, and must be rejected without changing
// the pending prefix.
func TestG3COrdererRejectsConflictingSameInstanceHeight(t *testing.T) {
	orderer := NewOrderer(NewLogWithMembers(2), 2)
	first := InstanceCommit{
		InstanceID:  0,
		LocalHeight: 1,
		Rank:        2,
		Epoch:       0,
		BlockHash:   []byte("first-block"),
	}
	if err := orderer.SubmitCommit(first); err != nil {
		t.Fatalf("first commit: %v", err)
	}
	duplicate := first
	duplicate.BlockHash = append([]byte(nil), first.BlockHash...)
	if err := orderer.SubmitCommit(duplicate); err != nil {
		t.Fatalf("same-hash duplicate: %v", err)
	}
	if got := orderer.PendingCount(first.Epoch); got != 1 {
		t.Fatalf("same-hash duplicate changed pending prefix: got %d, want 1", got)
	}

	conflicting := first
	conflicting.BlockHash = []byte("conflicting-block")
	if err := orderer.SubmitCommit(conflicting); err == nil {
		t.Fatal("conflicting same-instance/same-height commit was accepted as a duplicate")
	}
	if got := orderer.PendingCount(first.Epoch); got != 1 {
		t.Fatalf("conflicting commit changed pending prefix: got %d, want 1", got)
	}
}
