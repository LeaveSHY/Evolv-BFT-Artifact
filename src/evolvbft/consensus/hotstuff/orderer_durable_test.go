package hotstuff

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"evolvbft/evolvbft/types"
)

func durableTestOutput(rank uint64, hash string) InstanceOutput {
	return InstanceOutput{
		InstanceID:  rank % 2,
		LocalHeight: rank / 2,
		Rank:        rank,
		BlockHash:   []byte(hash),
	}
}

func TestGlobalOrdererDurable_DoesNotAdvanceBeforeAck(t *testing.T) {
	o := NewGlobalOrderer(2, time.Millisecond)
	first := durableTestOutput(2, "r2")
	second := durableTestOutput(3, "r3")
	if err := o.SubmitCommitted(first); err != nil {
		t.Fatal(err)
	}
	if err := o.SubmitCommitted(second); err != nil {
		t.Fatal(err)
	}
	delivery, err := o.NextDelivery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if delivery.Rank != 2 {
		t.Fatalf("first delivery rank=%d, want 2", delivery.Rank)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := o.NextDelivery(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second delivery before ack: err=%v, want deadline", err)
	}
	pending, _ := o.BacklogStats()
	if pending != 2 {
		t.Fatalf("pending=%d before ack, want 2 (delivered must remain pending)", pending)
	}
	if err := o.Ack(delivery.AckReceipt()); err != nil {
		t.Fatal(err)
	}
	next, err := o.NextDelivery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if next.Rank != 3 {
		t.Fatalf("next delivery rank=%d, want 3", next.Rank)
	}
}

func TestGlobalOrdererDurable_RestartRedeliversUnacked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "orderer.wal")
	store, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		t.Fatal(err)
	}
	first := NewGlobalOrdererFromStore(store, 2, time.Millisecond)
	output := durableTestOutput(2, "restart-r2")
	if err := first.SubmitCommitted(output); err != nil {
		t.Fatal(err)
	}
	delivery, err := first.NextDelivery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := NewDurableGlobalOrderer(2, time.Millisecond, path)
	if err != nil {
		t.Fatal(err)
	}
	redelivered, err := restarted.NextDelivery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if redelivered.Rank != delivery.Rank || !bytes.Equal(redelivered.Hash, delivery.Hash) {
		t.Fatalf("restart delivery=%+v, want rank/hash=%d/%x", redelivered, delivery.Rank, delivery.Hash)
	}
	if err := restarted.Ack(redelivered.AckReceipt()); err != nil {
		t.Fatal(err)
	}
}

func TestGlobalOrdererDurable_DuplicateAckIsIdempotent(t *testing.T) {
	o := NewGlobalOrderer(2, time.Millisecond)
	if err := o.SubmitCommitted(durableTestOutput(2, "dup")); err != nil {
		t.Fatal(err)
	}
	delivery, err := o.NextDelivery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	receipt := delivery.AckReceipt()
	if err := o.Ack(receipt); err != nil {
		t.Fatal(err)
	}
	if err := o.Ack(receipt); err != nil {
		t.Fatalf("duplicate ack was not idempotent: %v", err)
	}
	emitted, _, _ := o.Stats()
	if emitted != 1 {
		t.Fatalf("duplicate ack incremented emitted to %d", emitted)
	}
}

func TestGlobalOrdererDurable_ConflictingHashFailsClosed(t *testing.T) {
	o := NewGlobalOrderer(2, time.Millisecond)
	if err := o.SubmitCommitted(durableTestOutput(2, "left")); err != nil {
		t.Fatal(err)
	}
	err := o.SubmitCommitted(durableTestOutput(2, "right"))
	if !errors.Is(err, ErrGlobalOrdererConflict) {
		t.Fatalf("conflicting same-rank submission err=%v, want conflict", err)
	}
	if _, err := o.NextDelivery(context.Background()); !errors.Is(err, ErrGlobalOrdererConflict) {
		t.Fatalf("orderer accepted work after conflict: %v", err)
	}
}

func TestGlobalOrdererDurable_ActivationCutPurgesPredecessorTailAtomically(t *testing.T) {
	store := NewMemoryGlobalOrdererStore()
	o := NewGlobalOrdererFromStore(store, 2, time.Millisecond)
	for _, output := range []InstanceOutput{
		durableTestOutput(2, "r2"),
		durableTestOutput(3, "r3"),
		durableTestOutput(4, "r4"),
	} {
		if err := o.SubmitCommitted(output); err != nil {
			t.Fatal(err)
		}
	}
	delivery, err := o.NextDelivery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	delivery.CutRank = 2
	if err := o.BeginActivationFence(delivery); err != nil {
		t.Fatal(err)
	}
	pending, _ := o.BacklogStats()
	if pending != 1 {
		t.Fatalf("activation cut removed the in-flight rank before ack: pending=%d", pending)
	}
	if err := o.Ack(delivery.AckReceipt()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := o.NextDelivery(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("cut predecessor unexpectedly became deliverable")
	}
	records := store.Records()
	var sawFenceCut bool
	for _, record := range records {
		if record.Event == "fence_cut" && record.Fence && record.Cut && record.CutRank == 2 {
			sawFenceCut = true
		}
	}
	if !sawFenceCut {
		t.Fatalf("WAL did not contain atomic fence/cut record: %+v", records)
	}
}

func TestGlobalOrdererDurable_RestartRetainsActivationCutForRedelivery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "orderer.wal")
	first, err := NewDurableGlobalOrderer(2, time.Millisecond, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.SubmitCommitted(durableTestOutput(2, "activation-r2")); err != nil {
		t.Fatal(err)
	}
	delivery, err := first.NextDelivery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	delivery.CutRank = 4
	if err := first.BeginActivationFence(delivery); err != nil {
		t.Fatal(err)
	}

	restarted, err := NewDurableGlobalOrderer(2, time.Millisecond, path)
	if err != nil {
		t.Fatal(err)
	}
	redelivered, err := restarted.NextDelivery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if redelivered.CutRank != 4 {
		t.Fatalf("restart delivery lost durable cut rank: got=%d want=4", redelivered.CutRank)
	}
	if err := restarted.BeginActivationFence(redelivered); err != nil {
		t.Fatalf("retrying the same activation fence after restart: %v", err)
	}
	if err := restarted.Ack(redelivered.AckReceipt()); err != nil {
		t.Fatal(err)
	}
}

func TestGlobalOrdererDurable_AllowsSuccessiveActivationCutsAfterAck(t *testing.T) {
	o := NewGlobalOrderer(2, time.Millisecond)
	first := durableTestOutput(2, "first-activation")
	if err := o.SubmitCommitted(first); err != nil {
		t.Fatal(err)
	}
	delivery, err := o.NextDelivery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	delivery.CutRank = delivery.Rank
	if err := o.BeginActivationFence(delivery); err != nil {
		t.Fatal(err)
	}
	if err := o.Ack(delivery.AckReceipt()); err != nil {
		t.Fatal(err)
	}

	// A second, later activation is valid after the first rank is durable. The
	// old single-fence implementation treated this as a conflicting successor
	// and permanently rejected the orderer.
	second := durableTestOutput(3, "second-activation")
	if err := o.SubmitCommitted(second); err != nil {
		t.Fatal(err)
	}
	secondDelivery, err := o.NextDelivery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	secondDelivery.CutRank = secondDelivery.Rank
	if err := o.BeginActivationFence(secondDelivery); err != nil {
		t.Fatalf("successive activation fence rejected: %v", err)
	}
	if err := o.Ack(secondDelivery.AckReceipt()); err != nil {
		t.Fatal(err)
	}
}

func TestGlobalOrdererDurableAckPersistsCrossJournalDigests(t *testing.T) {
	store := NewMemoryGlobalOrdererStore()
	o := NewGlobalOrdererFromStore(store, 2, time.Millisecond)
	if err := o.SubmitCommitted(durableTestOutput(2, "metadata")); err != nil {
		t.Fatal(err)
	}
	delivery, err := o.NextDelivery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	delivery.CutRank = delivery.Rank
	if err := o.BeginActivationFence(delivery); err != nil {
		t.Fatal(err)
	}
	receipt := delivery.AckReceipt()
	receipt.ExecutorReceiptDigest = []byte("executor-receipt")
	receipt.ActivationRecordDigest = []byte("activation-record")
	receipt.LaneCutDigest = []byte("lane-cut")
	receipt.Disposition = "committed"
	if err := o.Ack(receipt); err != nil {
		t.Fatal(err)
	}
	records := store.Records()
	var ack *GlobalOrdererWALRecord
	for i := range records {
		if records[i].Event == "acked" {
			ack = &records[i]
		}
	}
	if ack == nil || !bytes.Equal(ack.ExecutorReceiptDigest, []byte("executor-receipt")) ||
		!bytes.Equal(ack.ActivationRecordDigest, []byte("activation-record")) ||
		!bytes.Equal(ack.LaneCutDigest, []byte("lane-cut")) || ack.Disposition != "committed" {
		t.Fatalf("cross-journal ACK metadata was not durable: %+v", records)
	}
}

func TestGlobalOrdererRequireDurableAckRejectsIncompleteMetadata(t *testing.T) {
	o := NewGlobalOrderer(2, time.Millisecond)
	o.SetRequireDurableAck(true)
	if err := o.SubmitCommitted(durableTestOutput(2, "required-receipt")); err != nil {
		t.Fatal(err)
	}
	delivery, err := o.NextDelivery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := o.Ack(delivery.AckReceipt()); !errors.Is(err, ErrGlobalOrdererMissingReceipt) {
		t.Fatalf("incomplete durable ACK err=%v, want %v", err, ErrGlobalOrdererMissingReceipt)
	}
	receipt := delivery.AckReceipt()
	receipt.ExecutorReceiptDigest = []byte("executor")
	receipt.Disposition = "committed"
	if err := o.Ack(receipt); err != nil {
		t.Fatalf("complete durable ACK rejected: %v", err)
	}
}

func TestGlobalOrdererDurableFenceRecoveryStopsOrdinaryRetry(t *testing.T) {
	o := NewGlobalOrderer(2, time.Millisecond)
	if err := o.SubmitCommitted(durableTestOutput(2, "recovery-fence")); err != nil {
		t.Fatal(err)
	}
	delivery, err := o.NextDelivery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := o.FenceRecovery(delivery, errors.New("recovery-required")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := o.NextDelivery(ctx); !errors.Is(err, ErrGlobalOrdererFenced) {
		t.Fatalf("recovery-fenced rank was ordinary-retried: %v", err)
	}
}

func TestGlobalOrdererDurableFenceRecoveryRemainsFencedAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "orderer.wal")
	first, err := NewDurableGlobalOrderer(2, time.Millisecond, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.SubmitCommitted(durableTestOutput(2, "recovery-restart")); err != nil {
		t.Fatal(err)
	}
	delivery, err := first.NextDelivery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := first.FenceRecovery(delivery, errors.New("recovery-required")); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewDurableGlobalOrderer(2, time.Millisecond, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.NextDelivery(context.Background()); !errors.Is(err, ErrGlobalOrdererFenced) {
		t.Fatalf("restarted recovery fence allowed ordinary delivery: %v", err)
	}
}

func TestGlobalOrdererRequireDurableAckRequiresMatchingActivationFence(t *testing.T) {
	o := NewGlobalOrderer(2, time.Millisecond)
	o.SetRequireDurableAck(true)
	output := durableTestOutput(2, "activation-without-fence")
	output.EpochTransitions = []*types.EpochTransition{{
		OldEpoch:       1,
		NewEpoch:       2,
		ActivationRank: output.Rank,
	}}
	if err := o.SubmitCommitted(output); err != nil {
		t.Fatal(err)
	}
	delivery, err := o.NextDelivery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	receipt := delivery.AckReceipt()
	receipt.ExecutorReceiptDigest = []byte("executor")
	receipt.ActivationRecordDigest = []byte("activation-record")
	receipt.LaneCutDigest = []byte("lane-cut")
	receipt.Disposition = "committed"
	if err := o.Ack(receipt); !errors.Is(err, ErrGlobalOrdererInvalidCut) {
		t.Fatalf("activation ACK without durable fence err=%v, want %v", err, ErrGlobalOrdererInvalidCut)
	}
}

func TestGlobalOrdererRequireDurableAckRejectsDuplicateMetadataMismatch(t *testing.T) {
	o := NewGlobalOrderer(2, time.Millisecond)
	o.SetRequireDurableAck(true)
	if err := o.SubmitCommitted(durableTestOutput(2, "duplicate-metadata")); err != nil {
		t.Fatal(err)
	}
	delivery, err := o.NextDelivery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	receipt := delivery.AckReceipt()
	receipt.ExecutorReceiptDigest = []byte("executor-a")
	receipt.Disposition = "committed"
	if err := o.Ack(receipt); err != nil {
		t.Fatal(err)
	}
	tampered := receipt
	tampered.ExecutorReceiptDigest = []byte("executor-b")
	if err := o.Ack(tampered); !errors.Is(err, ErrGlobalOrdererConflict) {
		t.Fatalf("duplicate ACK metadata mismatch err=%v, want conflict", err)
	}
	if _, err := o.NextDelivery(context.Background()); !errors.Is(err, ErrGlobalOrdererConflict) {
		t.Fatalf("orderer continued after duplicate metadata conflict: %v", err)
	}
}

func TestGlobalOrdererRequireDurableAckActivationDuplicateIsIdempotent(t *testing.T) {
	o := NewGlobalOrderer(2, time.Millisecond)
	o.SetRequireDurableAck(true)
	output := durableTestOutput(2, "activation-duplicate")
	output.EpochTransitions = []*types.EpochTransition{{
		OldEpoch:       1,
		NewEpoch:       2,
		ActivationRank: output.Rank,
	}}
	if err := o.SubmitCommitted(output); err != nil {
		t.Fatal(err)
	}
	delivery, err := o.NextDelivery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	delivery.CutRank = delivery.Rank
	if err := o.BeginActivationFence(delivery); err != nil {
		t.Fatal(err)
	}
	receipt := delivery.AckReceipt()
	receipt.ExecutorReceiptDigest = []byte("executor")
	receipt.ActivationRecordDigest = []byte("activation-record")
	receipt.LaneCutDigest = []byte("lane-cut")
	receipt.Disposition = "committed"
	if err := o.Ack(receipt); err != nil {
		t.Fatal(err)
	}
	if err := o.Ack(receipt); err != nil {
		t.Fatalf("identical activation ACK was not idempotent: %v", err)
	}
	emitted, _, _ := o.Stats()
	if emitted != 1 {
		t.Fatalf("activation duplicate ACK changed emitted count to %d", emitted)
	}
}

func TestGlobalOrdererReplayRejectsAckWithoutDelivery(t *testing.T) {
	store := NewMemoryGlobalOrdererStore()
	output := durableTestOutput(2, "replay-ack-without-delivery")
	for _, record := range []GlobalOrdererWALRecord{
		{Event: "init", NumInstances: 2, InitialRank: 2},
		{Event: "submitted", Rank: 2, Hash: append([]byte(nil), output.BlockHash...), Output: &output},
		{Event: "acked", Rank: 2, Hash: append([]byte(nil), output.BlockHash...), Output: &output},
	} {
		if err := store.Append(record); err != nil {
			t.Fatal(err)
		}
	}
	o := NewGlobalOrdererFromStore(store, 2, time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := o.NextDelivery(ctx); !errors.Is(err, ErrGlobalOrdererConflict) {
		t.Fatalf("replay accepted ACK without a durable delivery: %v", err)
	}
}

func TestGlobalOrdererReplayRejectsFenceCutWithoutDelivery(t *testing.T) {
	store := NewMemoryGlobalOrdererStore()
	output := durableTestOutput(2, "replay-fence-without-delivery")
	for _, record := range []GlobalOrdererWALRecord{
		{Event: "init", NumInstances: 2, InitialRank: 2},
		{Event: "submitted", Rank: 2, Hash: append([]byte(nil), output.BlockHash...), Output: &output},
		{Event: "fence_cut", Rank: 2, Hash: append([]byte(nil), output.BlockHash...), CutRank: 2, Output: &output, Fence: true, Cut: true},
	} {
		if err := store.Append(record); err != nil {
			t.Fatal(err)
		}
	}
	o := NewGlobalOrdererFromStore(store, 2, time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := o.NextDelivery(ctx); !errors.Is(err, ErrGlobalOrdererConflict) {
		t.Fatalf("replay accepted activation cut without a durable delivery: %v", err)
	}
}

func TestGlobalOrdererReplayRejectsOutOfOrderDelivery(t *testing.T) {
	store := NewMemoryGlobalOrdererStore()
	first := durableTestOutput(2, "replay-r2")
	second := durableTestOutput(3, "replay-r3")
	for _, record := range []GlobalOrdererWALRecord{
		{Event: "init", NumInstances: 2, InitialRank: 2},
		{Event: "submitted", Rank: 2, Hash: append([]byte(nil), first.BlockHash...), Output: &first},
		{Event: "submitted", Rank: 3, Hash: append([]byte(nil), second.BlockHash...), Output: &second},
		{Event: "delivered", Rank: 3, Hash: append([]byte(nil), second.BlockHash...)},
	} {
		if err := store.Append(record); err != nil {
			t.Fatal(err)
		}
	}
	o := NewGlobalOrdererFromStore(store, 2, time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := o.NextDelivery(ctx); !errors.Is(err, ErrGlobalOrdererConflict) {
		t.Fatalf("replay accepted out-of-order delivery: %v", err)
	}
}
